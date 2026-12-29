package iam

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
)

// ErrNoSession 表示需要重新登录。存储故障和刷新超时不能按退出处理。
var ErrNoSession = errors.New("iam: no session")

// SessionStore 只接收密文。随机 nonce 使每次写入的密文本身就是唯一版本。
// 读取不续期；替换和条件删除必须原子检查旧版本仍存在且未过期。
type SessionStore interface {
	Create(ctx context.Context, key, value string, until time.Time) error
	Load(ctx context.Context, key string) (string, error) // 缺失或到期返回 ErrNoSession
	Replace(ctx context.Context, key, old, next string, until time.Time) (bool, error)
	DeleteVersion(ctx context.Context, key, old string) (bool, error)
	Delete(ctx context.Context, key string) error
}

type Sessions struct {
	store        SessionStore
	prefix       string
	aead         cipher.AEAD
	idle, maxAge time.Duration
	refresh      func(context.Context, string) (Tokens, error)
}

type sessionRecord struct {
	Tokens
	Expires, Limit time.Time
	FirstAttempt   time.Time
	RefreshingTo   time.Time
	RetryAfter     time.Time
}

const refreshGrace = 30 * time.Second

func NewSessions(rdb *redis.Client, prefix string, key []byte, idle, maxAge time.Duration, refresh func(context.Context, string) (Tokens, error)) (*Sessions, error) {
	if rdb == nil {
		return nil, errors.New("iam: Redis client required")
	}
	return NewSessionsWithStore(redisSessions{rdb}, prefix, key, idle, maxAge, refresh)
}

// NewSessionsWithStore 允许替换存储。各实例须共用应用专用前缀和独立的 AES 密钥。
func NewSessionsWithStore(store SessionStore, prefix string, key []byte, idle, maxAge time.Duration, refresh func(context.Context, string) (Tokens, error)) (*Sessions, error) {
	if store == nil || prefix == "" || idle < time.Millisecond || maxAge < time.Millisecond || refresh == nil {
		return nil, errors.New("iam: invalid session configuration")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, err
	}
	return &Sessions{store, prefix, aead, idle, maxAge, refresh}, nil
}

func (s *Sessions) key(id string) string {
	sum := sha256.Sum256([]byte(id))
	return s.prefix + ":session:" + hex.EncodeToString(sum[:])
}

func (s *Sessions) seal(key string, record sessionRecord) (string, error) {
	data, err := json.Marshal(record)
	if err != nil {
		return "", err
	}
	return string(s.aead.Seal(nil, nil, data, []byte(key))), nil
}

func (s *Sessions) load(ctx context.Context, key string) (sessionRecord, string, error) {
	var record sessionRecord
	version, err := s.store.Load(ctx, key)
	if err != nil {
		return record, "", err
	}
	data, err := s.aead.Open(nil, nil, []byte(version), []byte(key))
	if err != nil || json.Unmarshal(data, &record) != nil {
		return sessionRecord{}, "", errors.New("iam: invalid encrypted session")
	}
	if !time.Now().Before(record.Expires) {
		return sessionRecord{}, "", ErrNoSession
	}
	return record, version, nil
}

func (s *Sessions) Create(ctx context.Context, t Tokens) (string, error) {
	id := rand.Text()
	key := s.key(id)
	now := time.Now()
	record := sessionRecord{Tokens: t, Expires: now.Add(min(s.idle, s.maxAge)), Limit: now.Add(s.maxAge)}
	value, err := s.seal(key, record)
	if err != nil {
		return "", err
	}
	if err := s.store.Create(ctx, key, value, record.Expires); err != nil {
		return "", err
	}
	return id, nil
}

// Peek 供退出流程读取 ID Token 和可选的退出绑定，不刷新已过期的访问令牌。
func (s *Sessions) Peek(ctx context.Context, id string) (Tokens, error) {
	record, _, err := s.load(ctx, s.key(id))
	return record.Tokens, err
}

func (s *Sessions) Delete(ctx context.Context, id string) error {
	return s.store.Delete(ctx, s.key(id))
}

var errRefreshUnavailable = errors.New("iam: refresh temporarily unavailable")

// Get 返回后仍须在线内省。刷新资格和令牌在同一条记录内，不会遗留独立的锁。
func (s *Sessions) Get(ctx context.Context, id string) (Tokens, error) {
	key := s.key(id)
	for {
		record, old, err := s.load(ctx, key)
		if err != nil {
			return Tokens{}, err
		}
		now := time.Now()
		if now.Before(record.ExpiresAt) {
			return record.Tokens, nil
		}
		// 仅在线登录的会话到期后由浏览器重新授权，不抢占刷新资格。
		if strings.TrimSpace(record.RefreshToken) == "" {
			return s.endVersion(ctx, key, old)
		}
		if now.Before(record.RefreshingTo) {
			select {
			case <-ctx.Done():
				return Tokens{}, ctx.Err()
			case <-time.After(50 * time.Millisecond):
				continue
			}
		}

		// 首次抢占时就保存起点，响应丢失或进程中断后也不能重开宽限期。
		previousAttempt := record.FirstAttempt
		if record.FirstAttempt.IsZero() {
			record.FirstAttempt = now
		} else if !now.Before(record.FirstAttempt.Add(refreshGrace)) {
			return s.endVersion(ctx, key, old)
		}
		if now.Before(record.RetryAfter) {
			return Tokens{}, errRefreshUnavailable
		}

		// 原子比较整条旧记录，只有令牌未变且会话未过期的实例才能刷新。
		// 预留写回时间，实例中断后其他实例可以接管，但不会延长会话。
		record.RefreshingTo = now.Add(15 * time.Second)
		lease, err := s.seal(key, record)
		if err != nil {
			return Tokens{}, err
		}
		won, err := s.store.Replace(ctx, key, old, lease, record.Expires)
		if err != nil {
			return Tokens{}, err
		}
		if won {
			return s.rotate(ctx, key, lease, record, previousAttempt)
		}
	}
}

func (s *Sessions) rotate(ctx context.Context, key, lease string, record sessionRecord, previousAttempt time.Time) (Tokens, error) {
	// 租约由整个会话持有。浏览器断开不能丢弃 IAM 已轮换的令牌。
	ctx, finish := context.WithDeadline(context.WithoutCancel(ctx), record.RefreshingTo)
	defer finish()
	deadline := record.RefreshingTo.Add(-5 * time.Second)
	graceEnd := record.FirstAttempt.Add(refreshGrace)
	if !time.Now().Before(graceEnd) {
		return s.endVersion(ctx, key, lease)
	}
	if graceEnd.Before(deadline) {
		deadline = graceEnd
	}
	request, cancel := context.WithDeadline(ctx, deadline)
	if err := request.Err(); err != nil {
		cancel()
		return Tokens{}, err
	}
	next, refreshErr := s.refresh(request, record.RefreshToken)
	cancel()
	now := time.Now()
	if errors.Is(refreshErr, ErrRefreshRejected) {
		return s.endVersion(ctx, key, lease)
	}
	if refreshErr == nil && (next.AccessToken == "" || strings.TrimSpace(next.RefreshToken) == "" || next.RefreshToken == record.RefreshToken || !now.Before(next.ExpiresAt) ||
		next.Subject != "" && next.Subject != record.Subject) {
		refreshErr = errors.New("iam: invalid refreshed tokens")
	}
	record.RefreshingTo = time.Time{}
	if refreshErr != nil {
		if errors.Is(refreshErr, errRefreshClientAuth) {
			// 本次未兑换，不能抹去更早一次结果不明的刷新起点。
			record.FirstAttempt = previousAttempt
		}
		// 等待同一次刷新的请求也应失败，不能逐个重试旧令牌或延长空闲期。
		record.RetryAfter = now.Add(time.Second)
	} else {
		next.Subject = record.Subject
		// 绑定只在登录时签发，刷新不能替换或延长它。
		next.LogoutBinding = record.LogoutBinding
		if next.IDToken == "" {
			next.IDToken = record.IDToken
		}
		record.Tokens = next
		record.Expires = now.Add(min(s.idle, record.Limit.Sub(now)))
		record.FirstAttempt = time.Time{}
		record.RetryAfter = time.Time{}
	}
	value, err := s.seal(key, record)
	if err != nil {
		return Tokens{}, err
	}
	saved, err := s.store.Replace(ctx, key, lease, value, record.Expires)
	if err != nil && refreshErr == nil && ctx.Err() == nil {
		// 写入也可能已经成功但响应丢失。只重试同一次条件写入，不重复刷新。
		select {
		case <-ctx.Done():
			return Tokens{}, ctx.Err()
		case <-time.After(100 * time.Millisecond):
			saved, err = s.store.Replace(ctx, key, lease, value, record.Expires)
		}
	}
	if err != nil {
		return Tokens{}, err
	}
	if !saved {
		return s.winner(ctx, key)
	}
	if refreshErr != nil {
		return Tokens{}, refreshErr
	}
	return next, nil
}

func (s *Sessions) endVersion(ctx context.Context, key, version string) (Tokens, error) {
	deleted, err := s.store.DeleteVersion(ctx, key, version)
	if err != nil {
		return Tokens{}, err
	}
	if deleted {
		return Tokens{}, ErrNoSession
	}
	return s.winner(ctx, key)
}

// 迟到的成功或拒绝都只能复用胜出者的有效令牌，不能再次发起刷新。
func (s *Sessions) winner(ctx context.Context, key string) (Tokens, error) {
	record, _, err := s.load(ctx, key)
	if err != nil {
		return Tokens{}, err
	}
	if !time.Now().Before(record.ExpiresAt) {
		return Tokens{}, errRefreshUnavailable
	}
	return record.Tokens, nil
}
