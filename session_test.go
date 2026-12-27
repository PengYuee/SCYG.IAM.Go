package iam

import (
	"context"
	"crypto/rand"
	"errors"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

// 只连接显式启用的本机隔离实例。每次使用独立前缀，清理时只删除本次创建的键。
func sessionPair(t *testing.T, idle, maxAge time.Duration, refresh func(context.Context, string) (Tokens, error)) (*Sessions, *Sessions, string) {
	t.Helper()
	return sessionPairWithTokens(t, idle, maxAge, refresh, Tokens{
		AccessToken: "expired-access", RefreshToken: "original-refresh",
		IDToken: "original-identity", Subject: "user", ExpiresAt: time.Now().Add(-time.Minute),
	})
}

func sessionPairWithTokens(t *testing.T, idle, maxAge time.Duration, refresh func(context.Context, string) (Tokens, error), tokens Tokens) (*Sessions, *Sessions, string) {
	t.Helper()
	password := os.Getenv("IAM_TEST_REDIS_PASSWORD")
	if password == "" {
		t.Skip("IAM_TEST_REDIS_PASSWORD not set for isolated Redis")
	}
	if os.Getenv("IAM_LOCAL_DIR") != "" {
		t.Fatal("请在独立的 SDK 测试环境运行，不要复用 IAM 服务端的环境配置")
	}
	addr := os.Getenv("IAM_TEST_REDIS_ADDR")
	endpoint, err := netip.ParseAddrPort(addr)
	if err != nil || !endpoint.Addr().IsLoopback() || endpoint.Port() == 0 {
		t.Fatal("IAM_TEST_REDIS_ADDR must be a loopback IP and port")
	}
	prefix := "iam:test:" + rand.Text()
	key := make([]byte, 32)
	rand.Read(key)
	instance := func() *Sessions {
		db := redis.NewClient(&redis.Options{Addr: addr, Password: password})
		t.Cleanup(func() { db.Close() })
		s, err := NewSessions(db, prefix, key, idle, maxAge, refresh)
		if err != nil {
			t.Fatal(err)
		}
		if err := db.Ping(t.Context()).Err(); err != nil {
			t.Fatal(err)
		}
		return s
	}
	a, b := instance(), instance()
	id, err := a.Create(t.Context(), tokens)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := a.Delete(context.Background(), id); err != nil {
			t.Error(err)
		}
	})
	return a, b, id
}

func rotatedTokens() Tokens {
	return Tokens{AccessToken: "new-access", RefreshToken: "new-refresh", ExpiresAt: time.Now().Add(time.Minute)}
}

func TestSessionsWithoutRefreshToken(t *testing.T) {
	for _, tc := range []struct {
		name     string
		lifetime time.Duration
	}{
		{"valid", time.Minute},
		{"expired", -time.Minute},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			tokens := Tokens{AccessToken: "online", IDToken: "identity", Subject: "user", ExpiresAt: time.Now().Add(tc.lifetime)}
			a, b, id := sessionPairWithTokens(t, time.Minute, time.Hour, func(context.Context, string) (Tokens, error) {
				t.Fatal("online-only session attempted refresh")
				return Tokens{}, nil
			}, tokens)
			if got, err := b.Peek(ctx, id); err != nil || got.IDToken != tokens.IDToken {
				t.Fatalf("logout hint unavailable: %v", err)
			}
			calls := 0
			p, err := a.Authenticate(ctx, id, func(_ context.Context, access string) (Principal, error) {
				calls++
				if access != tokens.AccessToken {
					t.Fatal("wrong access token")
				}
				return sessionUser(), nil
			})
			stored, loadErr := b.Peek(ctx, id)
			if tc.lifetime > 0 {
				if err != nil || !p.User() || p.Subject != tokens.Subject || calls != 1 ||
					loadErr != nil || stored.RefreshToken != "" || !stored.ExpiresAt.Equal(tokens.ExpiresAt) {
					t.Fatalf("valid session: calls=%d auth=%v load=%v", calls, err, loadErr)
				}
			} else if !errors.Is(err, ErrNoSession) || p.User() || calls != 0 || !errors.Is(loadErr, ErrNoSession) {
				t.Fatalf("expired session: calls=%d auth=%v load=%v", calls, err, loadErr)
			}
		})
	}
}

func TestSessionsConcurrentRefresh(t *testing.T) {
	var calls atomic.Int32
	started, release := make(chan struct{}), make(chan struct{})
	a, b, id := sessionPair(t, time.Minute, 2*time.Minute, func(ctx context.Context, token string) (Tokens, error) {
		if calls.Add(1) == 1 {
			close(started)
		}
		if token != "original-refresh" {
			return Tokens{}, errors.New("unexpected refresh token")
		}
		select {
		case <-ctx.Done():
			return Tokens{}, ctx.Err()
		case <-release:
			return rotatedTokens(), nil
		}
	})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	_, old, err := a.load(ctx, a.key(id))
	if err != nil || strings.Contains(old, "original-refresh") {
		t.Fatalf("encrypted record unavailable or contains plaintext: %v", err)
	}
	const count = 16
	results := make(chan error, count)
	for i := range count {
		go func(s *Sessions) {
			got, err := s.Get(ctx, id)
			if err == nil && (got.AccessToken != "new-access" || got.RefreshToken != "new-refresh" ||
				got.IDToken != "original-identity" || got.Subject != "user" || !got.ExpiresAt.After(time.Now())) {
				err = errors.New("incomplete token rotation")
			}
			results <- err
		}([]*Sessions{a, b}[i%2])
	}
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	wait, stop := context.WithTimeout(ctx, 150*time.Millisecond)
	defer stop()
	_, err = b.Get(wait, id)
	close(release)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("waiter did not respect cancellation: %v", err)
	}
	for range count {
		if err := <-results; err != nil {
			t.Error(err)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("refresh calls: %d", calls.Load())
	}
	if ok, err := b.store.Replace(ctx, b.key(id), old, old, time.Now().Add(time.Minute)); err != nil || ok {
		t.Fatalf("stale replace: %t, %v", ok, err)
	}
	if ok, err := b.store.DeleteVersion(ctx, b.key(id), old); err != nil || ok {
		t.Fatalf("stale rejection: %t, %v", ok, err)
	}
}

func TestSessionsLateRefresh(t *testing.T) {
	for _, event := range []string{"logout", "idle", "maximum"} {
		t.Run(event, func(t *testing.T) {
			idle, maximum := time.Minute, time.Minute
			const lifetime = 500 * time.Millisecond
			switch event {
			case "idle":
				idle = lifetime
			case "maximum":
				maximum = lifetime
			}
			started, release := make(chan struct{}), make(chan struct{})
			a, b, id := sessionPair(t, idle, maximum, func(ctx context.Context, _ string) (Tokens, error) {
				close(started)
				select {
				case <-release:
					return rotatedTokens(), nil
				case <-ctx.Done():
					return Tokens{}, ctx.Err()
				}
			})
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			done := make(chan error, 1)
			go func() {
				_, err := a.Get(ctx, id)
				done <- err
			}()
			select {
			case <-started:
			case err := <-done:
				t.Fatalf("refresh did not start: %v", err)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			if event == "logout" {
				if got, err := b.Peek(ctx, id); err != nil || got.IDToken != "original-identity" {
					t.Fatalf("logout peek: %v", err)
				}
				if err := b.Delete(ctx, id); err != nil {
					t.Fatal(err)
				}
			} else {
				time.Sleep(lifetime + 50*time.Millisecond)
			}
			close(release)
			if err := <-done; !errors.Is(err, ErrNoSession) {
				t.Fatalf("late refresh: %v", err)
			}
			if _, err := b.store.Load(ctx, b.key(id)); !errors.Is(err, ErrNoSession) {
				t.Fatalf("session was restored: %v", err)
			}
		})
	}
}

func TestSessionsRefreshFailure(t *testing.T) {
	for _, cause := range []error{ErrRefreshRejected, context.DeadlineExceeded} {
		t.Run(cause.Error(), func(t *testing.T) {
			var calls atomic.Int32
			a, b, id := sessionPair(t, time.Minute, time.Hour, func(context.Context, string) (Tokens, error) {
				calls.Add(1)
				return Tokens{}, cause
			})
			ctx := t.Context()
			_, first := a.Get(ctx, id)
			_, second := b.Get(ctx, id)
			if calls.Load() != 1 {
				t.Fatal("retried failed refresh")
			}
			if cause == ErrRefreshRejected {
				if !errors.Is(first, ErrNoSession) || !errors.Is(second, ErrNoSession) {
					t.Fatalf("rejection did not end session: %v, %v", first, second)
				}
			} else if !errors.Is(first, cause) || !errors.Is(second, errRefreshUnavailable) {
				t.Fatalf("timeout was not propagated: %v, %v", first, second)
			}
		})
	}
}

func TestSessionsStoreUnavailable(t *testing.T) {
	a, b, id := sessionPair(t, time.Minute, time.Hour, func(context.Context, string) (Tokens, error) {
		return rotatedTokens(), nil
	})
	if err := b.store.(redisSessions).db.Close(); err != nil {
		t.Fatal(err)
	}
	if got, err := b.Get(t.Context(), id); err == nil || errors.Is(err, ErrNoSession) || got != (Tokens{}) {
		t.Fatalf("Redis failure must not authorize or imply logout: %v", err)
	}
	if _, err := a.Peek(t.Context(), id); err != nil {
		t.Fatal(err)
	}
}
