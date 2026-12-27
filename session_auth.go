package iam

import (
	"context"
	"errors"
	"time"
)

// Authenticate 只对本次请求授权。仅 ErrNoSession 表示调用方应清除会话 Cookie。
func (s *Sessions) Authenticate(ctx context.Context, id string, introspect func(context.Context, string) (Principal, error)) (Principal, error) {
	key := s.key(id)
	for range 2 {
		tokens, err := s.Get(ctx, id)
		if err != nil {
			return Principal{}, err
		}
		p, err := introspect(ctx, tokens.AccessToken)
		if err != nil {
			return Principal{}, err
		}
		// 内省期间可能退出、过期或被其他实例刷新。只对仍是原令牌的版本作决定。
		current, version, err := s.load(ctx, key)
		if err != nil {
			return Principal{}, err
		}
		if current.AccessToken != tokens.AccessToken || !time.Now().Before(current.ExpiresAt) {
			continue
		}
		if p.User() && p.Subject == tokens.Subject {
			return p, nil
		}
		if p.Active && (p.SessionActive == nil || *p.SessionActive) {
			return Principal{}, errors.New("iam: unconfirmed user identity")
		}
		deleted, err := s.store.DeleteVersion(ctx, key, version)
		if err != nil {
			return Principal{}, err
		}
		if deleted {
			return Principal{}, ErrNoSession
		}
	}
	// 再次发生竞争时，不凭未校验的新版本放行，也不让旧响应清除 Cookie。
	if _, err := s.Peek(ctx, id); err != nil {
		return Principal{}, err
	}
	return Principal{}, errRefreshUnavailable
}
