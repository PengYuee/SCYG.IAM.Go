package iam

import (
	"context"
	"crypto/rand"
	"errors"
	"net/url"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// 单线程内存替身只保存密文；过期仍由 SDK 读取时检查。
type refreshStore map[string]string

func (s refreshStore) Create(_ context.Context, key, value string, _ time.Time) error {
	s[key] = value
	return nil
}

func (s refreshStore) Load(_ context.Context, key string) (string, error) {
	if value, ok := s[key]; ok {
		return value, nil
	}
	return "", ErrNoSession
}

func (s refreshStore) Replace(_ context.Context, key, old, next string, _ time.Time) (bool, error) {
	if s[key] != old {
		return false, nil
	}
	s[key] = next
	return true, nil
}

func (s refreshStore) DeleteVersion(ctx context.Context, key, old string) (bool, error) {
	if s[key] != old {
		return false, nil
	}
	return true, s.Delete(ctx, key)
}

func (s refreshStore) Delete(_ context.Context, key string) error {
	delete(s, key)
	return nil
}

func TestRefreshClientRecovery(t *testing.T) {
	for _, tc := range []struct {
		name         string
		priorTimeout bool
	}{
		{"client failure only", false},
		{"client failure after timeout", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				client, tr := protocolClient(t, "")
				ctx := t.Context()
				calls := 0
				repaired := false
				tr.reply = func(form url.Values) (int, string) {
					if form.Get("refresh_token") != "old" {
						t.Fatal("lost original refresh token")
					}
					if !repaired {
						return 401, `{"error":"invalid_client","error_description":"private"}`
					}
					return 200, `{"token_type":"Bearer","access_token":"new","expires_in":45,"refresh_token":"rotated"}`
				}
				key := make([]byte, 32)
				rand.Read(key)
				s, err := NewSessionsWithStore(refreshStore{}, "test", key, time.Minute, time.Hour,
					func(ctx context.Context, token string) (Tokens, error) {
						calls++
						if tc.priorTimeout && calls == 1 {
							return Tokens{}, context.DeadlineExceeded
						}
						return client.Refresh(ctx, token)
					})
				if err != nil {
					t.Fatal(err)
				}
				id, err := s.Create(ctx, Tokens{
					Subject: "user", AccessToken: "expired", RefreshToken: "old", ExpiresAt: time.Now(),
					LogoutBinding: "original-binding",
				})
				if err != nil {
					t.Fatal(err)
				}
				if tc.priorTimeout {
					if _, err := s.Get(ctx, id); !errors.Is(err, context.DeadlineExceeded) {
						t.Fatalf("timeout: %v", err)
					}
					time.Sleep(10 * time.Second)
				}
				if got, err := s.Get(ctx, id); err == nil || errors.Is(err, ErrNoSession) ||
					strings.Contains(err.Error(), "private") || got != (Tokens{}) {
					t.Fatal("client failure authorized, ended the session or leaked response data")
				}
				before := calls
				if _, err := s.Get(ctx, id); !errors.Is(err, errRefreshUnavailable) || calls != before {
					t.Fatal("client failure bypassed retry backoff")
				}
				repaired = true
				if tc.priorTimeout {
					time.Sleep(20 * time.Second) // 距首次超时恰好 30 秒，距客户端故障只有 20 秒。
					if _, err := s.Get(ctx, id); !errors.Is(err, ErrNoSession) || calls != 2 {
						t.Fatal("client failure extended uncertain refresh grace")
					}
					if _, err := s.Peek(ctx, id); !errors.Is(err, ErrNoSession) {
						t.Fatal("expired version not removed")
					}
					return
				}
				time.Sleep(31 * time.Second)
				got, err := s.Get(ctx, id)
				if err != nil || calls != 2 || got.Subject != "user" || got.AccessToken != "new" || got.RefreshToken != "rotated" {
					t.Fatalf("repair did not recover the original session: calls=%d err=%v", calls, err)
				}
				if stored, err := s.Peek(ctx, id); err != nil || stored.LogoutBinding != "original-binding" {
					t.Fatal("logout binding lost after session rotation")
				}
			})
		})
	}
}
