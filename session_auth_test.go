package iam

import (
	"context"
	"errors"
	"testing"
	"time"
)

func sessionUser() Principal {
	active := true
	return Principal{Active: true, SessionActive: &active, Subject: "user", ClientID: "web"}
}

func TestSessionsAuthenticateRace(t *testing.T) {
	for _, race := range []string{"expiry", "rotation", "conditional-delete"} {
		t.Run(race, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			a, b, _ := sessionPair(t, time.Minute, time.Hour, func(context.Context, string) (Tokens, error) {
				return rotatedTokens(), nil
			})
			expires := time.Now().Add(400 * time.Millisecond)
			id, err := a.Create(ctx, Tokens{AccessToken: "old-access", RefreshToken: "old-refresh", Subject: "user", ExpiresAt: expires})
			if err != nil {
				t.Fatal(err)
			}
			defer a.Delete(context.Background(), id)
			started, release := make(chan struct{}), make(chan struct{})
			pause := func() {
				close(started)
				select {
				case <-release:
				case <-ctx.Done():
				}
			}
			if race == "conditional-delete" {
				a.store = delayedSessionDelete{a.store, pause}
			}
			done := make(chan error, 1)
			go func() {
				calls := 0
				p, err := a.Authenticate(ctx, id, func(_ context.Context, token string) (Principal, error) {
					calls++
					if calls == 1 && token == "old-access" {
						if race != "conditional-delete" {
							pause()
						}
						return Principal{}, nil
					}
					if calls == 2 && token == "new-access" {
						return sessionUser(), nil
					}
					return Principal{}, errors.New("unexpected introspection")
				})
				if err == nil && (!p.User() || calls != 2) {
					err = errors.New("winner not authenticated")
				}
				done <- err
			}()
			select {
			case <-started:
			case err := <-done:
				t.Fatalf("missed the old token: %v", err)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			time.Sleep(time.Until(expires))
			if race != "expiry" {
				if got, err := b.Get(ctx, id); err != nil || got.AccessToken != "new-access" {
					t.Fatalf("second instance did not rotate: %v", err)
				}
			}
			close(release)
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if got, err := b.Peek(ctx, id); err != nil || got.RefreshToken != "new-refresh" {
				t.Fatalf("late invalidation erased the winner: %v", err)
			}
		})
	}
}

// 将实际 Redis 条件删除推迟到另一实例成功轮换之后。
type delayedSessionDelete struct {
	SessionStore
	pause func()
}

func (s delayedSessionDelete) DeleteVersion(ctx context.Context, key, old string) (bool, error) {
	s.pause()
	return s.SessionStore.DeleteVersion(ctx, key, old)
}

func TestSessionsAuthenticateDenial(t *testing.T) {
	signedOut := sessionUser()
	*signedOut.SessionActive = false
	for _, tc := range []struct {
		name    string
		p       Principal
		err     error
		removed bool
	}{
		{"revoked", Principal{}, nil, true},
		{"logout", signedOut, nil, true},
		{"missing status", Principal{Active: true}, nil, false},
		{"timeout", Principal{}, context.DeadlineExceeded, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b, id := sessionPair(t, time.Minute, time.Hour, func(context.Context, string) (Tokens, error) {
				return rotatedTokens(), nil
			})
			_, err := a.Authenticate(t.Context(), id, func(context.Context, string) (Principal, error) {
				return tc.p, tc.err
			})
			if err == nil || errors.Is(err, ErrNoSession) != tc.removed {
				t.Fatalf("unexpected authentication result: %v", err)
			}
			_, err = b.Peek(t.Context(), id)
			if tc.removed && !errors.Is(err, ErrNoSession) || !tc.removed && err != nil {
				t.Fatalf("unexpected stored session: %v", err)
			}
		})
	}
}
