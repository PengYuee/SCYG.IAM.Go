package iam

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestSessionsCanceledOwner(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	a, b, id := sessionPair(t, time.Minute, time.Hour, func(request context.Context, _ string) (Tokens, error) {
		cancel() // IAM 已换发，发起请求的浏览器在返回前断开。
		if _, ok := request.Deadline(); !ok || request.Err() != nil {
			return Tokens{}, errors.New("refresh needs its own bounded lifetime")
		}
		return rotatedTokens(), nil
	})
	if _, err := a.Get(ctx, id); err != nil {
		t.Fatal(err)
	}
	if got, err := b.Peek(t.Context(), id); err != nil || got.RefreshToken != "new-refresh" {
		t.Fatalf("canceled owner dropped the rotation: %v", err)
	}
}

// 在提交前或提交后丢失第一次写回的响应。抢占租约和重试仍使用真实 Redis。
type interruptedSessionWrite struct {
	SessionStore
	committed bool
	writes    int
	old, next string
}

func (s *interruptedSessionWrite) Replace(ctx context.Context, key, old, next string, until time.Time) (bool, error) {
	s.writes++
	switch s.writes {
	case 2:
		s.old, s.next = old, next
		if s.committed {
			if ok, err := s.SessionStore.Replace(ctx, key, old, next, until); err != nil || !ok {
				return ok, err
			}
		}
		return false, context.DeadlineExceeded
	case 3:
		if old != s.old || next != s.next {
			return false, errors.New("retry changed the CAS arguments")
		}
	}
	return s.SessionStore.Replace(ctx, key, old, next, until)
}

func TestSessionsRetryConditionalWrite(t *testing.T) {
	for _, committed := range []bool{false, true} {
		calls := 0
		a, b, id := sessionPair(t, time.Minute, time.Hour, func(context.Context, string) (Tokens, error) {
			calls++
			return rotatedTokens(), nil
		})
		store := &interruptedSessionWrite{SessionStore: a.store, committed: committed}
		a.store = store
		if got, err := a.Get(t.Context(), id); err != nil || got.AccessToken != "new-access" {
			t.Fatalf("committed=%t: %v", committed, err)
		}
		if got, err := b.Peek(t.Context(), id); err != nil || got.RefreshToken != "new-refresh" || calls != 1 || store.writes != 3 {
			t.Fatalf("committed=%t: refreshes=%d writes=%d err=%v", committed, calls, store.writes, err)
		}
	}
}

func TestSessionsRefreshGrace(t *testing.T) {
	ctx := t.Context()
	calls := 0
	a, b, id := sessionPair(t, time.Minute, time.Hour, func(context.Context, string) (Tokens, error) {
		calls++
		return Tokens{}, context.DeadlineExceeded
	})
	if _, err := a.Get(ctx, id); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	key := a.key(id)
	record, version, err := b.load(ctx, key)
	if err != nil || record.FirstAttempt.IsZero() {
		t.Fatalf("missing first attempt time: %v", err)
	}
	// 将首次尝试移到宽限期末段，下一次失败不应再给旧令牌 30 秒。
	record.FirstAttempt = time.Now().Add(-28 * time.Second)
	record.RetryAfter = time.Time{}
	value, err := b.seal(key, record)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := b.store.Replace(ctx, key, version, value, record.Expires); err != nil || !ok {
		t.Fatalf("set initial attempt time: %v", err)
	}
	if _, err := b.Get(ctx, id); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("retry within grace: %v", err)
	}
	time.Sleep(time.Until(record.FirstAttempt.Add(30 * time.Second)))
	if _, err := a.Get(ctx, id); !errors.Is(err, ErrNoSession) || calls != 2 {
		t.Fatalf("expired grace: refreshes=%d err=%v", calls, err)
	}
}
