package iam

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

const (
	authorID = "261dbc2b-1110-42e8-aa1c-3919e62d0eee"
	otherID  = "7188a4d0-ba41-4c58-9c95-839208339a98"
)

type profileTransport struct {
	t       *testing.T
	key     *rsa.PrivateKey
	tokens  atomic.Int32
	queries atomic.Int32
	token   func(*http.Request, int32) (int, string)
	query   func(*http.Request, int32) (int, string)
}

func profileClient(t *testing.T) (*ServiceClient, *profileTransport) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tr := &profileTransport{t: t, key: key}
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	issuer, _ := url.Parse(testIssuer)
	jar.SetCookies(issuer, []*http.Cookie{{Name: "session", Value: "user"}})
	c, err := NewServiceClient(t.Context(), ServiceConfig{
		Issuer: testIssuer, ClientID: "blog-service", PrivateKey: key,
		HTTPClient: &http.Client{Transport: tr, Jar: jar},
	})
	if err != nil {
		t.Fatal(err)
	}
	return c, tr
}

func (tr *profileTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Body != nil {
		defer req.Body.Close()
	}
	if req.Header.Get("Cookie") != "" {
		tr.t.Error("service request carried a user cookie")
	}
	status, body := 200, "[]"
	switch req.URL.String() {
	case testIssuer + ".well-known/openid-configuration":
		body = `{"issuer":"https://issuer.test/","token_endpoint":"https://issuer.test/token"}`
	case testIssuer + "token":
		n := tr.tokens.Add(1)
		if tr.token != nil {
			status, body = tr.token(req, n)
		} else {
			body = fmt.Sprintf(`{"token_type":"Bearer","access_token":"service-%d","expires_in":60}`, n)
		}
	case testIssuer + "api/v1/profiles/query":
		n := tr.queries.Add(1)
		if tr.query != nil {
			status, body = tr.query(req, n)
		}
	default:
		tr.t.Error("unexpected service endpoint")
		return nil, errors.New("unexpected endpoint")
	}
	return &http.Response{
		StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(strings.NewReader(body)),
	}, nil
}

func TestProfilesServiceCredentialsAndReuse(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, tr := profileClient(t)
		check := protocolTransport{t: t, seen: map[string]bool{}}
		tr.token = func(req *http.Request, n int32) (int, string) {
			if req.Method != "POST" || req.Header.Get("Authorization") != "" || req.ParseForm() != nil {
				t.Fatal("expected form authentication only")
			}
			check.checkAssertion(req.PostForm, "blog-service", tr.key)
			if !slices.Equal(req.PostForm["grant_type"], []string{"client_credentials"}) ||
				!slices.Equal(req.PostForm["scope"], []string{"profiles.read"}) ||
				req.PostForm.Has("resource") || req.PostForm.Has("application") {
				t.Fatal("expected client credentials for profiles.read without resource or application")
			}
			return 200, fmt.Sprintf(`{"token_type":"Bearer","access_token":"service-%d","scope":"profiles.read",
				"expires_in":600,"access_token_expires_at":%d}`, n, time.Now().Unix()+60)
		}
		ids := []string{otherID, authorID}
		var wantAuth string
		tr.query = func(req *http.Request, n int32) (int, string) {
			var body map[string][]string
			if req.Method != "POST" || req.Header.Get("Content-Type") != "application/json" ||
				req.Header.Get("Authorization") != wantAuth || json.NewDecoder(req.Body).Decode(&body) != nil ||
				len(body) != 1 || len(body["userIds"]) != 2 || !slices.Contains(body["userIds"], authorID) ||
				!slices.Contains(body["userIds"], otherID) {
				t.Fatal("expected authenticated profile query for both authors")
			}
			return 200, fmt.Sprintf(`[{"userId":"%s","displayName":"Author %d","avatar":null,"bio":null}]`, authorID, n)
		}
		query := func(auth, name string) {
			t.Helper()
			wantAuth = auth
			got, err := c.GetProfiles(t.Context(), ids)
			if err != nil || len(got) != 1 || got[0] != (Profile{UserID: authorID, DisplayName: name}) {
				t.Fatalf("expected current profile and omitted unknown ID, got %v, %v", got, err)
			}
		}
		query("Bearer service-1", "Author 1")
		time.Sleep(59 * time.Second)
		query("Bearer service-1", "Author 2")
		time.Sleep(time.Second) // 虚拟时间恰好到达实际截止秒，不能再按 expires_in 复用。
		query("Bearer service-2", "Author 3")
		if tr.tokens.Load() != 2 {
			t.Fatalf("token requests = %d, want 2", tr.tokens.Load())
		}
	})
}

func TestProfilesBatchLimits(t *testing.T) {
	c, tr := profileClient(t)
	ids := slices.Repeat([]string{authorID}, 101)
	for _, invalid := range [][]string{nil, ids, {authorID, strings.ReplaceAll(otherID, "-", "")}} {
		if _, err := c.GetProfiles(t.Context(), invalid); err == nil || tr.tokens.Load() != 0 || tr.queries.Load() != 0 {
			t.Fatal("invalid batch must be rejected before requesting a token or profiles")
		}
	}
	tr.query = func(*http.Request, int32) (int, string) {
		return 200, `[{"userId":"` + authorID + `","displayName":"Author","avatar":"https://issuer.test/avatars/a.png","bio":"Bio"}]`
	}
	got, err := c.GetProfiles(t.Context(), ids[:100])
	if err != nil || len(got) != 1 || got[0].UserID != authorID || got[0].Avatar == nil ||
		*got[0].Avatar != "https://issuer.test/avatars/a.png" || got[0].Bio == nil || *got[0].Bio != "Bio" {
		t.Fatalf("100 repeated IDs: got %v, %v", got, err)
	}
}

func TestProfilesRejectInvalidResponse(t *testing.T) {
	c, tr := profileClient(t)
	const author = `{"userId":"` + authorID + `","displayName":"Author"}`
	for _, body := range []string{
		`null`,
		`[` + author + `,` + author + `]`,
		`[` + author + `,{"userId":"` + otherID + `","displayName":"Other"}]`,
		`[{"userId":"` + authorID + `","displayName":"Author","avatar":"http://issuer.test/a.png"}]`,
	} {
		tr.query = func(*http.Request, int32) (int, string) { return 200, body }
		if got, err := c.GetProfiles(t.Context(), []string{authorID}); err == nil || len(got) != 0 {
			t.Fatalf("invalid response delivered: %s", body)
		}
	}
}

func TestProfilesRejectWrongScope(t *testing.T) {
	c, tr := profileClient(t)
	tr.token = func(*http.Request, int32) (int, string) {
		return 200, `{"token_type":"Bearer","access_token":"wrong","scope":"permissions.read","expires_in":60}`
	}
	if _, err := c.GetProfiles(t.Context(), []string{authorID}); err == nil || tr.queries.Load() != 0 {
		t.Fatal("wrong scope reached the profile endpoint")
	}
	tr.token = nil
	if _, err := c.GetProfiles(t.Context(), []string{authorID}); err != nil || tr.tokens.Load() != 2 || tr.queries.Load() != 1 {
		t.Fatalf("expected a new token after invalid scope: %v", err)
	}
}

func TestProfilesAuthorizationRecovery(t *testing.T) {
	for _, tc := range []struct {
		name      string
		reuse     bool
		status    int
		retry     int
		wantError bool
		nextToken string
	}{
		{"fresh 401", false, 401, 0, true, "Bearer service-2"},
		{"reused 401", true, 401, 200, false, "Bearer service-2"},
		{"repeated 401", true, 401, 401, true, "Bearer service-3"},
		{"fresh 403", false, 403, 0, true, "Bearer service-2"},
		{"reused 403", true, 403, 0, true, "Bearer service-2"},
		{"unavailable", true, 503, 0, true, "Bearer service-1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, tr := profileClient(t)
			ids := []string{authorID}
			if tc.reuse {
				if _, err := c.GetProfiles(t.Context(), ids); err != nil {
					t.Fatal(err)
				}
			}
			var attempts []string
			tr.query = func(req *http.Request, _ int32) (int, string) {
				attempts = append(attempts, req.Header.Get("Authorization"))
				if len(attempts) == 1 {
					return tc.status, "private"
				}
				if len(attempts) != 2 || tc.retry == 0 {
					t.Fatal("unexpected profile retry")
				}
				return tc.retry, "[]"
			}
			got, err := c.GetProfiles(t.Context(), ids)
			if (err != nil) != tc.wantError || err != nil && (len(got) != 0 || strings.Contains(err.Error(), "private")) {
				t.Fatalf("unexpected query result: %v, %v", got, err)
			}
			want := []string{"Bearer service-1"}
			if tc.retry != 0 {
				want = append(want, "Bearer service-2")
			}
			if !slices.Equal(attempts, want) || int(tr.tokens.Load()) != len(want) {
				t.Fatalf("wrong retry behavior: %d queries, %d token requests", len(attempts), tr.tokens.Load())
			}
			tr.query = func(req *http.Request, _ int32) (int, string) {
				if req.Header.Get("Authorization") != tc.nextToken {
					t.Fatal("next query used the wrong service token")
				}
				return 200, "[]"
			}
			if _, err := c.GetProfiles(t.Context(), ids); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func startProfileQuery(ctx context.Context, c *ServiceClient) <-chan error {
	done := make(chan error, 1)
	go func() {
		_, err := c.GetProfiles(ctx, []string{authorID})
		done <- err
	}()
	return done
}

func TestProfilesWaiterCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, tr := profileClient(t)
		release := make(chan struct{})
		tr.token = func(req *http.Request, _ int32) (int, string) {
			select {
			case <-release:
				return 200, `{"token_type":"Bearer","access_token":"shared","expires_in":60}`
			case <-req.Context().Done():
				return 503, ""
			}
		}
		leader := startProfileQuery(t.Context(), c)
		synctest.Wait()
		ctx, cancel := context.WithCancel(t.Context())
		waiter := startProfileQuery(ctx, c)
		other := startProfileQuery(t.Context(), c)
		synctest.Wait() // 取令牌仍被阻塞，两个等待者都已进入查询。
		if len(waiter) != 0 || len(other) != 0 || tr.tokens.Load() != 1 {
			t.Error("queries did not wait for a single token request")
		}
		cancel()
		synctest.Wait()
		select {
		case err := <-waiter:
			if !errors.Is(err, context.Canceled) {
				t.Errorf("canceled waiter: %v", err)
			}
		default:
			t.Error("canceled waiter blocked on the token request")
		}
		if len(leader) != 0 || len(other) != 0 || tr.queries.Load() != 0 {
			t.Error("waiter cancellation affected the in-flight request")
		}
		close(release)
		if a, b := <-leader, <-other; a != nil || b != nil || tr.tokens.Load() != 1 || tr.queries.Load() != 2 {
			t.Fatalf("remaining queries: %v, %v; want one shared token and two queries", a, b)
		}
	})
}

func TestProfilesTokenLeaderCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, tr := profileClient(t)
		tr.token = func(req *http.Request, n int32) (int, string) {
			if n == 1 {
				<-req.Context().Done()
				return 503, ""
			}
			return 200, `{"token_type":"Bearer","access_token":"replacement","expires_in":60}`
		}
		ctx, cancel := context.WithCancel(t.Context())
		leader := startProfileQuery(ctx, c)
		synctest.Wait()
		first := startProfileQuery(t.Context(), c)
		second := startProfileQuery(t.Context(), c)
		synctest.Wait()
		if tr.tokens.Load() != 1 || len(first) != 0 || len(second) != 0 {
			t.Error("waiters did not join the original token request")
		}
		cancel()
		if err := <-leader; !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled leader: %v", err)
		}
		if a, b := <-first, <-second; a != nil || b != nil || tr.tokens.Load() != 2 || tr.queries.Load() != 2 {
			t.Fatalf("waiters: %v, %v; want a single replacement request and two queries", a, b)
		}
	})
}

func TestProfilesTokenFailureSharedWithoutRetry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, tr := profileClient(t)
		release := make(chan struct{})
		tr.token = func(*http.Request, int32) (int, string) {
			<-release
			return 401, `{"error":"invalid_client"}`
		}
		leader := startProfileQuery(t.Context(), c)
		synctest.Wait()
		waiter := startProfileQuery(t.Context(), c)
		synctest.Wait()
		close(release)
		if a, b := <-leader, <-waiter; a == nil || b == nil || tr.tokens.Load() != 1 || tr.queries.Load() != 0 {
			t.Fatalf("ordinary token failure must reach both callers without retry: %v, %v", a, b)
		}
		tr.token = nil
		if _, err := c.GetProfiles(t.Context(), []string{authorID}); err != nil ||
			tr.tokens.Load() != 2 || tr.queries.Load() != 1 {
			t.Fatalf("next request must recover with a new token: %v", err)
		}
	})
}

func TestProfilesLateRejectionKeepsReplacement(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, tr := profileClient(t)
		release := make(chan struct{})
		tr.query = func(req *http.Request, n int32) (int, string) {
			switch n {
			case 1:
				<-release
				return 403, ""
			case 2:
				return 401, ""
			default:
				if req.Header.Get("Authorization") != "Bearer service-2" {
					t.Error("expected replacement token")
				}
				return 200, "[]"
			}
		}
		slow := startProfileQuery(t.Context(), c)
		synctest.Wait()
		// 后发的查询先收到 401，并在旧令牌的 403 返回前完成换取。
		_, err := c.GetProfiles(t.Context(), []string{authorID})
		close(release)
		if slowErr := <-slow; err != nil || slowErr == nil {
			t.Fatalf("replacement: %v, late rejection: %v", err, slowErr)
		}
		if _, err := c.GetProfiles(t.Context(), []string{authorID}); err != nil || tr.tokens.Load() != 2 || tr.queries.Load() != 4 {
			t.Fatalf("late rejection discarded the replacement: %v", err)
		}
	})
}
