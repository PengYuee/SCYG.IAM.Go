package iam

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"golang.org/x/oauth2"
)

const testIssuer = "https://issuer.test/"

// 只替换 HTTP 传输。请求编码、签名、JWKS 取钥与 ID Token 验证都由实际依赖执行。
type protocolTransport struct {
	t             *testing.T
	web, api, iam *rsa.PrivateKey
	seen          map[string]bool
	reply         func(url.Values) (int, string)
}

func protocolClient(t *testing.T, logoutURL string) (*Client, *protocolTransport) {
	t.Helper()
	key := func() *rsa.PrivateKey {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	tr := &protocolTransport{t: t, web: key(), api: key(), iam: key(), seen: map[string]bool{}}
	c, err := New(t.Context(), Config{
		Issuer: testIssuer, WebID: "web", APIID: "api", WebKey: tr.web, APIKey: tr.api,
		RedirectURL: "https://app.test/callback", LogoutURL: logoutURL,
		HTTPClient: &http.Client{Transport: tr},
	})
	if err != nil {
		t.Fatal(err)
	}
	return c, tr
}

func (tr *protocolTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	status, body := 200, ""
	switch req.URL.String() {
	case testIssuer + ".well-known/openid-configuration":
		body = `{"issuer":"https://issuer.test/","authorization_endpoint":"https://issuer.test/authorize",
			"jwks_uri":"https://issuer.test/keys","token_endpoint":"https://issuer.test/token",
			"introspection_endpoint":"https://issuer.test/inspect","end_session_endpoint":"https://issuer.test/logout"}`
	case testIssuer + "keys":
		keys, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &tr.iam.PublicKey, Use: "sig", Algorithm: "RS256"}}})
		if err != nil {
			return nil, err
		}
		body = string(keys)
	case testIssuer + "token", testIssuer + "inspect":
		defer req.Body.Close()
		if req.Method != "POST" || req.Header.Get("Authorization") != "" || req.ParseForm() != nil {
			tr.t.Fatal("expected form authentication only")
		}
		id, key := "web", tr.web
		if req.URL.Path == "/inspect" {
			id, key = "api", tr.api
			if req.PostForm.Get("token") != "opaque" {
				tr.t.Fatal("access token not passed verbatim")
			}
		}
		tr.checkAssertion(req.PostForm, id, key)
		status, body = tr.reply(req.PostForm)
	default:
		return nil, errors.New("unexpected endpoint")
	}
	return &http.Response{
		StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(strings.NewReader(body)),
	}, nil
}

func (tr *protocolTransport) checkAssertion(form url.Values, id string, key *rsa.PrivateKey) {
	if form.Get("client_id") != id || form.Has("client_secret") ||
		form.Get("client_assertion_type") != oidc.ClientAssertionTypeJWTAssertion {
		tr.t.Fatal("wrong client authentication")
	}
	signed, err := jwt.ParseSigned(form.Get("client_assertion"), []jose.SignatureAlgorithm{jose.RS256})
	var claims jwt.Claims
	if err != nil || signed.Claims(&key.PublicKey, &claims) != nil ||
		signed.Headers[0].ExtraHeaders[jose.HeaderType] != "client-authentication+jwt" ||
		claims.Subject != id || claims.Issuer != id || len(claims.Audience) != 1 ||
		claims.Audience[0] != testIssuer || claims.ID == "" || tr.seen[claims.ID] ||
		claims.IssuedAt == nil || claims.Expiry == nil || *claims.Expiry-*claims.IssuedAt != 60 {
		tr.t.Fatal("invalid, reused or incorrectly signed client assertion")
	}
	tr.seen[claims.ID] = true
}

func (tr *protocolTransport) idToken(nonce string) string {
	tr.t.Helper()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: tr.iam}, nil)
	if err != nil {
		tr.t.Fatal(err)
	}
	claims := oidc.NewIDTokenClaims(testIssuer, "user", []string{"web"}, time.Now().Add(time.Minute), time.Now(), nonce, "", nil, "web", 0)
	id, err := jwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		tr.t.Fatal(err)
	}
	return id
}

func TestProtocolLoginAndRefresh(t *testing.T) {
	c, tr := protocolClient(t, "https://app.test/")
	ctx := t.Context()
	location, p, err := c.Login()
	u, parseErr := url.Parse(location)
	if err != nil || parseErr != nil || u.Path != "/authorize" || p.State == "" || p.Nonce == "" ||
		len(u.Query()["scope"]) != 1 || u.Query().Get("scope") != "openid" ||
		u.Query().Get("state") != p.State || u.Query().Get("nonce") != p.Nonce ||
		u.Query().Get("code_challenge_method") != "S256" || u.Query().Get("code_challenge") != oauth2.S256ChallengeFromVerifier(p.Verifier) {
		t.Fatal("invalid authorization URL")
	}
	query := url.Values{"code": {"authorization-code"}, "state": {p.State}}
	if _, err := c.Exchange(ctx, query, Pending{Nonce: p.Nonce, Verifier: p.Verifier, State: "wrong"}); err == nil || len(tr.seen) != 0 {
		t.Fatal("invalid state reached token endpoint")
	}
	id := tr.idToken(p.Nonce)
	tr.reply = func(form url.Values) (int, string) {
		if form.Get("grant_type") != "authorization_code" || form.Get("code_verifier") != p.Verifier ||
			form.Get("code") != query.Get("code") || form.Get("redirect_uri") != "https://app.test/callback" {
			t.Fatal("invalid code exchange form")
		}
		return 200, `{"token_type":"Bearer","access_token":"opaque","expires_in":45,"refresh_token":"old","logout_binding":"login-binding","id_token":"` + id + `"}`
	}
	bad := p
	bad.Nonce = "wrong"
	if _, err := c.Exchange(ctx, query, bad); err == nil || strings.Contains(err.Error(), p.Nonce) {
		t.Fatal("nonce mismatch accepted or disclosed")
	}
	before := time.Now()
	tokens, err := c.Exchange(ctx, query, p)
	if err != nil || tokens.Subject != "user" || tokens.IDToken != id || tokens.AccessToken != "opaque" || !tokens.ExpiresAt.After(time.Now()) {
		t.Fatal("valid ID token exchange failed")
	}
	if tokens.LogoutBinding != "login-binding" {
		t.Fatal("code exchange lost the logout binding")
	}
	if tokens.ExpiresAt.Before(before.Add(45*time.Second)) || tokens.ExpiresAt.After(time.Now().Add(45*time.Second)) {
		t.Fatal("missing absolute expiry must fall back to expires_in")
	}
	tr.reply = func(form url.Values) (int, string) {
		if form.Get("grant_type") != "refresh_token" || form.Get("refresh_token") != "old" {
			t.Fatal("invalid refresh form")
		}
		return 200, `{"token_type":"Bearer","access_token":"new","expires_in":45,"refresh_token":"rotated"}`
	}
	before = time.Now()
	next, err := c.Refresh(ctx, tokens.RefreshToken)
	if err != nil || next.AccessToken != "new" || next.RefreshToken != "rotated" || next.IDToken != "" {
		t.Fatal("rotation without new ID token failed")
	}
	if next.ExpiresAt.Before(before.Add(45*time.Second)) || next.ExpiresAt.After(time.Now().Add(45*time.Second)) {
		t.Fatal("refresh missing absolute expiry must fall back to expires_in")
	}
	for _, response := range []string{
		`{"token_type":"Bearer","access_token":"new","expires_in":45}`,
		`{"token_type":"Bearer","access_token":"new","expires_in":45,"refresh_token":"old"}`,
	} {
		tr.reply = func(url.Values) (int, string) { return 200, response }
		if got, err := c.Refresh(ctx, "old"); err == nil || errors.Is(err, ErrRefreshRejected) || got != (Tokens{}) {
			t.Fatal("missing rotation must not replace the session or imply revocation")
		}
	}
	tr.reply = func(url.Values) (int, string) { return 400, `{"error":"invalid_grant","error_description":"private"}` }
	if _, err := c.Refresh(ctx, "old"); !errors.Is(err, ErrRefreshRejected) || strings.Contains(err.Error(), "private") {
		t.Fatal("refresh rejection not classified or leaked")
	}
	tr.reply = func(url.Values) (int, string) { return 503, "private" }
	if _, err := c.Refresh(ctx, "old"); err == nil || errors.Is(err, ErrRefreshRejected) || strings.Contains(err.Error(), "private") {
		t.Fatal("server error treated as rejection or leaked")
	}
	for _, hint := range []string{id, ""} {
		location, err := c.LogoutURL(hint)
		u, parseErr := url.Parse(location)
		if err != nil || parseErr != nil || u.Path != "/logout" || u.Query().Get("client_id") != "web" ||
			u.Query().Get("id_token_hint") != hint || u.Query().Get("post_logout_redirect_uri") != "https://app.test/" {
			t.Fatal("invalid end session URL")
		}
	}
}

func TestProtocolExchangeWithoutRefreshToken(t *testing.T) {
	c, tr := protocolClient(t, "")
	_, pending, err := c.Login()
	if err != nil {
		t.Fatal(err)
	}
	id := tr.idToken(pending.Nonce)
	expiry := time.Now().Add(time.Minute).Truncate(time.Second)
	tr.reply = func(url.Values) (int, string) {
		return 200, `{"token_type":"Bearer","access_token":"opaque","expires_in":600,"access_token_expires_at":` +
			strconv.FormatInt(expiry.Unix(), 10) + `,"id_token":"` + id + `"}`
	}
	query := url.Values{"code": {"authorization-code"}, "state": {pending.State}}
	got, err := c.Exchange(t.Context(), query, pending)
	if err != nil || got.Subject != "user" || got.IDToken != id || got.AccessToken != "opaque" ||
		got.RefreshToken != "" || got.LogoutBinding != "" || !got.ExpiresAt.Equal(expiry) {
		t.Fatalf("wrong online-only exchange result or expiry: %v, %v", got.ExpiresAt, err)
	}
	tr.reply = func(url.Values) (int, string) {
		t.Fatal("empty refresh token reached IAM")
		return 0, ""
	}
	if _, err := c.Refresh(t.Context(), got.RefreshToken); !errors.Is(err, ErrRefreshRejected) {
		t.Fatalf("missing refresh token: %v", err)
	}
}

func TestProtocolLogoutWithoutRedirect(t *testing.T) {
	c, _ := protocolClient(t, "")
	for _, hint := range []string{"identity", ""} {
		location, err := c.LogoutURL(hint)
		u, parseErr := url.Parse(location)
		if err != nil || parseErr != nil || u.Scheme != "https" || u.Host != "issuer.test" || u.Path != "/logout" ||
			u.Query().Get("client_id") != "web" || u.Query().Has("post_logout_redirect_uri") ||
			u.Query().Has("id_token_hint") != (hint != "") || u.Query().Get("id_token_hint") != hint {
			t.Fatal("logout without a registered redirect must stay at IAM")
		}
	}
}

func TestProtocolRefreshAbsoluteExpiry(t *testing.T) {
	c, tr := protocolClient(t, "https://app.test/")
	expiry := time.Now().Add(time.Minute).Truncate(time.Second)
	seconds := strconv.FormatInt(expiry.Unix(), 10)
	for _, tc := range []struct {
		name, value string
		valid       bool
	}{
		{"valid", seconds, true},
		{"expired", strconv.FormatInt(time.Now().Add(-time.Minute).Unix(), 10), false},
		{"fraction", seconds + ".5", false},
		{"string", `"` + seconds + `"`, false},
		{"milliseconds", seconds + "000", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr.reply = func(url.Values) (int, string) {
				return 200, `{"token_type":"Bearer","access_token":"new","refresh_token":"rotated","expires_in":600,"access_token_expires_at":` + tc.value + `}`
			}
			got, err := c.Refresh(t.Context(), "old")
			if tc.valid {
				if err != nil || !got.ExpiresAt.Equal(expiry) || got.RefreshToken != "rotated" {
					t.Fatalf("wrong refresh expiry: %v, %v", got.ExpiresAt, err)
				}
			} else if err == nil || errors.Is(err, ErrRefreshRejected) || got != (Tokens{}) {
				t.Fatalf("invalid expiry must not fall back to expires_in or imply revocation: %v", err)
			}
		})
	}
}

func TestProtocolIntrospection(t *testing.T) {
	c, tr := protocolClient(t, "https://app.test/")
	inspect := func(body string) (Principal, error) {
		tr.reply = func(url.Values) (int, string) { return 200, body }
		return c.Introspect(t.Context(), "opaque")
	}
	const active = `{"active":true,"iss":"https://issuer.test/","token_type":"Bearer","aud":"api",`
	const user = active + `"client_id":"web","sub":"user","session_active":true`
	for _, tc := range []struct {
		value string
		want  []string
	}{
		{`[]`, nil}, {`"read"`, []string{"read"}}, {`["read","edit"]`, []string{"read", "edit"}},
	} {
		p, err := inspect(user + `,"permissions":` + tc.value + `}`)
		if err != nil || !p.User() || !slices.Equal(tc.want, p.Permissions) || p.Allows("read") != (len(tc.want) > 0) ||
			p.Allows("reader") || p.CanSync("iam-sync", "permissions.read") {
			t.Fatal("wrong permissions or user identity")
		}
	}
	admin, err := inspect(user + `,"all_permissions":true}`)
	if err != nil || !admin.Allows("new.action") {
		t.Fatal("missing administrator permissions")
	}
	for _, body := range []string{
		`{"active":false}`, strings.Replace(user, `:true,"iss"`, `:false,"iss"`, 1) + `}`,
		strings.Replace(user, `"session_active":true`, `"session_active":false`, 1) + `,"all_permissions":true}`,
		active + `"client_id":"web","sub":"user"}`,
	} {
		p, err := inspect(body)
		if err != nil || p.User() || p.Allows("edit") || p.CanSync("iam-sync", "permissions.read") {
			t.Fatal("inactive or missing session authorized")
		}
	}
	for _, body := range []string{
		strings.Replace(user, `"api"`, `["api","other"]`, 1) + `}`,
		strings.Replace(user, `issuer.test`, `other.test`, 1) + `}`,
		strings.Replace(user, `Bearer`, `refresh_token`, 1) + `}`,
		user + `,"token_usage":"refresh_token"}`, user + `,"all_permissions":"true"}`,
	} {
		if p, err := inspect(body); err == nil || p.Active {
			t.Fatal("invalid introspection accepted")
		}
	}
	machine, err := inspect(active + `"client_id":"iam-sync","sub":"iam-sync","scope":"permissions.read"}`)
	if err != nil || !machine.CanSync("iam-sync", "permissions.read") || machine.CanSync("other", "permissions.read") ||
		machine.CanSync("iam-sync", "other") || machine.User() || machine.Allows("edit") {
		t.Fatal("wrong machine scope or identity")
	}
}
