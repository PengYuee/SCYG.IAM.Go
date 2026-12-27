package iam

import (
	"context"
	"crypto/rsa"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/zitadel/oidc/v3/pkg/client"
	"github.com/zitadel/oidc/v3/pkg/client/rp"
	oidchttp "github.com/zitadel/oidc/v3/pkg/http"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"golang.org/x/oauth2"
)

type Client struct {
	web      oauth2.Config
	signer   jose.Signer
	api      signedClient
	keys     oidc.KeySet
	logout   string
	redirect string
}

// signedClient 为内省和服务取令牌提供相同的断言机制，分别持有各自的身份和签名密钥。
type signedClient struct {
	issuer, id string
	signer     jose.Signer
	endpoints  rp.Endpoints
	http       *http.Client
}

func (r signedClient) IntrospectionURL() string { return r.endpoints.IntrospectURL }
func (r signedClient) TokenEndpoint() string    { return r.endpoints.TokenURL }
func (r signedClient) HttpClient() *http.Client { return r.http }

func (r signedClient) AuthFn() (any, error) {
	assertion, err := signAssertion(r.issuer, r.id, r.signer)
	if err != nil {
		return nil, err
	}
	return oidchttp.FormAuthorization(func(form url.Values) {
		form.Set("client_id", r.id)
		client.ClientAssertionFormAuthorization(assertion)(form)
	}), nil
}

func assertionSigner(key *rsa.PrivateKey) (jose.Signer, error) {
	// 显式声明断言用途；无 typ 的签名会被 OpenIddict 拒绝 (ID2089)。
	options := new(jose.SignerOptions).WithType("client-authentication+jwt")
	return jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, options)
}

func signAssertion(issuer, id string, signer jose.Signer) (string, error) {
	assertion, err := client.SignedJWTProfileAssertion(id, []string{issuer}, time.Minute, signer)
	if err != nil {
		return "", errors.New("iam: cannot sign client assertion")
	}
	return assertion, nil
}

func accessTokenExpiry(token *oauth2.Token) (time.Time, error) {
	// IAM 返回令牌实际截止秒时不把传输耗时计入可用期，否则按 expires_in 处理。
	expiry := token.Expiry
	if raw := token.Extra("access_token_expires_at"); raw != nil {
		seconds, ok := raw.(float64)
		if !ok || seconds != float64(int64(seconds)) || seconds <= 0 || seconds > 253402300799 {
			return time.Time{}, errors.New("iam: invalid access token expiry")
		}
		expiry = time.Unix(int64(seconds), 0).UTC()
	}
	if token.AccessToken == "" || !strings.EqualFold(token.TokenType, "Bearer") || !time.Now().Before(expiry) {
		return time.Time{}, errors.New("iam: invalid access token response")
	}
	return expiry, nil
}

func secureURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.Fragment == ""
}

func backendHTTPClient(configured *http.Client) *http.Client {
	var hc http.Client
	if configured != nil {
		hc = *configured
	}
	if hc.Timeout == 0 {
		hc.Timeout = 10 * time.Second
	}
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &hc
}

func discoverEndpoints(ctx context.Context, issuer string, hc *http.Client) (rp.Endpoints, error) {
	discovery, err := client.Discover(ctx, issuer, hc)
	if err != nil {
		return rp.Endpoints{}, errors.New("iam: issuer discovery failed")
	}
	ep := rp.GetEndpoints(discovery)
	if !secureURL(ep.TokenURL) {
		return rp.Endpoints{}, errors.New("iam: missing or insecure discovery endpoint")
	}
	return ep, nil
}

// New 只从配置的 IAM 签发方发现端点。后端请求不跟随重定向，以免转发凭据。
func New(ctx context.Context, c Config) (*Client, error) {
	if !secureURL(c.Issuer) || !secureURL(c.RedirectURL) || (c.LogoutURL != "" && !secureURL(c.LogoutURL)) {
		return nil, errors.New("iam: HTTPS issuer and redirect URLs required")
	}
	if c.WebID == "" || c.APIID == "" || c.WebID == c.APIID || c.WebKey == nil || c.APIKey == nil ||
		c.WebKey.Validate() != nil || c.APIKey.Validate() != nil || c.WebKey.N.Cmp(c.APIKey.N) == 0 {
		return nil, errors.New("iam: independent Web and API credentials required")
	}
	web, err := assertionSigner(c.WebKey)
	if err != nil {
		return nil, errors.New("iam: invalid Web signing key")
	}
	api, err := assertionSigner(c.APIKey)
	if err != nil {
		return nil, errors.New("iam: invalid API signing key")
	}
	hc := backendHTTPClient(c.HTTPClient)
	ep, err := discoverEndpoints(ctx, c.Issuer, hc)
	if err != nil {
		return nil, err
	}
	for _, endpoint := range []string{ep.AuthURL, ep.IntrospectURL, ep.EndSessionURL, ep.JKWsURL} {
		if !secureURL(endpoint) {
			return nil, errors.New("iam: missing or insecure discovery endpoint")
		}
	}
	// 禁用自动探测：只使用表单断言，不尝试 Basic 认证或重发授权码。
	ep.AuthStyle = oauth2.AuthStyleInParams
	return &Client{
		web: oauth2.Config{
			ClientID: c.WebID, RedirectURL: c.RedirectURL, Endpoint: ep.Endpoint,
			Scopes: []string{oidc.ScopeOpenID},
		},
		signer:   web,
		api:      signedClient{issuer: c.Issuer, id: c.APIID, signer: api, endpoints: ep, http: hc},
		keys:     rp.NewRemoteKeySet(hc, ep.JKWsURL, rp.CacheTTL(5*time.Minute)),
		logout:   ep.EndSessionURL,
		redirect: c.LogoutURL,
	}, nil
}
