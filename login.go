package iam

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"net/url"
	"strings"

	"github.com/zitadel/oidc/v3/pkg/client"
	"github.com/zitadel/oidc/v3/pkg/client/rp"
	oidchttp "github.com/zitadel/oidc/v3/pkg/http"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"golang.org/x/oauth2"
)

func (c *Client) Login() (string, Pending, error) {
	p := Pending{State: rand.Text(), Nonce: rand.Text(), Verifier: oauth2.GenerateVerifier()}
	location := c.web.AuthCodeURL(p.State,
		oauth2.S256ChallengeOption(p.Verifier),
		oauth2.SetAuthURLParam("nonce", p.Nonce))
	return location, p, nil
}

func (c *Client) Exchange(ctx context.Context, query url.Values, p Pending) (Tokens, error) {
	if p.State == "" || p.Nonce == "" || p.Verifier == "" || len(query["state"]) != 1 ||
		subtle.ConstantTimeCompare([]byte(query.Get("state")), []byte(p.State)) != 1 ||
		query.Has("error") || len(query["code"]) != 1 || query.Get("code") == "" ||
		query.Has("iss") && (len(query["iss"]) != 1 || query.Get("iss") != c.api.issuer) {
		return Tokens{}, errors.New("iam: invalid authorization callback")
	}
	assertion, err := signAssertion(c.api.issuer, c.web.ClientID, c.signer)
	if err != nil {
		return Tokens{}, err
	}
	opts := append(client.ClientAssertionCodeOptions(assertion), oauth2.VerifierOption(p.Verifier))
	ctx = context.WithValue(ctx, oauth2.HTTPClient, c.api.http)
	token, err := c.web.Exchange(ctx, query.Get("code"), opts...)
	if err != nil {
		// 上游错误可能包含请求参数或整个响应体，不直接返回。
		return Tokens{}, errors.New("iam: authorization code exchange failed")
	}
	return c.tokens(ctx, token, p.Nonce)
}

// 客户端认证失败时，本次刷新确定没有兑换用户令牌。
var errRefreshClientAuth = errors.New("iam: refresh client authentication failed")

// Refresh 显式传入 client_id 和短期断言，不使用库默认的一小时断言。
func (c *Client) Refresh(ctx context.Context, refreshToken string) (Tokens, error) {
	if strings.TrimSpace(refreshToken) == "" {
		return Tokens{}, ErrRefreshRejected
	}
	assertion, err := signAssertion(c.api.issuer, c.web.ClientID, c.signer)
	if err != nil {
		return Tokens{}, errRefreshClientAuth
	}
	req := rp.RefreshTokenRequest{
		GrantType:           oidc.GrantTypeRefreshToken,
		RefreshToken:        refreshToken,
		ClientID:            c.web.ClientID,
		ClientAssertion:     assertion,
		ClientAssertionType: oidc.ClientAssertionTypeJWTAssertion,
	}
	token, err := client.CallTokenEndpoint(ctx, req, c.api)
	if err != nil {
		var response *oidc.Error
		if errors.As(err, &response) {
			switch response.ErrorType {
			case oidc.InvalidGrant:
				return Tokens{}, ErrRefreshRejected
			case oidc.InvalidClient:
				return Tokens{}, errRefreshClientAuth
			}
		}
		return Tokens{}, errors.New("iam: token refresh failed")
	}
	if strings.TrimSpace(token.RefreshToken) == "" || token.RefreshToken == refreshToken {
		return Tokens{}, errors.New("iam: refresh token not rotated")
	}
	return c.tokens(ctx, token, "")
}

func (c *Client) tokens(ctx context.Context, token *oauth2.Token, nonce string) (Tokens, error) {
	expiry, err := accessTokenExpiry(token)
	if err != nil {
		return Tokens{}, err
	}
	result := Tokens{AccessToken: token.AccessToken, RefreshToken: token.RefreshToken, ExpiresAt: expiry}
	// 刷新时可以省略 ID Token；会话层保留原主体，若返回新主体则须与原主体一致。
	if nonce == "" && token.Extra("id_token") == nil {
		return result, nil
	}
	id, ok := token.Extra("id_token").(string)
	if !ok || id == "" {
		return Tokens{}, errors.New("iam: missing ID token")
	}
	verifier := rp.NewIDTokenVerifier(c.api.issuer, c.web.ClientID, c.keys,
		rp.WithNonce(func(context.Context) string { return nonce }))
	claims, err := rp.VerifyTokens[*oidc.IDTokenClaims](ctx, token.AccessToken, id, verifier)
	if errors.Is(err, oidc.ErrNonceInvalid) {
		return Tokens{}, errors.New("iam: ID token challenge mismatch")
	}
	if err != nil {
		return Tokens{}, errors.New("iam: ID token verification failed")
	}
	result.IDToken, result.Subject = id, claims.Subject
	if nonce != "" {
		result.LogoutBinding, _ = token.Extra("logout_binding").(string)
	}
	return result, nil
}

// LogoutURL 让浏览器携带 SSO Cookie 访问退出端点。存储故障时仍可不带提示发起退出。
func (c *Client) LogoutURL(idToken string) (string, error) {
	endpoint, err := url.Parse(c.logout)
	if err != nil {
		return "", errors.New("iam: invalid end session endpoint")
	}
	params, err := oidchttp.URLEncodeParams(&oidc.EndSessionRequest{
		ClientID: c.web.ClientID, IdTokenHint: idToken, PostLogoutRedirectURI: c.redirect,
	}, client.Encoder)
	if err != nil {
		return "", errors.New("iam: end session request failed")
	}
	query := endpoint.Query()
	for key := range params {
		if value := params.Get(key); value != "" {
			query.Set(key, value)
		}
	}
	endpoint.RawQuery = query.Encode()
	return endpoint.String(), nil
}
