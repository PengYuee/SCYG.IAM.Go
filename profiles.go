package iam

import (
	"bytes"
	"context"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/zitadel/oidc/v3/pkg/client"
	oidchttp "github.com/zitadel/oidc/v3/pkg/http"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"golang.org/x/oauth2"
)

const profileScope = "profiles.read"

// ServiceConfig 使用独立的应用服务身份，不与登录客户端、内省或权限同步共用凭据。
type ServiceConfig struct {
	Issuer, ClientID string
	PrivateKey       *rsa.PrivateKey
	HTTPClient       *http.Client
}

// ServiceClient 可由同一服务身份的请求并发复用。只缓存短期访问令牌，不缓存资料。
type ServiceClient struct {
	service  signedClient
	queryURL string

	mu      sync.Mutex
	token   *oauth2.Token
	pending *tokenRequest
}

type tokenRequest struct {
	done      chan struct{}
	token     *oauth2.Token
	err       error
	abandoned bool
}

// Profile 仅包含跨应用可展示的资料。Avatar 为绝对 HTTPS 地址或 nil。
type Profile struct {
	UserID      string  `json:"userId"`
	DisplayName string  `json:"displayName"`
	Avatar      *string `json:"avatar"`
	Bio         *string `json:"bio"`
}

// NewServiceClient 只依赖发现文档中的令牌端点。资料查询始终发往签发方的 HTTPS 源。
func NewServiceClient(ctx context.Context, c ServiceConfig) (*ServiceClient, error) {
	if !secureURL(c.Issuer) {
		return nil, errors.New("iam: HTTPS issuer required")
	}
	if strings.TrimSpace(c.ClientID) == "" || c.PrivateKey == nil || c.PrivateKey.Validate() != nil {
		return nil, errors.New("iam: profile service credentials required")
	}
	signer, err := assertionSigner(c.PrivateKey)
	if err != nil {
		return nil, errors.New("iam: invalid profile service signing key")
	}
	hc := backendHTTPClient(c.HTTPClient)
	hc.Jar = nil // 即使调用方为 HTTP 客户端配置了 Cookie，也不带入用户会话。
	ep, err := discoverEndpoints(ctx, c.Issuer, hc)
	if err != nil {
		return nil, err
	}
	issuer, _ := url.Parse(c.Issuer)
	return &ServiceClient{
		service:  signedClient{issuer: c.Issuer, id: c.ClientID, signer: signer, endpoints: ep, http: hc},
		queryURL: issuer.ResolveReference(&url.URL{Path: "/api/v1/profiles/query"}).String(),
	}, nil
}

// GetProfiles 按后端已知的 1～100 个用户 ID 查询公开资料。结果按 UserID 关联，未找到的用户不返回。
func (c *ServiceClient) GetProfiles(ctx context.Context, userIDs []string) ([]Profile, error) {
	if len(userIDs) == 0 || len(userIDs) > 100 {
		return nil, errors.New("iam: profile query requires 1 to 100 user IDs")
	}
	requested := make(map[uuid.UUID]bool, len(userIDs))
	for _, raw := range userIDs {
		id, err := uuid.Parse(raw)
		if len(raw) != 36 || err != nil {
			return nil, errors.New("iam: invalid profile user ID")
		}
		requested[id] = true
	}
	body, err := json.Marshal(struct {
		UserIDs []string `json:"userIds"`
	}{userIDs})
	if err != nil {
		return nil, errors.New("iam: cannot encode profile query")
	}
	for attempt := 0; ; attempt++ {
		token, reused, err := c.accessToken(ctx)
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.queryURL, bytes.NewReader(body))
		if err != nil {
			return nil, errors.New("iam: cannot create profile query")
		}
		req.Header.Set("Content-Type", "application/json")
		token.SetAuthHeader(req)
		resp, err := c.service.http.Do(req)
		if err != nil {
			return nil, errors.New("iam: profile query failed")
		}
		if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
			c.invalidate(token)
			// 403 可能是应用授权版本已变化。本次拒绝不重试，下次查询重新申请。
			if resp.StatusCode == http.StatusUnauthorized && reused && attempt == 0 {
				resp.Body.Close()
				continue
			}
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("iam: profile query returned HTTP %d", resp.StatusCode)
		}
		return decodeProfiles(resp.Body, requested)
	}
}

func decodeProfiles(body io.Reader, requested map[uuid.UUID]bool) ([]Profile, error) {
	data, err := io.ReadAll(io.LimitReader(body, oidchttp.MaxResponseBodySize+1))
	if err != nil || int64(len(data)) > oidchttp.MaxResponseBodySize {
		return nil, errors.New("iam: cannot read profile response")
	}
	var profiles []Profile
	if json.Unmarshal(data, &profiles) != nil || profiles == nil {
		return nil, errors.New("iam: invalid profile response")
	}
	for _, p := range profiles {
		id, err := uuid.Parse(p.UserID)
		if err != nil || len(p.UserID) != 36 || !requested[id] || strings.TrimSpace(p.DisplayName) == "" ||
			p.Avatar != nil && !secureURL(*p.Avatar) {
			return nil, errors.New("iam: invalid public profile")
		}
		delete(requested, id)
	}
	return profiles, nil
}

func (c *ServiceClient) accessToken(ctx context.Context) (*oauth2.Token, bool, error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, false, err
		}
		c.mu.Lock()
		if token := c.token; token != nil && time.Now().Before(token.Expiry) {
			c.mu.Unlock()
			return token, true, nil
		}
		pending := c.pending
		if pending == nil {
			pending = &tokenRequest{done: make(chan struct{})}
			c.pending = pending
			c.mu.Unlock()

			// 网络请求不占锁。关闭 done 后等待者才能读取本轮结果。
			pending.token, pending.err = c.requestToken(ctx)
			pending.abandoned = pending.err != nil && ctx.Err() != nil
			c.mu.Lock()
			c.token = pending.token
			c.pending = nil
			close(pending.done)
			c.mu.Unlock()
			if pending.abandoned {
				return nil, false, ctx.Err()
			}
			return pending.token, false, pending.err
		}
		c.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, false, ctx.Err()
		case <-pending.done:
			// 仅发起者取消时重新竞争申请资格，不重试普通取令牌失败。
			if pending.abandoned {
				continue
			}
			return pending.token, false, pending.err
		}
	}
}

func (c *ServiceClient) requestToken(ctx context.Context) (*oauth2.Token, error) {
	auth, err := c.service.AuthFn()
	if err != nil {
		return nil, err
	}
	token, err := client.CallTokenEndpointWithAuthFn(ctx, oidc.ClientCredentialsRequest{
		GrantType: oidc.GrantTypeClientCredentials,
		Scope:     oidc.SpaceDelimitedArray{profileScope},
	}, auth, c.service)
	if err != nil {
		return nil, errors.New("iam: profile service token request failed")
	}
	expiry, err := accessTokenExpiry(token)
	if err != nil {
		return nil, err
	}
	if scope := token.Extra("scope"); scope != nil && scope != profileScope {
		return nil, errors.New("iam: unexpected profile service scope")
	}
	return &oauth2.Token{AccessToken: token.AccessToken, TokenType: "Bearer", Expiry: expiry}, nil
}

func (c *ServiceClient) invalidate(token *oauth2.Token) {
	c.mu.Lock()
	defer c.mu.Unlock()
	// 迟到的拒绝响应不得清除其他请求刚获取的令牌。
	if c.token == token {
		c.token = nil
	}
}
