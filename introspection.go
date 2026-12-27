package iam

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"github.com/zitadel/oidc/v3/pkg/client/rs"
	"github.com/zitadel/oidc/v3/pkg/oidc"
)

// OpenIddict 可能将单项声明写成字符串，多项写成数组。不能按空格拆分权限编码。
type permissionList []string

func (p *permissionList) UnmarshalJSON(raw []byte) error {
	if len(raw) > 0 && raw[0] == '"' {
		var code string
		if err := json.Unmarshal(raw, &code); err != nil {
			return err
		}
		*p = permissionList{code}
		return nil
	}
	return json.Unmarshal(raw, (*[]string)(p))
}

type introspection struct {
	Active         *bool                    `json:"active"`
	SessionActive  *bool                    `json:"session_active"`
	Issuer         string                   `json:"iss"`
	Audience       oidc.Audience            `json:"aud"`
	TokenType      string                   `json:"token_type"`
	TokenUsage     string                   `json:"token_usage"`
	Subject        string                   `json:"sub"`
	ClientID       string                   `json:"client_id"`
	Permissions    permissionList           `json:"permissions"`
	AllPermissions *bool                    `json:"all_permissions"`
	Scope          oidc.SpaceDelimitedArray `json:"scope"`
}

func (c *Client) Introspect(ctx context.Context, token string) (Principal, error) {
	if token == "" {
		return Principal{}, errors.New("iam: missing access token")
	}
	r, err := rs.Introspect[introspection](ctx, c.api, token)
	if err != nil || r.Active == nil {
		return Principal{}, errors.New("iam: token introspection failed")
	}
	if !*r.Active {
		return Principal{}, nil
	}
	if r.Issuer != c.api.issuer || len(r.Audience) != 1 || r.Audience[0] != c.api.id ||
		!strings.EqualFold(r.TokenType, "Bearer") || r.TokenUsage != "" && r.TokenUsage != "access_token" ||
		r.Subject == "" || r.ClientID == "" {
		return Principal{}, errors.New("iam: invalid active token claims")
	}
	if r.SessionActive == nil && (r.Permissions != nil || r.AllPermissions != nil) {
		return Principal{}, errors.New("iam: user permissions without session status")
	}
	return Principal{
		Active: true, SessionActive: r.SessionActive, Subject: r.Subject, ClientID: r.ClientID,
		Permissions: r.Permissions, AllPermissions: r.AllPermissions != nil && *r.AllPermissions, Scope: r.Scope,
	}, nil
}

// User 要求令牌和关联的登录会话同时有效。
func (p Principal) User() bool {
	return p.Active && p.SessionActive != nil && *p.SessionActive &&
		p.Subject != "" && p.ClientID != "" && p.Subject != p.ClientID
}

func (p Principal) Allows(code string) bool {
	return p.User() && code != "" && (p.AllPermissions || slices.Contains(p.Permissions, code))
}

// CanSync 只接受指定机器客户端的清单读取令牌，不复用用户权限。
func (p Principal) CanSync(clientID, scope string) bool {
	return p.Active && clientID != "" && p.ClientID == clientID && p.Subject == clientID &&
		p.SessionActive == nil && !p.AllPermissions && len(p.Permissions) == 0 &&
		scope != "" && len(p.Scope) == 1 && p.Scope[0] == scope
}
