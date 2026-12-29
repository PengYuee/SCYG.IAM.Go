// Package iam 为业务后端接入 SCYG IAM 提供登录、在线内省和公开资料查询能力。
package iam

import (
	"crypto/rsa"
	"errors"
	"net/http"
	"time"
)

// Config 中登录客户端与资源服务器的 ID、签名密钥必须分别配置。LogoutURL 留空时停留在 IAM 退出成功页。
type Config struct {
	Issuer, WebID, APIID, RedirectURL, LogoutURL string
	WebKey, APIKey                               *rsa.PrivateKey
	HTTPClient                                   *http.Client
}

// Pending 由业务后端保管，回调时按浏览器会话一次性取出。
type Pending struct {
	State, Nonce, Verifier string
}

// Tokens 仅供业务后端使用，不可返回浏览器或写入日志。
// 换码未返回 RefreshToken 时，访问令牌到期后需要重新授权。
type Tokens struct {
	AccessToken, RefreshToken, IDToken, Subject string
	ExpiresAt                                   time.Time
	// LogoutBinding 仅供受信应用在用户确认后交接退出，未签发时为空。
	LogoutBinding string
}

// Principal 是单次内省的结果，不能在下一次受保护请求中复用。
type Principal struct {
	Active         bool
	SessionActive  *bool
	Subject        string
	ClientID       string
	Permissions    []string
	AllPermissions bool
	Scope          []string
}

// ErrRefreshRejected 表示刷新令牌缺失或被 IAM 明确拒绝，不包括网络或客户端认证故障。
var ErrRefreshRejected = errors.New("iam: refresh token rejected")
