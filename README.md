# SCYG.IAM.Go

SCYG IAM 的 Go 后端客户端。提供浏览器登录、令牌内省、服务端会话和公开资料查询。使用前需要可访问的 IAM 签发方，以及为你的应用登记的客户端和回调地址。此仓库不包含身份服务器。

**目录**：[安装](#安装) · [登录与授权](#登录与授权) · [资料查询](#资料查询) · [测试](#测试) · [许可](#许可)

## 安装

在使用 Go 1.26 或更高版本的业务模块中执行：

```sh
go get github.com/PengYuee/SCYG.IAM.Go@v0.2.0
```

包名为 `iam`。在后端加载密钥，不要将私钥、授权码、令牌或会话内容传给前端脚本或写入日志。

## 登录与授权

通过 `iam.New(ctx, cfg)` 初始化客户端。`iam.Config` 中的 `Issuer`、`RedirectURL` 必须是 HTTPS 地址。`WebID`、`WebKey` 用于登录，`APIID`、`APIKey` 用于内省，分别使用独立的客户端 ID 和 RSA 私钥。`LogoutURL` 是登记的退出回跳地址，留空时停留在 IAM。

1. 调用 `Client.Login()`，将 `Pending` 短期保存在后端，绑定当前浏览器和本次登录尝试，再跳转到返回的授权地址。
2. 收到回调后，一次性取出对应的 `Pending`，调用 `Client.Exchange(ctx, query, pending)`。对访问令牌调用 `Client.Introspect`，确认 `Principal.User()`、登录客户端和主体匹配后再建立业务会话。
3. 使用 `NewSessions` 连接 Redis，提供应用专用前缀、独立随机密钥、空闲期限、最长有效期和 `Client.Refresh`。也可通过 `NewSessionsWithStore` 提供支持原子条件写入的存储。调用 `Sessions.Create` 后只将会话 ID 写入安全的 HttpOnly Cookie。
4. 每次受保护请求调用 `Sessions.Authenticate(ctx, id, client.Introspect)`，核对客户端后用 `Principal.Allows` 判断操作权限。`ErrNoSession` 表示需要重新登录，依赖故障不等同于退出。资源归属、业务状态和跨站请求防护由应用负责。
5. 退出时用 `Sessions.Peek` 获取可选的 ID Token 提示，删除本站会话并清理 Cookie，再让浏览器前往 `Client.LogoutURL` 返回的地址。删除本地会话不代表 IAM 退出已完成。

受信应用如需在本站确认退出，可在删除会话前用 `Sessions.Peek` 读取 `Tokens.LogoutBinding`。这是 IAM 换码时可选返回的 `logout_binding`，随会话加密保存，`Sessions` 刷新令牌时保留原值，不延长绑定期限。只在用户确认后通过表单 POST 交给 IAM，不得传给 `Client.LogoutURL`、写入日志或浏览器持久存储。

从 `v0.1.0` 升级时，先升级所有后端实例，再启用本站确认。旧会话不会自动取得绑定。若 `LogoutBinding` 为空，不能使用本站确认后的退出交接，也不能将本地退出视为统一退出成功。普通退出流程仍可用。

机器令牌不能代替用户登录。接收权限清单同步请求时，先内省，再用 `Principal.CanSync` 核对同步身份和作用域。

## 资料查询

使用具有 `profiles.read` 权限的独立服务身份初始化 `iam.NewServiceClient`。调用 `GetProfiles(ctx, userIDs)` 时，每批传入 1～100 个带连字符的 UUID。按 `Profile.UserID` 关联结果，不依赖顺序；缺失用户不会返回。对外展示时只使用公开字段，不据此授权。

## 测试

```sh
go test -count=1 ./...
```

默认使用模拟的协议端点和内存存储，不需要真实 IAM。依赖 Redis 的测试在未设置 `IAM_TEST_REDIS_PASSWORD` 时跳过。要运行这些测试，请在独立终端设置该密码及 `IAM_TEST_REDIS_ADDR`（回环 IP 和端口），使用专用测试实例，不加载 IAM 服务端环境。测试会在随机前缀下创建并清理会话。

## 许可

[MIT](LICENSE)
