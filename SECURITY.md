# 安全说明

## 已实施措施

### 密码存储

密码仅保存 bcrypt 哈希，登录时通过 `checkpw` 比对。注册要求密码至少 8 位，并且同时包含字母和数字。

### 令牌安全

`JWT_SECRET` 未设置时服务拒绝启动，避免使用默认密钥签发令牌。

access token 有效期为 15 分钟，refresh token 有效期为 7 天。payload 中包含 `typ` 字段，refresh token 不能作为 access token 使用。

每次刷新都会轮换 refresh token，旧 jti 写入 Redis 黑名单，过期时间与剩余有效期一致。登出时两个令牌的 jti 均加入黑名单。黑名单查询失败时返回 503，不允许请求继续。

### 权限控制

系统包含 `admin` 和 `user` 两种角色，注册用户的角色固定为 `user`。

`/api/admin/*` 和 `/api/audit/*` 通过 `require_admin` 保护。`/me` 页面在服务端通过 refresh Cookie 校验登录状态，未登录时跳转至登录页。

管理员不能修改自身角色，也不能将最后一个管理员降级。角色变更记录写入 `role_changes` 表。

### 访问限制

登录接口按 IP 限制为每分钟 10 次，注册接口限制为每 10 分钟 5 次，使用 Redis ZSET 与 Lua 实现滑动窗口。

同一用户名连续登录失败 5 次后锁定 10 分钟，登录成功后失败计数清零。

超出限制时返回 429，并附带 `Retry-After` 和 `X-RateLimit-*` 响应头。

### 错误信息

所有错误响应统一为 `{code, msg, data, trace_id}`，不返回堆栈信息。登录失败统一提示“用户名或密码错误”，不区分账号不存在与密码错误。500 响应仅返回 trace_id，堆栈信息保留在服务器日志中。

### 审计记录

`login_logs`、`auth_events` 和 `role_changes` 三张表均包含 trace_id。管理界面支持按用户、状态、IP、trace_id 和时间范围查询登录记录。

## 风险与未实现项

| 风险项 | 当前状态 | 建议 |
| --- | --- | --- |
| 未启用 HTTPS，Cookie 未设置 `Secure` | 本地 HTTP 环境可正常使用 | 部署于 HTTPS 反向代理之后，并为 Cookie 设置 `Secure` |
| CSRF 防护 | 仅依赖 `SameSite=Lax`，未使用 CSRF token | 对重要操作增加双提交 Cookie 或 CSRF token |
| XSS 防护 | access token 存放于 sessionStorage，页面写入统一使用 `textContent` | 增加 CSP，或将 access token 仅保存在内存中 |
| 账号锁定可能被滥用 | 攻击者可通过连续失败锁定他人账号 | 改为“用户名 + IP”组合计数，或引入验证码、渐进延迟 |
| 限流仅依据 IP | 代理场景下所有用户共享同一额度 | 开启 `TRUST_PROXY`，登录与限流均使用真实 IP |
| Redis 故障 | 黑名单 fail-closed，限流 fail-open | 根据业务安全等级调整策略 |
| refresh token 盗用检测 | 轮换与黑名单可作废旧令牌，但无法检测“先盗用后轮换” | 引入服务端会话表或白名单，支持强制下线 |
| 演示账号使用弱口令 | `123456` 仅用于本地演示 | 生产环境不执行 seed，并强制修改密码 |
| 邮箱验证与双因素认证 | 未实现 | 根据需求扩展 |
| 数据库迁移 | `create_all` 仅创建缺失的表 | 引入 Alembic |

## 上线前检查

1. 设置足够长度的 `JWT_SECRET`，且不得提交至代码仓库。
2. 启用 HTTPS，并为 Cookie 设置 `Secure`。
3. 修改或删除演示账号。
4. 限制 `3306` 和 `6379` 仅监听内网地址。
5. 配置数据库备份。
6. 根据实际需求增加 CORS、WAF 和账号锁定策略。
