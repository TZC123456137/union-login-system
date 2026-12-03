# 设计说明

本文记录系统在令牌、刷新机制、统一响应、请求追踪、限流和权限等方面的设计选择与原因。

## 令牌拆分

单一 JWT 的有效期难以同时兼顾安全性与使用体验：有效期过短会导致用户频繁登录，过长则无法及时撤销。

系统因此采用双令牌方案。access token 有效期为 15 分钟，放在响应体中，客户端通过 `Authorization` 头携带，服务端只需验签，无需查询数据库。refresh token 有效期为 7 天，存放在 HttpOnly Cookie 中，前端脚本无法读取，仅在 `/api/auth/refresh` 接口使用。

access token 过期后，后端返回 401，前端将 refresh token 发送至 `/api/auth/refresh`。后端校验其有效期与黑名单状态，通过后签发新的 access token 返回给前端。

refresh token 泄露时，服务端可以通过黑名单使其失效。

## 刷新、轮换与撤销

每次刷新执行三个操作：将旧 refresh token 的 jti 写入 Redis 黑名单，过期时间设置为该 token 的剩余有效期；签发新的 access token；签发新的 refresh token。

旧 refresh token 再次使用时会命中黑名单，接口返回 `REFRESH_REVOKED`。登出时，access token 与 refresh token 的 jti 同时加入黑名单。

黑名单键的过期时间与 token 的自然过期时间一致，因此无需额外的清理任务，键会在到期后由 Redis 自动删除。

## 统一响应结构

Pydantic 的 `response_model` 只描述业务数据，不包含 `code`、`msg` 和 `trace_id`。如果由每个接口手动封装，会产生大量重复代码，也容易遗漏。

当前方案由中间件读取 JSON 响应体，将其封装为 `{code, msg, data, trace_id}`。异常处理器通过 `fail()` 生成相同结构的响应，中间件仅补充 `trace_id`，不重复封装。HTML、静态文件、204 响应和 `/openapi.json` 会被跳过。

该方案需要中间件读取并重写响应体，因此不适用于 SSE、流式响应和压缩响应场景。后续引入这些能力时，需要将其排除在封装逻辑之外。

## 请求追踪

中间件生成或复用 trace_id，写入 `contextvars` 和 `request.state`。日志 Filter 会自动为每条日志附加该标识，响应头和响应体也会返回。

数据库中的 `login_logs`、`auth_events` 和 `role_changes` 均包含 trace_id 字段。通过页面上的一个 trace_id，可以查询对应日志并定位数据库记录。

trace_id 仅表示一次请求，不包含时间信息。时间信息由 `login_time`、`created_at` 或 JWT 的 `iat` 字段表示。

## 限流与账号锁定

限流使用 Redis ZSET 存储请求时间戳。与固定窗口相比，滑动窗口可以避免窗口边界处的流量突增。

删除过期记录、统计当前数量、写入新记录三个步骤封装在 Lua 脚本中，由 Redis 单线程执行，避免并发情况下的检查与写入竞争。

失败策略根据场景区分：限流组件异常时允许请求继续处理（fail-open），以保证服务可用性；黑名单查询异常时返回 503（fail-closed），以避免放行可疑令牌。

账号锁定是独立的防护措施。IP 限流用于限制单一来源的高频请求，用户名计数用于限制通过更换 IP 针对同一账号的尝试。连续失败 5 次后锁定 10 分钟，登录成功后计数清零。

## 角色与页面访问控制

`users.role` 仅包含 `admin` 和 `user` 两个取值。注册用户的角色固定为 `user`，管理员角色只能由管理员授予。

`require_admin` 依赖用于保护 `/api/admin/*` 和 `/api/audit/*`。`/me` 页面在服务端通过 refresh Cookie 校验登录状态；页面加载后，前端根据 `/api/auth/me` 返回的角色决定显示三个管理页签或提示语。

管理员不能修改自身角色，也不能将最后一个管理员降级，以避免系统失去可用管理员。角色变更记录写入 `role_changes` 表。

## 审计表划分

`login_logs` 记录登录尝试，`auth_events` 记录令牌生命周期事件，`role_changes` 记录角色变更。

`login_logs` 的 user_id 允许为空，删除用户时由数据库执行 `SET NULL`，日志记录本身保留。`auth_events` 采用相同策略。

三张表均包含 trace_id，可与服务器日志和响应头对应。

## 实现过程

项目从数据层开始，先设计 `users`、`login_logs`、`auth_events`、`role_changes` 四张表和 SQLAlchemy 会话，再搭建 FastAPI 骨架，把 trace_id 中间件、统一响应封装和全局异常处理放在最外层，使后续接口自动带上追踪标识和 `{code, msg, data, trace_id}` 结构。随后实现认证链路：bcrypt 注册、登录签发 access token 与 refresh token、refresh 通过 HttpOnly Cookie 传递并轮换、旧 jti 写入 Redis 黑名单、登出时同时撤销两个令牌；再用 Redis ZSET 与 Lua 实现登录和注册的滑动窗口限流，并补充按用户名统计的连续失败锁定。接着完善审计功能，写入登录日志、认证事件和角色变更记录，并提供筛选、分页和统计接口。之后引入 `admin` 与 `user` 两种角色：`/me` 增加服务端页面守卫，管理员在个人中心看到用户管理、登录审计、认证事件三个页签，普通用户仅显示提示语，同时加入角色修改、禁止修改自身角色、禁止降级最后一个管理员等约束。最后使用原生 HTML、CSS 和 JavaScript 完成登录页与个人中心，补充 `seed.py` 演示数据、pytest 用例、ruff 检查和项目文档，完成整体收尾。
