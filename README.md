# 联合登录系统

联合登录系统是一个统一登录与审计系统。后端基于 FastAPI，业务数据存储在 MySQL，令牌黑名单、访问限流和账号锁定状态保存在 Redis。系统将登录相关能力划分为账号认证、令牌管理、角色权限、审计记录、访问限流和请求追踪六个部分，各部分可独立维护，并通过 trace_id 关联。

项目最初用于验证 JWT 双令牌和 Redis 限流方案，后续补充了注册、角色管理、管理界面、自动化测试和项目文档。当前版本可在本地完成注册、登录、刷新、登出、角色调整、登录日志查询和认证事件查看等完整流程。

## 技术选型

| 工具 | 版本 | 用途 |
| --- | --- | --- |
| Python | 3.12 | 运行环境 |
| FastAPI | 0.165 | 路由、依赖注入、参数校验、OpenAPI 文档 |
| Starlette / Uvicorn | 1.10 / 0.54 | ASGI 框架与服务器，中间件运行于该层 |
| Pydantic | 2.14 | 请求体、响应模型与字段校验 |
| SQLAlchemy | 2.1 | ORM、会话管理与连接池 |
| PyMySQL | 1.2 | MySQL 驱动 |
| MySQL | 8.4 | 用户、登录日志、认证事件、角色变更记录 |
| Redis | 8.2 | jti 黑名单、滑动窗口限流、账号锁定计数 |
| PyJWT | 2.15 | access token 与 refresh token 的签发和校验 |
| bcrypt | 5.0 | 密码哈希 |
| pytest / httpx / fakeredis | 9.2 / 0.29 / 2.41 | 接口测试；fakeredis 提供内存 Redis 与 Lua 支持 |
| ruff | 0.17 | 静态代码检查 |
| HTML / CSS / JavaScript | - | 前端页面，未使用框架 |

## 系统架构

请求自浏览器进入后，先由 Uvicorn 接收，再经过两个中间件：一个负责生成或复用 trace_id 并记录耗时，另一个负责将 JSON 响应封装为统一结构。请求随后进入路由层。

- 接入层：Uvicorn、`trace_middleware`、统一响应封装和异常处理器，位于 `main.py`。
- 接口层：`routers` 目录下的 `auth`、`admin`、`audit`，以及 `/`、`/me` 页面路由。
- 业务与安全层：`security` 负责 JWT、黑名单和登录依赖；`rate_limit` 负责滑动窗口和账号锁定；`errors`、`responses` 负责异常与响应结构。
- 数据层：SQLAlchemy 模型与会话。MySQL 包含 `users`、`login_logs`、`auth_events`、`role_changes` 四张表；Redis 保存黑名单、限流和锁定相关的键。
- 展示层：`static/index.html`，按路由切换登录页、个人中心和管理界面。

## 功能说明

### 账号与认证

- 注册：用户名长度为 3~32 位，仅允许字母、数字和下划线；密码至少 8 位，且必须同时包含字母和数字。注册后的角色固定为 `user`。
- 登录：使用 bcrypt 校验密码，签发 access token 和 refresh token；access token 返回在响应体中，refresh token 写入 HttpOnly Cookie。
- 刷新：每次刷新均签发新的 access token 和 refresh token，旧 refresh token 的 jti 写入黑名单。
- 登出：将 access token 和 refresh token 的 jti 同时加入黑名单，并清除 Cookie。
- 个人中心：普通用户仅显示提示语；管理员显示三个管理页签。

### 令牌管理

- access token 有效期为 15 分钟，refresh token 有效期为 7 天。
- token payload 中包含 `typ` 字段，refresh token 不能作为 access token 使用。
- 黑名单键的过期时间与 token 剩余有效期一致，到期后由 Redis 自动删除。

### 权限控制

- 系统包含 `admin` 和 `user` 两种角色。
- `/me` 页面在服务端通过 refresh Cookie 校验登录状态，未登录时跳转至登录页。
- 用户管理、登录审计和认证事件接口仅允许管理员访问。
- 管理员不能修改自身角色，也不能将最后一个管理员降级。
- 角色变更记录写入 `role_changes` 表，包含操作人、目标用户、原角色、新角色和 trace_id。

### 审计记录

- `login_logs` 记录每次登录尝试。
- `auth_events` 记录 login、refresh、logout、register 四类事件。
- `role_changes` 记录角色变更。
- 管理界面支持按用户名、状态、IP、trace_id 和时间范围筛选登录日志，并可查看认证事件与统计数据。

### 访问限制

- 登录接口按 IP 限制为每分钟 10 次，注册接口限制为每 10 分钟 5 次，使用 Redis ZSET 与 Lua 实现滑动窗口。
- 同一用户名连续登录失败 5 次后锁定 10 分钟，登录成功后失败计数清零。
- 超出限制时返回 429，并附带 `Retry-After` 和 `X-RateLimit-*` 响应头。

### 追踪与响应

- 每个请求生成或复用 trace_id，响应头、响应体、日志和数据库记录中均包含该标识。
- 成功与失败响应统一为 `{code, msg, data, trace_id}` 结构。
- 401、403、404、422、500 均经过统一异常处理，错误响应同样包含 trace_id。

### 前端页面

- 登录页采用单列居中布局，支持登录与注册切换。
- 登录后统一进入 `/me`，由页面根据角色渲染不同内容。
- 管理员显示用户管理、登录审计、认证事件三个页签。
- 普通用户仅显示提示语。

## 本地运行

### 环境要求

- Python 3.12，仓库中已包含 `.venv`
- MySQL 8.4，监听 `3306`
- Redis，监听 `6379`，可使用 WSL 启动

安装依赖：

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

### 启动 MySQL 与 Redis

MySQL 使用仓库内的免安装版本：

```powershell
.\.mysql\mysql-8.4.0-winx64\bin\mysqld.exe `
  --basedir="$PWD\.mysql\mysql-8.4.0-winx64" `
  --datadir="$PWD\.mysql\data" `
  --port=3306 --bind-address=127.0.0.1 --console
```

Redis 在 WSL 中启动：

```bash
sudo service redis-server start
redis-cli ping
```

### 配置环境变量

| 变量 | 说明 |
| --- | --- |
| `JWT_SECRET` | 必填；未设置或仍为默认值时服务拒绝启动 |
| `DB_USER` / `DB_PASSWORD` | MySQL 账号与密码 |
| `DB_HOST` / `DB_PORT` | 默认 `127.0.0.1:3306` |
| `DB_NAME` | 默认 `login_system` |

```powershell
$env:JWT_SECRET = "替换为随机生成的长字符串"
$env:DB_USER = "root"
$env:DB_PASSWORD = "123456"
$env:DB_HOST = "127.0.0.1"
$env:DB_PORT = "3306"
$env:DB_NAME = "login_system"
```

生成密钥：

```powershell
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

### 初始化数据与启动服务

```powershell
.\.venv\Scripts\python.exe seed.py
.\.venv\Scripts\python.exe -m uvicorn main:app --host 127.0.0.1 --port 8000
```

访问 <http://127.0.0.1:8000/>。演示账号如下：

| 账号 | 密码 | 角色 |
| --- | --- | --- |
| admin | 123456 | admin |
| alice / bob / carol / dave | 123456 | user |

上述密码仅用于本地演示，实际部署前应予以更换。

## 页面

| 路径 | 内容 |
| --- | --- |
| `/` | 登录与注册 |
| `/me` | 个人中心。普通用户显示提示语，管理员显示用户管理、登录审计、认证事件三个页签；未登录时跳转至 `/` |
| `/admin` | 已合并至 `/me`，访问时返回 303 跳转 |

## 接口

响应统一为 `{"code": "...", "msg": "...", "data": ..., "trace_id": "..."}`，响应头包含 `X-Trace-ID` 和 `X-Process-Time`。完整的交互式文档位于 `/docs`。

| 方法 | 路径 | 权限 | 说明 |
| --- | --- | --- | --- |
| POST | `/api/auth/register` | 公开 | 注册 |
| POST | `/api/auth/login` | 公开 | 登录；access token 在响应体，refresh token 写入 Cookie |
| POST | `/api/auth/refresh` | refresh Cookie | 刷新 access token，并轮换 refresh token |
| POST | `/api/auth/logout` | 可选 | 将 jti 加入黑名单并清除 Cookie |
| GET | `/api/auth/me` | 登录 | 当前用户信息 |
| GET | `/api/auth/my-logs` | 登录 | 当前用户的最近登录记录 |
| GET | `/api/admin/users` | admin | 用户列表 |
| PATCH | `/api/admin/users/{id}/role` | admin | 修改用户角色 |
| GET | `/api/admin/role-changes` | admin | 最近的角色变更记录 |
| GET | `/api/audit/logs` | admin | 登录日志，支持筛选与分页 |
| GET | `/api/audit/logs/{id}` | admin | 单条登录日志 |
| GET | `/api/audit/traces/{trace_id}` | admin | 按 trace_id 查询登录记录 |
| GET | `/api/audit/events` | admin | 认证事件，支持筛选与分页 |
| GET | `/api/audit/stats/summary` | admin | 汇总统计 |
| GET | `/api/audit/stats/daily` | admin | 按天统计 |
| GET | `/healthz` | 公开 | MySQL 与 Redis 健康检查 |

## 测试

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

测试使用 SQLite 文件与 fakeredis，不依赖本机 Redis，也不会影响开发数据库。目前包含 17 个用例，覆盖登录、注册、刷新轮换、登出失效、权限校验、限流、参数校验、角色变更审计和 trace_id 传递。

## 目录

```
main.py            应用、中间件、异常处理、页面路由
security.py        JWT、黑名单、登录依赖
rate_limit.py      滑动窗口、账号锁定
responses.py       响应结构与统一封装
errors.py          业务异常
routers/           auth / admin / audit
models.py          四张表的模型
database.py        engine、session、init_db
static/index.html  登录、个人中心、管理界面
seed.py            演示数据
tests/             pytest 用例
```

## 已知限制

- 尚未启用 HTTPS，Cookie 未设置 `Secure`，生产环境需要部署在反向代理之后。
- 限流依据 IP 和用户名，在代理场景下需要获取真实客户端 IP。
- 按用户名锁定可能被用于恶意锁定他人账号。
- 表结构通过 `create_all` 创建，未引入 Alembic 迁移。
- 尚未实现邮箱验证、验证码和双因素认证。
- `seed.py` 中的演示密码为弱口令，仅适用于本地环境。

## 相关文档

- [DESIGN.md](DESIGN.md)：关键设计选择与原因
- [SECURITY.md](SECURITY.md)：已实施的安全措施与未覆盖的风险
