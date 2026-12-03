"""FastAPI 应用入口：初始化应用 + 全链路请求追踪。

追踪相关的一切都放在本文件里（不额外建模块），路由 / 依赖需要 trace_id 时
直接用 ``request.state.trace_id``（由中间件写入），
这样 routers/auth.py、routers/audit.py 不用反过来 import main，避免循环导入。

请求生命周期（中间的 ``trace_middleware`` 留给你自己实现）::

    请求 ──> [待实现] trace_middleware（生成/复用 trace_id、写入 contextvars）
          ──> 路由 / 依赖（业务代码）
          ──> [待实现] trace_middleware（回写 X-Trace-ID / X-Process-Time）

启动命令::

    uvicorn main:app --reload
    # 或
    python main.py
"""

from __future__ import annotations

import asyncio
import logging
import os
import re
import time
import uuid
from collections.abc import Iterator
from contextlib import asynccontextmanager, contextmanager
from contextvars import ContextVar, Token
from pathlib import Path

from fastapi import Depends, FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy.orm import Session
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.base import RequestResponseEndpoint
from starlette.responses import Response

from database import check_database, engine, get_db, init_db
from errors import AppError
from models import User
from responses import TRACE_ID_HEADER, fail, inject_envelope
from routers import admin, audit, auth
from security import REFRESH_COOKIE, decode_token, is_blacklisted, redis_client, require_admin

# --------------------------------------------------------------------------- #
# 全链路追踪：trace_id 上下文 + 日志注入
# --------------------------------------------------------------------------- #
PROCESS_TIME_HEADER = "X-Process-Time"

# 这些路径的 JSON 不能包成 {code,msg,data,trace_id}，否则 Swagger 解析不了
_NO_ENVELOPE_PATHS = {"/openapi.json", "/docs", "/redoc"}

LOG_FORMAT = "%(asctime)s | %(levelname)-8s | %(trace_id)s | %(name)s | %(message)s"
DATE_FORMAT = "%Y-%m-%d %H:%M:%S"

# 用 contextvars 保存当前请求的 trace_id，异步任务切换时依然能取到
_current_trace_id: ContextVar[str | None] = ContextVar("current_trace_id", default=None)


def new_trace_id() -> str:
    """生成一个 trace_id（uuid4 的 32 位十六进制字符串）。"""
    return uuid.uuid4().hex


def get_trace_id() -> str:
    """取当前请求的 trace_id；不在请求上下文（如启动阶段）时返回 ``"-"``。"""
    return _current_trace_id.get() or "-"


def bind_trace_id(trace_id: str) -> Token[str | None]:
    """把 trace_id 绑定到当前上下文，返回用于复原的 token。"""
    return _current_trace_id.set(trace_id)


def reset_trace_id(token: Token[str | None]) -> None:
    """复原到绑定前的上下文（每个请求结束时必须调用）。"""
    _current_trace_id.reset(token)


@contextmanager
def trace_context(trace_id: str) -> Iterator[None]:
    """临时切换 trace_id 的上下文管理器，适合异常处理等场景。"""
    token = bind_trace_id(trace_id)
    try:
        yield
    finally:
        reset_trace_id(token)


class TraceIdFilter(logging.Filter):
    """给每条日志记录注入 trace_id 字段。"""

    def filter(self, record: logging.LogRecord) -> bool:
        record.trace_id = get_trace_id()
        return True


_logging_configured = False


def configure_logging(level: str | int = "INFO") -> None:
    """配置根日志：统一格式 + trace_id 注入（重复调用不会重复加 handler）。

    uvicorn 自己的 access 日志有独立 handler，不受这里影响；
    应用日志（logger = logging.getLogger("app")）会走这套格式。
    """
    global _logging_configured

    root = logging.getLogger()
    root.setLevel(level)

    if not _logging_configured:
        if not root.handlers:
            handler: logging.Handler = logging.StreamHandler()
            handler.setFormatter(logging.Formatter(LOG_FORMAT, DATE_FORMAT))
            root.addHandler(handler)

        for existing in root.handlers:
            if not any(isinstance(f, TraceIdFilter) for f in existing.filters):
                existing.addFilter(TraceIdFilter())

        _logging_configured = True


# --------------------------------------------------------------------------- #
# 运行配置
# --------------------------------------------------------------------------- #
LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO")
# 数据库连不上时是否让服务启动失败。默认只告警，方便先调试接口
STRICT_DB_INIT = os.getenv("STRICT_DB_INIT", "0") == "1"
# 是否信任 X-Forwarded-For / X-Real-IP（部署在 Nginx / 网关后面时打开）
TRUST_PROXY = os.getenv("TRUST_PROXY", "0") == "1"

configure_logging(LOG_LEVEL)
logger = logging.getLogger("app")

# 前端静态文件目录（单页：static/index.html）
BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"


@asynccontextmanager
async def lifespan(app: FastAPI):
    """应用启动 / 关闭时的资源管理。"""
    logger.info("应用启动：开始初始化数据库")
    try:
        # 建表是阻塞 IO，丢到线程池里做，避免卡住事件循环
        await asyncio.to_thread(init_db)
    except Exception:
        logger.exception("数据库初始化失败：请检查 MySQL 是否启动、库是否存在、账号密码是否正确")
        if STRICT_DB_INIT:
            raise
    logger.info("应用启动完成")
    yield
    logger.info("应用关闭：释放数据库连接池")
    engine.dispose()


app = FastAPI(
    title="联合登录系统",
    description="统一登录与审计系统",
    version="1.0.0",
    lifespan=lifespan,
)

# 前端静态资源：/static/index.html 等
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


# --------------------------------------------------------------------------- #
# 追踪辅助函数
# --------------------------------------------------------------------------- #
# trace_id 白名单：只允许字母数字和 . _ : -，长度 8~64，避免日志注入
_TRACE_ID_PATTERN = re.compile(r"^[A-Za-z0-9._:-]{8,64}$")


def _client_ip(request: Request) -> str:
    """取客户端 IP。

    只有在 TRUST_PROXY=1 时才信任代理头，否则任何人都能伪造 IP，
    登录日志里的 ip_address 就不可信了。
    """
    if TRUST_PROXY:
        forwarded = request.headers.get("x-forwarded-for")
        if forwarded:
            return forwarded.split(",")[0].strip()
        real_ip = request.headers.get("x-real-ip")
        if real_ip:
            return real_ip.strip()
    return request.client.host if request.client else "unknown"


def _resolve_trace_id(request: Request) -> str:
    """复用上游传来的合法 trace_id，否则生成新的。"""
    for header in (TRACE_ID_HEADER, "X-Request-ID"):
        value = request.headers.get(header)
        if value:
            value = value.strip()
            if _TRACE_ID_PATTERN.fullmatch(value):
                return value
            logger.warning("忽略不合法的 %s 请求头：%r", header, value[:100])
    return new_trace_id()


@app.middleware("http")
async def trace_middleware(request: Request, call_next: RequestResponseEndpoint) -> Response:
    # 1. 生成/复用 trace_id，并绑定到本次请求的上下文
    trace_id = _resolve_trace_id(request)
    token = bind_trace_id(trace_id)
    request.state.trace_id = trace_id  # 全局异常处理器只拿得到 request，靠它兜底

    client_ip = _client_ip(request)
    started = time.perf_counter()
    logger.info("请求开始 | %s %s | client=%s", request.method, request.url.path, client_ip)
    try:
        # 2. 放行：交给内层（后续中间件 -> 路由 -> 接口），等响应回来
        response = await call_next(request)  #await让出控制权，在等待请求结果时服务器可以处理其他请求
    except Exception:
        # 3a. 异常路径：只补一条访问日志，堆栈交给全局异常处理器，避免重复打印
        elapsed_ms = (time.perf_counter() - started) * 1000
        logger.warning("请求异常 | %s %s | %.2fms", request.method, request.url.path, elapsed_ms)
        raise
    else:
        # 3b. 正常路径：响应还没发出去，趁机包统一结构、改头、记耗时
        elapsed_ms = (time.perf_counter() - started) * 1000
        if request.url.path not in _NO_ENVELOPE_PATHS:
            response = await inject_envelope(response, trace_id)
        response.headers[TRACE_ID_HEADER] = trace_id
        response.headers[PROCESS_TIME_HEADER] = f"{elapsed_ms:.2f}ms"
        logger.info(
            "请求结束 | %s %s | %s | %.2fms",
            request.method,
            request.url.path,
            response.status_code,
            elapsed_ms,
        )
        return response
    finally:
        # 4. 无论正常还是异常，都把上下文还原，避免污染后续执行
        reset_trace_id(token)


# --------------------------------------------------------------------------- #
# 统一异常处理：所有错误都返回 {code, msg, data, trace_id} + X-Trace-ID 响应头
# --------------------------------------------------------------------------- #
_HTTP_ERROR_CODES = {
    400: "BAD_REQUEST",
    401: "UNAUTHORIZED",
    403: "FORBIDDEN",
    404: "NOT_FOUND",
    405: "METHOD_NOT_ALLOWED",
    409: "CONFLICT",
    429: "TOO_MANY_REQUESTS",
}


def _error_response(
    request: Request,
    status_code: int,
    code: str,
    message: str,
    data=None,
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    trace_id = getattr(request.state, "trace_id", None) or new_trace_id()
    return fail(
        message,
        code=code,
        status_code=status_code,
        data=data,
        trace_id=trace_id,
        headers=headers,
    )


@app.exception_handler(AppError)
async def app_error_handler(request: Request, exc: AppError) -> JSONResponse:
    """业务异常：4xx，不打堆栈。"""
    logger.warning(
        "业务异常 | %s %s | %s | %s",
        request.method,
        request.url.path,
        exc.code,
        exc.message,
    )
    return _error_response(
        request,
        exc.status_code,
        exc.code,
        exc.message,
        data=exc.data,
        headers=exc.headers,
    )


@app.exception_handler(StarletteHTTPException)
async def http_exception_handler(request: Request, exc: StarletteHTTPException) -> JSONResponse:
    """框架抛的 HTTPException（404、405 等）也统一格式。"""
    message = exc.detail if isinstance(exc.detail, str) else "请求失败"
    code = _HTTP_ERROR_CODES.get(exc.status_code, f"HTTP_{exc.status_code}")
    logger.warning("HTTP 异常 | %s %s | %s", request.method, request.url.path, exc.status_code)
    return _error_response(request, exc.status_code, code, message)


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
    """参数校验失败：422，把字段错误放进 fields。"""
    fields = [
        {"loc": ".".join(str(part) for part in error["loc"]), "msg": error["msg"]}
        for error in exc.errors()
    ]
    logger.warning("参数校验失败 | %s %s | %s", request.method, request.url.path, fields)
    return _error_response(
        request, 422, "VALIDATION_ERROR", "请求参数不合法", data={"fields": fields}
    )


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    """兜底异常：500，打完整堆栈，对外只暴露 trace_id。"""
    trace_id = getattr(request.state, "trace_id", None) or new_trace_id()
    with trace_context(trace_id):
        logger.exception("未处理异常 | %s %s", request.method, request.url.path)
    return _error_response(
        request,
        status.HTTP_500_INTERNAL_SERVER_ERROR,
        "INTERNAL_ERROR",
        "服务器内部错误，请稍后重试",
    )


# --------------------------------------------------------------------------- #
# 系统接口
# --------------------------------------------------------------------------- #
@app.get("/", include_in_schema=False)
async def index() -> FileResponse:
    """登录 / 注册页（公开）。"""
    return FileResponse(STATIC_DIR / "index.html", headers={"Cache-Control": "no-store"})


def _page_user(request: Request, db: Session) -> User | None:
    """页面守卫：用 refresh cookie 判断“是否登录”，不用于 API 鉴权。"""
    token = request.cookies.get(REFRESH_COOKIE)
    if not token:
        return None
    try:
        payload = decode_token(token, "refresh")
        if is_blacklisted(payload["jti"]):
            return None
        return db.get(User, int(payload["sub"]))
    except AppError:
        return None


@app.get("/me", include_in_schema=False)
def me_page(request: Request, db: Session = Depends(get_db)):
    """个人中心：未登录直接回登录页。"""
    if _page_user(request, db) is None:
        return RedirectResponse(url="/", status_code=303)
    return FileResponse(STATIC_DIR / "index.html", headers={"Cache-Control": "no-store"})


@app.get("/admin", include_in_schema=False)
def admin_page():
    """管理入口已合并到个人中心，统一跳转 /me。"""
    return RedirectResponse(url="/me", status_code=303)


def _redis_healthy() -> bool:
    try:
        return bool(redis_client.ping())
    except Exception:
        return False


@app.get("/healthz", tags=["系统"], summary="健康检查")
async def healthz() -> JSONResponse:
    """探活：数据库或 Redis 不可用时返回 503，方便容器 / 负载均衡摘除实例。"""
    db_ok = await asyncio.to_thread(check_database)
    redis_ok = await asyncio.to_thread(_redis_healthy)
    ok = db_ok and redis_ok
    payload = {
        "status": "ok" if ok else "degraded",
        "database": db_ok,
        "redis": redis_ok,
        "trace_id": get_trace_id(),
    }
    return JSONResponse(
        status_code=status.HTTP_200_OK if ok else status.HTTP_503_SERVICE_UNAVAILABLE,
        content=payload,
    )


# --------------------------------------------------------------------------- #
# 业务路由
# --------------------------------------------------------------------------- #
# 前缀已经在各自的 router 里定义（/api/audit、/api/auth、/api/admin），这里不要再传 prefix
app.include_router(auth.router)
# 审计和用户管理都只允许管理员
app.include_router(admin.router, dependencies=[Depends(require_admin)])
app.include_router(audit.router, dependencies=[Depends(require_admin)])


if __name__ == "__main__":  # pragma: no cover - 本地调试入口
    import uvicorn

    uvicorn.run(
        "main:app",
        host=os.getenv("HOST", "127.0.0.1"),
        port=int(os.getenv("PORT", "8000")),
        reload=os.getenv("RELOAD", "1") == "1",
        log_level=LOG_LEVEL.lower(),
    )
