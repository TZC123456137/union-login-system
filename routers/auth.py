"""登录认证：密码校验 + 登录审计 + JWT 双 token + 认证事件审计。

接口：
    POST /api/auth/register 注册普通用户（用户名 3~32 位字母/数字/下划线，密码至少 6 位）
    POST /api/auth/login    用户名密码登录，返回 access token，refresh token 写进 httpOnly cookie
    POST /api/auth/refresh  用 cookie 里的 refresh token 换新的 access token（并轮换 refresh）
    POST /api/auth/logout   退出登录：把 access / refresh 的 jti 拉黑并清除 cookie
    GET  /api/auth/me       取当前登录用户（需要 Authorization: Bearer <access>）

审计分工：
- login_logs：每次“登录”的结果（成功/失败）；
- auth_events：token 生命周期事件（login / refresh / logout），带 jti + trace_id，
  可以回答“哪个令牌、在哪次请求里、被谁用了”。

约定：
- 密码只存 bcrypt 哈希，永远不要明文比较、明文入库；
- trace_id 直接取中间件写好的 request.state.trace_id，它和响应头
  X-Trace-ID、服务器日志里的 id 是同一个，方便事后用
  /api/audit/traces/{trace_id} 反查。

注意：接口本身不做限流。生产环境建议对同一 IP 的连续失败做计数/锁定，
否则可以被拿来暴力撞库。
"""

from __future__ import annotations

import logging
import re
from datetime import datetime

import bcrypt
from fastapi import APIRouter, Depends, Query, Request, Response
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from database import get_db
from errors import AppError, AuthError
from models import AuthEvent, LoginLog, User
from rate_limit import (
    LOGIN_LIMIT,
    REGISTER_LIMIT,
    clear_login_failures,
    enforce_login_rate_limit,
    enforce_register_rate_limit,
    login_lock_remaining,
    record_login_failure,
)
from responses import ok
from security import (
    ACCESS_TTL,
    REFRESH_COOKIE,
    blacklist_token,
    clear_refresh_cookie,
    create_access_token,
    create_refresh_token,
    decode_token,
    get_current_user,
    is_blacklisted,
    set_refresh_cookie,
)

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/auth", tags=["用户鉴权"])


# --------------------------------------------------------------------------- #
# 请求 / 响应模型
# --------------------------------------------------------------------------- #
class LoginRequest(BaseModel):
    """登录入参：必须走 JSON body，不要用 query 参数（密码会进 URL 和访问日志）。"""

    username: str = Field(min_length=1, max_length=64, description="用户名")
    password: str = Field(min_length=1, max_length=128, description="明文密码，仅用于本次校验")


class RegisterRequest(BaseModel):
    """注册入参：用户名 3~32 位字母/数字/下划线，密码至少 8 位且含字母和数字。"""

    username: str = Field(min_length=3, max_length=32, pattern=r"^[A-Za-z0-9_]+$")
    password: str = Field(min_length=8, max_length=64)

    @field_validator("password")
    @classmethod
    def _password_strength(cls, value: str) -> str:
        if not re.search(r"[A-Za-z]", value) or not re.search(r"\d", value):
            raise ValueError("密码必须同时包含字母和数字")
        return value


class RegisterOut(BaseModel):
    user_id: int
    username: str
    trace_id: str


class TokenOut(BaseModel):
    """刷新接口的返回。"""

    access_token: str
    token_type: str = "bearer"
    expires_in: int


class LoginOut(TokenOut):
    """登录成功：access token 在 body，refresh token 在 Set-Cookie。"""

    user_id: int
    username: str
    role: str
    trace_id: str


class UserOut(BaseModel):
    id: int
    username: str
    role: str


class MyLogItem(BaseModel):
    """个人中心的最近登录记录。"""

    id: int
    ip_address: str
    login_time: datetime
    trace_id: str
    status: str


# --------------------------------------------------------------------------- #
# 密码工具
# --------------------------------------------------------------------------- #
def hash_password(raw: str) -> str:
    """生成 bcrypt 哈希，入库用。"""
    return bcrypt.hashpw(raw.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def verify_password(raw: str, hashed: str) -> bool:
    """校验明文密码和库里的哈希是否匹配。"""
    try:
        return bcrypt.checkpw(raw.encode("utf-8"), hashed.encode("utf-8"))
    except ValueError:
        # 库里的值不是合法 bcrypt 哈希（比如历史明文数据），一律按失败处理
        return False


# --------------------------------------------------------------------------- #
# 审计写入
# --------------------------------------------------------------------------- #
def _request_context(request: Request) -> tuple[str, str]:
    """(trace_id, ip_address)，两个审计表都要用。"""
    trace_id = getattr(request.state, "trace_id", None) or "-"
    ip_address = request.client.host if request.client else "unknown"
    return trace_id, ip_address


def create_login_log(
    db: Session,
    user_id: int | None,
    status: str,
    trace_id: str,
    ip_address: str,
) -> LoginLog:
    """写一条登录日志并提交。

    单独 commit 是有意的：登录本身只读 users，日志写失败就应该报错暴露出来，
    而不是悄悄丢掉审计记录。
    """
    log = LoginLog(
        user_id=user_id,
        status=status,
        trace_id=trace_id,
        ip_address=ip_address,
        # login_time 由模型默认值自动填
    )
    db.add(log)
    db.commit()
    return log


def create_auth_event(
    db: Session,
    *,
    action: str,
    status: str,
    user_id: int | None,
    jti: str | None,
    trace_id: str,
    ip_address: str,
) -> AuthEvent:
    """写一条认证事件（login / refresh / logout）。"""
    event = AuthEvent(
        user_id=user_id,
        action=action,
        status=status,
        jti=jti,
        trace_id=trace_id,
        ip_address=ip_address,
    )
    db.add(event)
    db.commit()
    return event


# --------------------------------------------------------------------------- #
# 注册
# --------------------------------------------------------------------------- #
@router.post("/register", response_model=RegisterOut, status_code=201, summary="注册新用户")
def register(
    body: RegisterRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> RegisterOut:
    """注册普通用户（角色区分后续再加）。

    - 用户名重复 → 409 USERNAME_TAKEN；
    - 注册成功写一条 auth_events(action=register)；
    - 注册本身不发 token，注册完回登录页登录。
    """
    trace_id, ip_address = _request_context(request)

    remaining = enforce_register_rate_limit(ip_address)
    response.headers["X-RateLimit-Limit"] = str(REGISTER_LIMIT)
    response.headers["X-RateLimit-Remaining"] = str(remaining)

    existing = db.execute(
        select(User).where(User.username == body.username)
    ).scalar_one_or_none()
    if existing is not None:
        create_auth_event(
            db,
            action=AuthEvent.ACTION_REGISTER,
            status=AuthEvent.STATUS_FAILED,
            user_id=existing.id,
            jti=None,
            trace_id=trace_id,
            ip_address=ip_address,
        )
        raise AppError("用户名已被占用", code="USERNAME_TAKEN", status_code=409)

    user = User(
        username=body.username,
        password=hash_password(body.password),
        role=User.ROLE_USER,  # 注册一律是普通用户，管理员只能由管理员授予
    )
    db.add(user)
    try:
        db.commit()
    except IntegrityError:
        # 并发注册同名时由唯一索引兜底
        db.rollback()
        create_auth_event(
            db,
            action=AuthEvent.ACTION_REGISTER,
            status=AuthEvent.STATUS_FAILED,
            user_id=None,
            jti=None,
            trace_id=trace_id,
            ip_address=ip_address,
        )
        raise AppError("用户名已被占用", code="USERNAME_TAKEN", status_code=409)
    db.refresh(user)

    create_auth_event(
        db,
        action=AuthEvent.ACTION_REGISTER,
        status=AuthEvent.STATUS_SUCCESS,
        user_id=user.id,
        jti=None,
        trace_id=trace_id,
        ip_address=ip_address,
    )
    logger.info("注册成功：username=%s ip=%s", user.username, ip_address)
    return RegisterOut(user_id=user.id, username=user.username, trace_id=trace_id)


# --------------------------------------------------------------------------- #
# 登录 / 刷新 / 登出
# --------------------------------------------------------------------------- #
@router.post("/login", response_model=LoginOut, summary="用户名密码登录（签发双 token）")
def login(
    body: LoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> LoginOut:
    trace_id, ip_address = _request_context(request)

    # 滑动窗口限流：同一 IP 在窗口内最多尝试 N 次，超限直接 429
    remaining = enforce_login_rate_limit(ip_address)
    response.headers["X-RateLimit-Limit"] = str(LOGIN_LIMIT)
    response.headers["X-RateLimit-Remaining"] = str(remaining)

    # 账号维度：连续失败达到阈值后锁定一段时间（和 IP 限流互补）
    locked_seconds = login_lock_remaining(body.username)
    if locked_seconds > 0:
        raise AppError(
            f"账号已锁定，请 {locked_seconds} 秒后再试",
            code="ACCOUNT_LOCKED",
            status_code=429,
            data={"retry_after": locked_seconds},
            headers={"Retry-After": str(locked_seconds)},
        )

    user = db.execute(
        select(User).where(User.username == body.username)
    ).scalar_one_or_none()

    # 用户不存在或密码错误，统一提示，避免被用来枚举账号
    if user is None or not verify_password(body.password, user.password):
        create_login_log(
            db,
            user_id=user.id if user else None,
            status=LoginLog.STATUS_FAILED,
            trace_id=trace_id,
            ip_address=ip_address,
        )
        create_auth_event(
            db,
            action=AuthEvent.ACTION_LOGIN,
            status=AuthEvent.STATUS_FAILED,
            user_id=user.id if user else None,
            jti=None,
            trace_id=trace_id,
            ip_address=ip_address,
        )
        logger.warning("登录失败：username=%r ip=%s", body.username[:64], ip_address)
        lock_seconds = record_login_failure(body.username)
        if lock_seconds:
            logger.warning("连续登录失败，账号锁定 %s 秒：username=%r", lock_seconds, body.username[:64])
        raise AuthError("用户名或密码错误", code="BAD_CREDENTIALS")

    create_login_log(
        db,
        user_id=user.id,
        status=LoginLog.STATUS_SUCCESS,
        trace_id=trace_id,
        ip_address=ip_address,
    )

    access_token, _access_jti = create_access_token(user)
    refresh_token, refresh_jti = create_refresh_token(user)
    set_refresh_cookie(response, refresh_token)

    create_auth_event(
        db,
        action=AuthEvent.ACTION_LOGIN,
        status=AuthEvent.STATUS_SUCCESS,
        user_id=user.id,
        jti=refresh_jti,
        trace_id=trace_id,
        ip_address=ip_address,
    )
    clear_login_failures(body.username)
    logger.info("登录成功：username=%s ip=%s", user.username, ip_address)
    return LoginOut(
        access_token=access_token,
        expires_in=ACCESS_TTL,
        user_id=user.id,
        username=user.username,
        role=user.role,
        trace_id=trace_id,
    )


@router.post("/refresh", response_model=TokenOut, summary="用 refresh token 换新的 access token")
def refresh(
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> TokenOut:
    trace_id, ip_address = _request_context(request)

    token = request.cookies.get(REFRESH_COOKIE)
    if not token:
        create_auth_event(
            db,
            action=AuthEvent.ACTION_REFRESH,
            status=AuthEvent.STATUS_FAILED,
            user_id=None,
            jti=None,
            trace_id=trace_id,
            ip_address=ip_address,
        )
        raise AuthError("缺少刷新令牌，请重新登录", code="REFRESH_MISSING")

    try:
        payload = decode_token(token, "refresh")
    except AppError:
        create_auth_event(
            db,
            action=AuthEvent.ACTION_REFRESH,
            status=AuthEvent.STATUS_FAILED,
            user_id=None,
            jti=None,
            trace_id=trace_id,
            ip_address=ip_address,
        )
        raise

    user_id = int(payload["sub"])

    if is_blacklisted(payload["jti"]):
        create_auth_event(
            db,
            action=AuthEvent.ACTION_REFRESH,
            status=AuthEvent.STATUS_FAILED,
            user_id=user_id,
            jti=payload["jti"],
            trace_id=trace_id,
            ip_address=ip_address,
        )
        raise AuthError("刷新令牌已失效，请重新登录", code="REFRESH_REVOKED")

    user = db.get(User, user_id)
    if user is None:
        create_auth_event(
            db,
            action=AuthEvent.ACTION_REFRESH,
            status=AuthEvent.STATUS_FAILED,
            user_id=None,
            jti=payload["jti"],
            trace_id=trace_id,
            ip_address=ip_address,
        )
        raise AuthError("用户不存在", code="USER_NOT_FOUND")

    # 轮换：旧 refresh 的 jti 立即拉黑，旧 token 不能再换第二次
    blacklist_token(payload)

    access_token, _access_jti = create_access_token(user)
    new_refresh, _new_refresh_jti = create_refresh_token(user)
    set_refresh_cookie(response, new_refresh)

    create_auth_event(
        db,
        action=AuthEvent.ACTION_REFRESH,
        status=AuthEvent.STATUS_SUCCESS,
        user_id=user.id,
        jti=payload["jti"],
        trace_id=trace_id,
        ip_address=ip_address,
    )
    logger.info("刷新令牌：username=%s ip=%s", user.username, ip_address)
    return TokenOut(access_token=access_token, expires_in=ACCESS_TTL)


@router.post("/logout", summary="退出登录（jti 拉黑 + 清 cookie）")
def logout(
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> dict:
    trace_id, ip_address = _request_context(request)
    user_id: int | None = None
    used_jti: str | None = None
    had_token = False

    # 有 access token 就把它拉黑，立刻失效
    authorization = request.headers.get("authorization", "")
    if authorization.lower().startswith("bearer "):
        had_token = True
        try:
            payload = decode_token(authorization[7:].strip(), "access")
            user_id = int(payload["sub"])
            used_jti = payload["jti"]
            blacklist_token(payload)
        except AppError:
            pass  # token 已过期/非法：不需要再拉黑

    # refresh token 同理
    refresh_token = request.cookies.get(REFRESH_COOKIE)
    if refresh_token:
        had_token = True
        try:
            payload = decode_token(refresh_token, "refresh")
            user_id = user_id or int(payload["sub"])
            used_jti = used_jti or payload["jti"]
            blacklist_token(payload)
        except AppError:
            pass

    if had_token:
        create_auth_event(
            db,
            action=AuthEvent.ACTION_LOGOUT,
            status=AuthEvent.STATUS_SUCCESS,
            user_id=user_id,
            jti=used_jti,
            trace_id=trace_id,
            ip_address=ip_address,
        )

    clear_refresh_cookie(response)
    logger.info("退出登录")
    return {"message": "已退出登录"}


@router.get("/my-logs", response_model=list[MyLogItem], summary="我的最近登录记录")
def my_logs(
    limit: int = Query(5, ge=1, le=20),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[MyLogItem]:
    """只查当前登录用户自己的登录记录，和 trace_id 一起返回。"""
    rows = db.scalars(
        select(LoginLog)
        .where(LoginLog.user_id == user.id)
        .order_by(LoginLog.login_time.desc(), LoginLog.id.desc())
        .limit(limit)
    ).all()
    return [
        MyLogItem(
            id=row.id,
            ip_address=row.ip_address,
            login_time=row.login_time,
            trace_id=row.trace_id,
            status=row.status,
        )
        for row in rows
    ]


@router.get("/me", response_model=UserOut, summary="当前登录用户")
def me(user: User = Depends(get_current_user)):
    # 函数封装法：显式构造标准响应（中间件会补齐 trace_id）
    return ok(UserOut(id=user.id, username=user.username, role=user.role))
