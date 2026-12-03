"""JWT 双 token + Redis JTI 黑名单。

- access token：短期（默认 15 分钟），放 ``Authorization: Bearer <token>``；
- refresh token：长期（默认 7 天），放 httpOnly cookie；
- 两个 token 都带 ``jti``；退出登录 / 刷新轮换时把 jti 写进 Redis 黑名单，
  黑名单的 TTL 等于 token 剩余寿命，过期后 key 自动消失，不会无限增长；
- 校验 access token 时先查黑名单，再查用户是否存在。

Redis 里的 key 形如 ``jwt:blacklist:<jti>``。
"""

from __future__ import annotations

import logging
import os
import uuid
from datetime import datetime, timedelta, timezone

import jwt
import redis
from fastapi import Depends, Response
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from database import get_db
from errors import AppError, AuthError
from models import User

logger = logging.getLogger(__name__)

# --------------------------------------------------------------------------- #
# 配置
# --------------------------------------------------------------------------- #
DEFAULT_SECRET = "dev-only-secret-change-me-in-production"
SECRET_KEY = os.getenv("JWT_SECRET", "").strip()
if not SECRET_KEY or SECRET_KEY == DEFAULT_SECRET:
    raise RuntimeError(
        "JWT_SECRET 未设置或仍为默认值，拒绝启动。请生成随机密钥：\n"
        '  python -c "import secrets; print(secrets.token_urlsafe(48))"\n'
        "然后设置环境变量 JWT_SECRET 再启动服务。"
    )
ALGORITHM = "HS256"
ACCESS_TTL = int(os.getenv("JWT_ACCESS_TTL", "900"))        # 15 分钟
REFRESH_TTL = int(os.getenv("JWT_REFRESH_TTL", "604800"))   # 7 天
REDIS_URL = os.getenv("REDIS_URL", "redis://127.0.0.1:6379/0")

REFRESH_COOKIE = "refresh_token"
BLACKLIST_PREFIX = "jwt:blacklist:"

redis_client = redis.Redis.from_url(
    REDIS_URL,
    decode_responses=True,
    socket_timeout=3,
    socket_connect_timeout=3,
)

_bearer = HTTPBearer(auto_error=False)


# --------------------------------------------------------------------------- #
# 生成 / 解析
# --------------------------------------------------------------------------- #
def _now() -> datetime:
    return datetime.now(timezone.utc)


def _encode(user_id: int, token_type: str, ttl: int, extra: dict | None = None) -> tuple[str, str]:
    """返回 (token, jti)。"""
    now = _now()
    payload = {
        "sub": str(user_id),
        "typ": token_type,
        "jti": uuid.uuid4().hex,
        "iat": now,
        "exp": now + timedelta(seconds=ttl),
    }
    if extra:
        payload.update(extra)
    token = jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)
    return token, payload["jti"]


def create_access_token(user: User) -> tuple[str, str]:
    """返回 (token, jti)。"""
    return _encode(user.id, "access", ACCESS_TTL, {"username": user.username})


def create_refresh_token(user: User) -> tuple[str, str]:
    """返回 (token, jti)。"""
    return _encode(user.id, "refresh", REFRESH_TTL)


def decode_token(token: str, expected_type: str) -> dict:
    """解析并校验 token；类型不匹配、过期、签名错误都抛 401。"""
    try:
        payload = jwt.decode(
            token,
            SECRET_KEY,
            algorithms=[ALGORITHM],
            options={"require": ["exp", "iat", "sub", "typ", "jti"]},
        )
    except jwt.ExpiredSignatureError:
        raise AuthError("登录已过期，请刷新或重新登录", code="TOKEN_EXPIRED")
    except jwt.InvalidTokenError:
        raise AuthError("无效的令牌", code="TOKEN_INVALID")

    if payload.get("typ") != expected_type:
        raise AuthError("令牌类型不正确", code="TOKEN_TYPE_MISMATCH")
    return payload


# --------------------------------------------------------------------------- #
# Redis 黑名单
# --------------------------------------------------------------------------- #
def blacklist_token(payload: dict) -> None:
    """把 token 的 jti 拉黑到它自然过期为止。"""
    remaining = int(payload["exp"] - _now().timestamp())
    if remaining <= 0:
        return
    try:
        redis_client.setex(BLACKLIST_PREFIX + payload["jti"], remaining, "1")
    except redis.RedisError as exc:
        # 退出登录不该因为 Redis 抖动而失败：记日志，本地清 cookie 即可
        logger.error("写入 JWT 黑名单失败：%s", exc)


def is_blacklisted(jti: str) -> bool:
    try:
        return bool(redis_client.exists(BLACKLIST_PREFIX + jti))
    except redis.RedisError as exc:
        # 黑名单查不了时按“不可用”拒绝，宁可 503 也不放过可疑 token
        logger.error("查询 JWT 黑名单失败：%s", exc)
        raise AppError("鉴权服务暂不可用，请稍后重试", code="AUTH_SERVICE_UNAVAILABLE", status_code=503)


# --------------------------------------------------------------------------- #
# refresh cookie
# --------------------------------------------------------------------------- #
def set_refresh_cookie(response: Response, token: str) -> None:
    response.set_cookie(
        REFRESH_COOKIE,
        token,
        max_age=REFRESH_TTL,
        httponly=True,       # 前端 JS 读不到，降低 XSS 窃取风险
        samesite="lax",
        path="/",            # 页面路由 /me、/admin 也要能读到它，才能做服务端页面守卫
    )


def clear_refresh_cookie(response: Response) -> None:
    response.delete_cookie(REFRESH_COOKIE, path="/")


# --------------------------------------------------------------------------- #
# 依赖
# --------------------------------------------------------------------------- #
def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer),
    db: Session = Depends(get_db),
) -> User:
    """从 Authorization: Bearer <access> 里解析当前用户。"""
    if credentials is None:
        raise AuthError("未登录，请先登录")

    payload = decode_token(credentials.credentials, "access")
    if is_blacklisted(payload["jti"]):
        raise AuthError("登录已失效，请重新登录", code="TOKEN_REVOKED")

    user = db.get(User, int(payload["sub"]))
    if user is None:
        raise AuthError("用户不存在", code="USER_NOT_FOUND")
    return user


def require_admin(user: User = Depends(get_current_user)) -> User:
    """管理员依赖：在 get_current_user 基础上校验 role。"""
    if user.role != User.ROLE_ADMIN:
        raise AppError("需要管理员权限", code="FORBIDDEN", status_code=403)
    return user
