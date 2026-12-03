"""基于 Redis ZSET 的滑动窗口限流。

原理（每个被限流对象一个 ZSET）::

    key    = rate:<scope>:<identifier>       例如 rate:login:ip:127.0.0.1
    member = "<毫秒时间戳>:<随机后缀>"         保证同毫秒也不重复
    score  = 毫秒时间戳

每次请求执行一段 Lua：

1. ``ZREMRANGEBYSCORE key -inf now-window``：把窗口外的旧记录删掉；
2. ``ZCARD key``：数窗口内还剩几次；
3. 未超限：``ZADD key now member``，并 ``PEXPIRE`` 把整个 key 的寿命设为窗口长度；
4. 超限：取窗口内最早的一条，算出还要等多少毫秒。

“清理 + 计数 + 写入”在 Lua 里一次完成，保证原子性；
用 ZSET 而不是简单计数器，才能实现“任意时刻往前推 window 秒”的滑动窗口。
"""

from __future__ import annotations

import logging
import os
import time
import uuid

import redis

from errors import AppError
from security import redis_client

logger = logging.getLogger(__name__)

# 默认：同一 IP 60 秒内最多 10 次登录
LOGIN_LIMIT = int(os.getenv("LOGIN_RATE_LIMIT", "10"))
LOGIN_WINDOW = int(os.getenv("LOGIN_RATE_WINDOW", "60"))
REGISTER_LIMIT = int(os.getenv("REGISTER_RATE_LIMIT", "5"))
REGISTER_WINDOW = int(os.getenv("REGISTER_RATE_WINDOW", "600"))
LOGIN_FAIL_LIMIT = int(os.getenv("LOGIN_FAIL_LIMIT", "5"))
LOGIN_LOCK_SECONDS = int(os.getenv("LOGIN_LOCK_SECONDS", "600"))
RATE_LIMIT_ENABLED = os.getenv("RATE_LIMIT_ENABLED", "1") == "1"

_SLIDING_WINDOW_LUA = """
local key = KEYS[1]
local now = tonumber(ARGV[1])
local window = tonumber(ARGV[2])
local limit = tonumber(ARGV[3])
local member = ARGV[4]

redis.call('ZREMRANGEBYSCORE', key, '-inf', now - window)
local count = redis.call('ZCARD', key)

if count >= limit then
    local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
    local retry = window
    if oldest[2] then
        retry = (tonumber(oldest[2]) + window) - now
    end
    return {0, count, retry}
end

redis.call('ZADD', key, now, member)
redis.call('PEXPIRE', key, window)
return {1, count + 1, 0}
"""

_sliding_window = redis_client.register_script(_SLIDING_WINDOW_LUA)


def check_rate_limit(
    scope: str,
    identifier: str,
    *,
    limit: int,
    window_seconds: int,
) -> tuple[bool, int, int]:
    """返回 ``(是否放行, 剩余次数, 建议重试秒数)``。"""
    now_ms = int(time.time() * 1000)
    window_ms = window_seconds * 1000
    key = f"rate:{scope}:{identifier}"
    member = f"{now_ms}:{uuid.uuid4().hex[:8]}"

    try:
        allowed, count, retry_ms = _sliding_window(
            keys=[key], args=[now_ms, window_ms, limit, member]
        )
    except redis.RedisError as exc:
        # 限流依赖 Redis；Redis 挂了按放行处理，避免把正常用户全挡在门外（可用性优先）
        logger.error("限流检查失败（按放行处理）：%s", exc)
        return True, limit, 0

    allowed = bool(int(allowed))
    count = int(count)
    remaining = max(0, limit - count)
    retry_after = max(1, int(retry_ms / 1000) + 1) if not allowed else 0
    return allowed, remaining, retry_after


def enforce_login_rate_limit(ip_address: str) -> int:
    """登录限流（IP 维度），超限抛 429；返回剩余可用次数。"""
    if not RATE_LIMIT_ENABLED:
        return LOGIN_LIMIT

    allowed, remaining, retry_after = check_rate_limit(
        "login:ip",
        ip_address,
        limit=LOGIN_LIMIT,
        window_seconds=LOGIN_WINDOW,
    )
    if not allowed:
        logger.warning("登录被限流：ip=%s retry_after=%ss", ip_address, retry_after)
        raise AppError(
            f"操作太频繁，请 {retry_after} 秒后再试",
            code="RATE_LIMITED",
            status_code=429,
            data={"retry_after": retry_after, "remaining": 0},
            headers={"Retry-After": str(retry_after)},
        )
    return remaining


def enforce_register_rate_limit(ip_address: str) -> int:
    """注册限流（IP 维度），超限抛 429；返回剩余可用次数。"""
    if not RATE_LIMIT_ENABLED:
        return REGISTER_LIMIT

    allowed, remaining, retry_after = check_rate_limit(
        "register:ip",
        ip_address,
        limit=REGISTER_LIMIT,
        window_seconds=REGISTER_WINDOW,
    )
    if not allowed:
        logger.warning("注册被限流：ip=%s retry_after=%ss", ip_address, retry_after)
        raise AppError(
            f"注册太频繁，请 {retry_after} 秒后再试",
            code="RATE_LIMITED",
            status_code=429,
            data={"retry_after": retry_after, "remaining": 0},
            headers={"Retry-After": str(retry_after)},
        )
    return remaining


def _user_key(username: str) -> str:
    return f"login:user:{username.strip().lower()}"


def login_lock_remaining(username: str) -> int:
    """账号被锁的剩余秒数；0 表示没锁。"""
    try:
        ttl = redis_client.ttl("lock:" + _user_key(username))
        return max(0, int(ttl))
    except redis.RedisError as exc:
        logger.error("查询登录锁定失败：%s", exc)
        return 0


def record_login_failure(username: str) -> int:
    """记一次失败；达到阈值就锁定，返回锁定秒数（未锁定返回 0）。"""
    key = "fail:" + _user_key(username)
    try:
        count = redis_client.incr(key)
        if count == 1:
            redis_client.expire(key, LOGIN_LOCK_SECONDS)
        if count >= LOGIN_FAIL_LIMIT:
            redis_client.setex("lock:" + _user_key(username), LOGIN_LOCK_SECONDS, "1")
            logger.warning("账号被锁定：username=%s", username)
            return LOGIN_LOCK_SECONDS
    except redis.RedisError as exc:
        logger.error("记录登录失败次数失败：%s", exc)
    return 0


def clear_login_failures(username: str) -> None:
    """登录成功后清零失败计数。"""
    try:
        redis_client.delete("fail:" + _user_key(username))
    except redis.RedisError as exc:
        logger.error("清理登录失败计数失败：%s", exc)
