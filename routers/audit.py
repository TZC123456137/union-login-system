"""登录审计查询接口（只读）。

把 ``login_logs`` 暴露成可查询的接口，用来回答这些问题：

- 某个用户 / 某个 IP / 某段时间登录过几次，成功还是失败；
- 某次请求到底发生了什么 —— 用 trace_id 一次捞出这条链路上的登录记录
  （和 main.py 里带 trace_id 的请求日志对得上）；
- 整体的成功率、活跃用户/IP 数，以及按天的成功/失败趋势。

设计约定：
- 本模块只读，不写库、不改数据；
- 时间参数按服务器本地时间理解（login_time 存的是本地 naive 时间）；
- 生产环境这里必须加管理员鉴权：目前项目还没有 token/用户体系，
  接口暂时是裸奔的，别直接暴露到公网。

用到的索引：trace_id、login_time、users.username 都有；
``status`` 上没有索引，如果以后"按状态+时间段"查得多了，
可以给 login_logs 加一个 (status, login_time) 复合索引。
"""

from __future__ import annotations

import logging
from datetime import date, datetime, timedelta
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel
from sqlalchemy import case, func, select
from sqlalchemy.orm import Session, selectinload

from database import get_db
from models import AuthEvent, LoginLog, User

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/audit", tags=["登录审计"])

LoginStatus = Literal["success", "failed"]
AuthAction = Literal["login", "refresh", "logout", "register"]


# --------------------------------------------------------------------------- #
# 响应模型
# --------------------------------------------------------------------------- #
class LoginLogItem(BaseModel):
    """一条登录日志（带上用户名，方便直接看）。"""

    id: int
    user_id: int | None
    username: str | None = None
    ip_address: str
    login_time: datetime
    trace_id: str
    status: str


class LogPage(BaseModel):
    """分页结果。"""

    total: int
    page: int
    page_size: int
    items: list[LoginLogItem]


class SummaryOut(BaseModel):
    """时间段内的登录概览。"""

    total: int
    success: int
    failed: int
    success_rate: float
    unique_users: int
    unique_ips: int
    start_time: datetime | None = None
    end_time: datetime | None = None


class DailyItem(BaseModel):
    """某一天的登录结果统计。"""

    date: date
    success: int
    failed: int
    total: int


class AuthEventItem(BaseModel):
    """一条认证事件（login / refresh / logout）。"""

    id: int
    user_id: int | None
    username: str | None = None
    action: str
    status: str
    jti: str | None = None
    trace_id: str
    ip_address: str
    created_at: datetime


class AuthEventPage(BaseModel):
    """认证事件分页结果。"""

    total: int
    page: int
    page_size: int
    items: list[AuthEventItem]


# --------------------------------------------------------------------------- #
# 内部工具
# --------------------------------------------------------------------------- #
def _to_item(log: LoginLog) -> LoginLogItem:
    """把 ORM 对象转成响应模型（user 关系由调用方预加载）。"""
    return LoginLogItem(
        id=log.id,
        user_id=log.user_id,
        username=log.user.username if log.user else None,
        ip_address=log.ip_address,
        login_time=log.login_time,
        trace_id=log.trace_id,
        status=log.status,
    )


def _event_to_item(event: AuthEvent) -> AuthEventItem:
    """把 AuthEvent ORM 对象转成响应模型（user 关系由调用方预加载）。"""
    return AuthEventItem(
        id=event.id,
        user_id=event.user_id,
        username=event.user.username if event.user else None,
        action=event.action,
        status=event.status,
        jti=event.jti,
        trace_id=event.trace_id,
        ip_address=event.ip_address,
        created_at=event.created_at,
    )


def _time_filters(start_time: datetime | None, end_time: datetime | None) -> list:
    """拼时间范围条件（闭区间）。"""
    filters = []
    if start_time is not None:
        filters.append(LoginLog.login_time >= start_time)
    if end_time is not None:
        filters.append(LoginLog.login_time <= end_time)
    return filters


def _check_time_range(start_time: datetime | None, end_time: datetime | None) -> None:
    if start_time is not None and end_time is not None and start_time > end_time:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="start_time 不能晚于 end_time",
        )


def _as_date(value) -> date:
    """统一日期类型：MySQL 的 DATE 返回 date，SQLite 的 DATE() 返回字符串。"""
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    return date.fromisoformat(str(value)[:10])


# --------------------------------------------------------------------------- #
# 查询接口
# --------------------------------------------------------------------------- #
@router.get("/logs", response_model=LogPage, summary="分页查询登录日志")
def list_login_logs(
    user_id: int | None = Query(None, ge=1, description="按用户 id 过滤"),
    username: str | None = Query(None, min_length=1, max_length=64, description="按用户名精确过滤"),
    status_: LoginStatus | None = Query(None, alias="status", description="success / failed"),
    ip_address: str | None = Query(None, min_length=1, max_length=45, description="按客户端 IP 精确过滤"),
    trace_id: str | None = Query(None, min_length=8, max_length=64, description="按 trace_id 过滤"),
    start_time: datetime | None = Query(None, description="登录时间下限（含）"),
    end_time: datetime | None = Query(None, description="登录时间上限（含）"),
    page: int = Query(1, ge=1, description="页码，从 1 开始"),
    page_size: int = Query(20, ge=1, le=200, description="每页条数，最大 200"),
    db: Session = Depends(get_db),
) -> LogPage:
    """按条件翻登录日志，默认按时间倒序（最新的在前）。"""
    _check_time_range(start_time, end_time)

    filters = []
    if user_id is not None:
        filters.append(LoginLog.user_id == user_id)
    if username:
        filters.append(User.username == username)
    if status_:
        filters.append(LoginLog.status == status_)
    if ip_address:
        filters.append(LoginLog.ip_address == ip_address.strip())
    if trace_id:
        filters.append(LoginLog.trace_id == trace_id.strip())
    filters.extend(_time_filters(start_time, end_time))

    # 总数：按用户名过滤需要 join users
    count_stmt = select(func.count(LoginLog.id))
    if username:
        count_stmt = count_stmt.join(LoginLog.user)
    if filters:
        count_stmt = count_stmt.where(*filters)
    total = db.scalar(count_stmt) or 0

    stmt = select(LoginLog).options(selectinload(LoginLog.user))
    if username:
        stmt = stmt.join(LoginLog.user)
    if filters:
        stmt = stmt.where(*filters)
    logs = db.scalars(
        stmt.order_by(LoginLog.login_time.desc(), LoginLog.id.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()

    return LogPage(
        total=int(total),
        page=page,
        page_size=page_size,
        items=[_to_item(log) for log in logs],
    )


@router.get("/logs/{log_id}", response_model=LoginLogItem, summary="查询单条登录日志")
def get_login_log(log_id: int, db: Session = Depends(get_db)) -> LoginLogItem:
    log = db.get(LoginLog, log_id)
    if log is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="登录日志不存在",
        )
    return _to_item(log)


@router.get(
    "/traces/{trace_id}",
    response_model=list[LoginLogItem],
    summary="按 trace_id 查询登录记录",
)
def list_logs_by_trace(trace_id: str, db: Session = Depends(get_db)) -> list[LoginLogItem]:
    """排查用：拿响应头里的 X-Trace-ID 直接查这条链路上的登录日志。"""
    logs = db.scalars(
        select(LoginLog)
        .options(selectinload(LoginLog.user))
        .where(LoginLog.trace_id == trace_id.strip())
        .order_by(LoginLog.login_time.asc())
    ).all()
    if not logs:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="没有找到该 trace_id 的登录记录",
        )
    return [_to_item(log) for log in logs]


@router.get("/events", response_model=AuthEventPage, summary="分页查询认证事件（login / refresh / logout）")
def list_auth_events(
    user_id: int | None = Query(None, ge=1, description="按用户 id 过滤"),
    username: str | None = Query(None, min_length=1, max_length=64, description="按用户名精确过滤"),
    action: AuthAction | None = Query(None, description="login / refresh / logout"),
    status_: LoginStatus | None = Query(None, alias="status", description="success / failed"),
    trace_id: str | None = Query(None, min_length=8, max_length=64, description="按 trace_id 过滤"),
    start_time: datetime | None = Query(None, description="事件时间下限（含）"),
    end_time: datetime | None = Query(None, description="事件时间上限（含）"),
    page: int = Query(1, ge=1, description="页码，从 1 开始"),
    page_size: int = Query(20, ge=1, le=200, description="每页条数，最大 200"),
    db: Session = Depends(get_db),
) -> AuthEventPage:
    """token 生命周期审计：登录、刷新、退出，带 jti 与 trace_id。"""
    _check_time_range(start_time, end_time)

    filters = []
    if user_id is not None:
        filters.append(AuthEvent.user_id == user_id)
    if username:
        filters.append(User.username == username)
    if action:
        filters.append(AuthEvent.action == action)
    if status_:
        filters.append(AuthEvent.status == status_)
    if trace_id:
        filters.append(AuthEvent.trace_id == trace_id.strip())
    if start_time is not None:
        filters.append(AuthEvent.created_at >= start_time)
    if end_time is not None:
        filters.append(AuthEvent.created_at <= end_time)

    count_stmt = select(func.count(AuthEvent.id))
    if username:
        count_stmt = count_stmt.join(AuthEvent.user)
    if filters:
        count_stmt = count_stmt.where(*filters)
    total = db.scalar(count_stmt) or 0

    stmt = select(AuthEvent).options(selectinload(AuthEvent.user))
    if username:
        stmt = stmt.join(AuthEvent.user)
    if filters:
        stmt = stmt.where(*filters)
    events = db.scalars(
        stmt.order_by(AuthEvent.created_at.desc(), AuthEvent.id.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()

    return AuthEventPage(
        total=int(total),
        page=page,
        page_size=page_size,
        items=[_event_to_item(event) for event in events],
    )


# --------------------------------------------------------------------------- #
# 统计接口
# --------------------------------------------------------------------------- #
@router.get("/stats/summary", response_model=SummaryOut, summary="登录统计概览")
def summary(
    start_time: datetime | None = Query(None),
    end_time: datetime | None = Query(None),
    db: Session = Depends(get_db),
) -> SummaryOut:
    """总数、成功/失败数、成功率、涉及的用户数与 IP 数。"""
    _check_time_range(start_time, end_time)
    filters = _time_filters(start_time, end_time)

    stmt = select(
        func.count(LoginLog.id),
        func.sum(case((LoginLog.status == LoginLog.STATUS_SUCCESS, 1), else_=0)),
        func.sum(case((LoginLog.status == LoginLog.STATUS_FAILED, 1), else_=0)),
        func.count(func.distinct(LoginLog.user_id)),
        func.count(func.distinct(LoginLog.ip_address)),
    )
    if filters:
        stmt = stmt.where(*filters)
    total, success, failed, unique_users, unique_ips = db.execute(stmt).one()

    total = int(total or 0)
    success = int(success or 0)
    failed = int(failed or 0)
    return SummaryOut(
        total=total,
        success=success,
        failed=failed,
        success_rate=round(success / total, 4) if total else 0.0,
        unique_users=int(unique_users or 0),
        unique_ips=int(unique_ips or 0),
        start_time=start_time,
        end_time=end_time,
    )


@router.get("/stats/daily", response_model=list[DailyItem], summary="按天统计登录结果")
def daily_stats(
    days: int = Query(7, ge=1, le=90, description="统计最近几天（含今天）"),
    db: Session = Depends(get_db),
) -> list[DailyItem]:
    """最近 N 天每天的成功/失败数，没有数据的日期补 0，方便直接画图。"""
    today = datetime.now().replace(hour=0, minute=0, second=0, microsecond=0)
    since = today - timedelta(days=days - 1)

    day_expr = func.date(LoginLog.login_time)
    rows = db.execute(
        select(
            day_expr.label("day"),
            func.sum(case((LoginLog.status == LoginLog.STATUS_SUCCESS, 1), else_=0)),
            func.sum(case((LoginLog.status == LoginLog.STATUS_FAILED, 1), else_=0)),
        )
        .where(LoginLog.login_time >= since)
        .group_by(day_expr)
        .order_by(day_expr)
    ).all()

    # MySQL 的 SUM 返回 Decimal，这里统一转成 int
    by_day = {_as_date(row[0]): (int(row[1] or 0), int(row[2] or 0)) for row in rows}

    result: list[DailyItem] = []
    base_day = datetime.now().date()
    for offset in range(days - 1, -1, -1):
        current = base_day - timedelta(days=offset)
        success, failed = by_day.get(current, (0, 0))
        result.append(
            DailyItem(
                date=current,
                success=success,
                failed=failed,
                total=success + failed,
            )
        )
    return result
