"""管理员接口：用户列表、修改用户角色。

所有接口都通过 ``require_admin`` 依赖，普通用户访问返回 403 FORBIDDEN。
"""

from __future__ import annotations

import logging
from datetime import datetime
from typing import Literal

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload

from database import get_db
from errors import AppError
from models import RoleChange, User
from security import require_admin

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/admin", tags=["用户管理"])


class UserItem(BaseModel):
    id: int
    username: str
    role: str


class RoleUpdate(BaseModel):
    role: Literal["admin", "user"]


class RoleChangeItem(BaseModel):
    id: int
    operator_username: str | None = None
    target_username: str | None = None
    old_role: str
    new_role: str
    trace_id: str
    created_at: datetime


def _item(user: User) -> UserItem:
    return UserItem(id=user.id, username=user.username, role=user.role)


@router.get("/users", response_model=list[UserItem], summary="用户列表（仅管理员）")
def list_users(
    operator: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> list[UserItem]:
    users = db.scalars(select(User).order_by(User.id)).all()
    return [_item(user) for user in users]


@router.patch("/users/{user_id}/role", response_model=UserItem, summary="修改用户角色（仅管理员）")
def update_user_role(
    user_id: int,
    body: RoleUpdate,
    request: Request,
    operator: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> UserItem:
    if user_id == operator.id:
        raise AppError("不能修改自己的角色", code="CANNOT_CHANGE_SELF", status_code=400)

    target = db.get(User, user_id)
    if target is None:
        raise AppError("用户不存在", code="USER_NOT_FOUND", status_code=404)

    if target.role == User.ROLE_ADMIN and body.role != User.ROLE_ADMIN:
        admins = db.scalar(select(func.count(User.id)).where(User.role == User.ROLE_ADMIN)) or 0
        if admins <= 1:
            raise AppError("系统里至少要保留一个管理员", code="LAST_ADMIN", status_code=409)

    old_role = target.role
    target.role = body.role
    trace_id = getattr(request.state, "trace_id", None) or "-"
    db.add(
        RoleChange(
            operator_id=operator.id,
            target_id=target.id,
            old_role=old_role,
            new_role=body.role,
            trace_id=trace_id,
        )
    )
    db.commit()
    db.refresh(target)
    logger.info(
        "角色变更：operator=%s target=%s %s -> %s",
        operator.username,
        target.username,
        old_role,
        body.role,
    )
    return _item(target)


@router.get("/role-changes", response_model=list[RoleChangeItem], summary="角色变更记录（仅管理员）")
def list_role_changes(
    operator: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> list[RoleChangeItem]:
    rows = db.scalars(
        select(RoleChange)
        .options(
            selectinload(RoleChange.operator),
            selectinload(RoleChange.target),
        )
        .order_by(RoleChange.created_at.desc(), RoleChange.id.desc())
        .limit(50)
    ).all()
    return [
        RoleChangeItem(
            id=row.id,
            operator_username=row.operator.username if row.operator else None,
            target_username=row.target.username if row.target else None,
            old_role=row.old_role,
            new_role=row.new_role,
            trace_id=row.trace_id,
            created_at=row.created_at,
        )
        for row in rows
    ]
