"""ORM 数据模型：用户表与登录日志表。

表结构::

    users       id, username, password
    login_logs  id, user_id, ip_address, login_time, trace_id, status

说明：
- 表名用复数小写下划线（users / login_logs），MySQL 在 Linux 上表名大小写敏感，
  统一小写可以避免换系统部署后找不到表。
- ``password`` 只存哈希值（如 bcrypt / argon2 结果），不要存明文。
- ``login_logs.trace_id`` 与 main.py 的全链路请求追踪 id 对应，
  排查某次登录时可用它把请求日志和数据库记录串起来。
"""

from __future__ import annotations

from datetime import datetime
from typing import Optional

from sqlalchemy import DateTime, ForeignKey, Index, Integer, String, func
from sqlalchemy.orm import Mapped, mapped_column, relationship

from database import Base


class User(Base):
    """用户表 users。"""

    ROLE_ADMIN = "admin"
    ROLE_USER = "user"
    ROLE_CHOICES = (ROLE_ADMIN, ROLE_USER)

    __tablename__ = "users"
    __table_args__ = {
        "mysql_engine": "InnoDB",
        "mysql_charset": "utf8mb4",
        "comment": "用户表",
    }

    id: Mapped[int] = mapped_column(
        Integer,
        primary_key=True,
        autoincrement=True,
        comment="主键",
    )
    username: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
        unique=True,  # 用户名唯一，同时会建立唯一索引，登录查询走索引
        comment="用户名",
    )
    password: Mapped[str] = mapped_column(
        String(255),
        nullable=False,
        comment="密码哈希（不要存明文）",
    )
    role: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        default=ROLE_USER,
        server_default=ROLE_USER,
        comment="角色：admin / user",
    )

    # 一对多：一个用户对应多条登录日志
    # 故意不加 delete-orphan：删用户时由数据库把日志的 user_id 置 NULL（SET NULL），
    # 审计记录要保留下来，不能跟着用户一起消失
    login_logs: Mapped[list["LoginLog"]] = relationship(
        back_populates="user",
        passive_deletes=True,
    )

    def __repr__(self) -> str:  # pragma: no cover - 调试用
        return f"<User id={self.id} username={self.username!r}>"


class LoginLog(Base):
    """登录日志表 login_logs。"""

    # status 字段的取值常量，写日志时统一引用，避免手写字符串写错
    STATUS_SUCCESS = "success"
    STATUS_FAILED = "failed"

    __tablename__ = "login_logs"
    __table_args__ = (
        # 审计时最常见的查询：某用户在一段时间内的登录记录
        Index("ix_login_logs_user_id_login_time", "user_id", "login_time"),
        {
            "mysql_engine": "InnoDB",
            "mysql_charset": "utf8mb4",
            "comment": "登录日志表",
        },
    )

    id: Mapped[int] = mapped_column(
        Integer,
        primary_key=True,
        autoincrement=True,
        comment="主键",
    )
    user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,  # 登录失败且用户不存在时没有 user_id
        # 不单独建索引：下面的复合索引 (user_id, login_time) 已能覆盖按 user_id 的查询
        comment="关联用户 id；登录失败且用户不存在时为 NULL",
    )
    ip_address: Mapped[str] = mapped_column(
        String(45),  # IPv4 最长 15 位，IPv6 最长 45 位
        nullable=False,
        comment="客户端 IP",
    )
    login_time: Mapped[datetime] = mapped_column(
        DateTime,
        nullable=False,
        default=datetime.now,  # Python 侧生成，保留微秒精度
        server_default=func.now(),  # 直接写 SQL / 建表默认值兜底
        index=True,
        comment="登录时间",
    )
    trace_id: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
        index=True,
        comment="全链路追踪 id",
    )
    status: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        default=STATUS_SUCCESS,
        comment="登录结果：success / failed",
    )

    user: Mapped[Optional["User"]] = relationship(back_populates="login_logs")

    def __repr__(self) -> str:  # pragma: no cover - 调试用
        return (
            f"<LoginLog id={self.id} user_id={self.user_id} "
            f"status={self.status!r} trace_id={self.trace_id!r}>"
        )


class AuthEvent(Base):
    """认证事件表 auth_events：token 生命周期的审计。

    和 login_logs 的区别：
    - login_logs 只记录“登录”；
    - auth_events 记录 login / refresh / logout，带 jti + trace_id，
      能回答“哪个令牌、在哪次请求里、被谁用了”。
    """

    ACTION_LOGIN = "login"
    ACTION_REFRESH = "refresh"
    ACTION_LOGOUT = "logout"
    ACTION_REGISTER = "register"

    STATUS_SUCCESS = "success"
    STATUS_FAILED = "failed"

    __tablename__ = "auth_events"
    __table_args__ = (
        Index("ix_auth_events_user_id_created_at", "user_id", "created_at"),
        {
            "mysql_engine": "InnoDB",
            "mysql_charset": "utf8mb4",
            "comment": "认证事件表",
        },
    )

    id: Mapped[int] = mapped_column(
        Integer,
        primary_key=True,
        autoincrement=True,
        comment="主键",
    )
    user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
        comment="关联用户 id；用户不存在时为 NULL",
    )
    action: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        comment="动作：login / refresh / logout",
    )
    status: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        comment="结果：success / failed",
    )
    jti: Mapped[str | None] = mapped_column(
        String(36),
        nullable=True,
        index=True,
        comment="本次涉及的 token jti",
    )
    trace_id: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
        index=True,
        comment="全链路追踪 id",
    )
    ip_address: Mapped[str] = mapped_column(
        String(45),
        nullable=False,
        comment="客户端 IP",
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime,
        nullable=False,
        default=datetime.now,
        index=True,
        comment="事件时间",
    )

    user: Mapped[Optional["User"]] = relationship()

    def __repr__(self) -> str:  # pragma: no cover - 调试用
        return (
            f"<AuthEvent id={self.id} action={self.action!r} "
            f"status={self.status!r} trace_id={self.trace_id!r}>"
        )


class RoleChange(Base):
    """角色变更审计表 role_changes：谁把谁从什么角色改成了什么角色。"""

    __tablename__ = "role_changes"
    __table_args__ = (
        Index("ix_role_changes_created_at", "created_at"),
        {
            "mysql_engine": "InnoDB",
            "mysql_charset": "utf8mb4",
            "comment": "角色变更记录",
        },
    )

    id: Mapped[int] = mapped_column(
        Integer,
        primary_key=True,
        autoincrement=True,
        comment="主键",
    )
    operator_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
        comment="操作人",
    )
    target_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
        comment="被修改的用户",
    )
    old_role: Mapped[str] = mapped_column(String(16), nullable=False, comment="原角色")
    new_role: Mapped[str] = mapped_column(String(16), nullable=False, comment="新角色")
    trace_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True, comment="全链路追踪 id")
    created_at: Mapped[datetime] = mapped_column(
        DateTime,
        nullable=False,
        default=datetime.now,
        comment="变更时间",
    )

    operator: Mapped[Optional["User"]] = relationship(foreign_keys=[operator_id])
    target: Mapped[Optional["User"]] = relationship(foreign_keys=[target_id])
