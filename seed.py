r"""一键初始化演示数据（可重复执行）。

用法（先设好数据库环境变量）：

    $env:DB_USER="root"
    $env:DB_PASSWORD="123456"
    $env:DB_HOST="127.0.0.1"
    $env:DB_PORT="3306"
    $env:DB_NAME="login_system"
    .\.venv\Scripts\python.exe seed.py

做的事：
1. 建表（幂等）；
2. 创建演示账号（admin 为管理员，其余为普通用户）；
3. 如果登录日志太少，补一批最近三天的样例记录和对应的认证事件。
"""

from __future__ import annotations

import random
from datetime import datetime, timedelta
from uuid import uuid4

import bcrypt

from database import SessionLocal, init_db
from models import AuthEvent, LoginLog, User

PASSWORD = "123456"

ACCOUNTS = [
    ("admin", User.ROLE_ADMIN),
    ("alice", User.ROLE_USER),
    ("bob", User.ROLE_USER),
    ("carol", User.ROLE_USER),
    ("dave", User.ROLE_USER),
]

SAMPLE_LOG_TARGET = 20


def hash_password(raw: str) -> str:
    return bcrypt.hashpw(raw.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def ensure_users(db) -> tuple[list[str], list[str]]:
    created, fixed = [], []
    for username, role in ACCOUNTS:
        user = db.query(User).filter_by(username=username).first()
        if user is None:
            db.add(User(username=username, password=hash_password(PASSWORD), role=role))
            created.append(username)
        elif username == "admin" and user.role != User.ROLE_ADMIN:
            user.role = User.ROLE_ADMIN
            fixed.append(username)
    db.commit()
    return created, fixed


def ensure_sample_logs(db) -> int:
    total = db.query(LoginLog).count()
    if total >= SAMPLE_LOG_TARGET:
        return 0

    users = db.query(User).all()
    rnd = random.Random(20261202)
    added = 0
    for _ in range(SAMPLE_LOG_TARGET - total):
        user = rnd.choice(users)
        status = "success" if rnd.random() < 0.75 else "failed"
        trace_id = uuid4().hex
        ip = f"192.168.1.{rnd.randint(2, 30)}"
        login_time = datetime.now() - timedelta(
            days=rnd.randint(0, 2),
            hours=rnd.randint(0, 23),
            minutes=rnd.randint(0, 59),
        )
        db.add(
            LoginLog(
                user_id=user.id,
                ip_address=ip,
                login_time=login_time,
                trace_id=trace_id,
                status=status,
            )
        )
        db.add(
            AuthEvent(
                user_id=user.id,
                action=AuthEvent.ACTION_LOGIN,
                status=status,
                jti=None,
                trace_id=trace_id,
                ip_address=ip,
                created_at=login_time,
            )
        )
        added += 1
    db.commit()
    return added


def main() -> None:
    init_db()
    with SessionLocal() as db:
        created, fixed = ensure_users(db)
        logs = ensure_sample_logs(db)
        total_users = db.query(User).count()
        total_logs = db.query(LoginLog).count()

    print("=" * 56)
    print("种子数据初始化完成")
    print(f"  新增用户：{created or '无'}")
    print(f"  修正为管理员：{fixed or '无'}")
    print(f"  新增样例登录记录：{logs}")
    print(f"  当前用户数：{total_users}，登录日志数：{total_logs}")
    print("  演示账号（密码均为 123456）：")
    for username, role in ACCOUNTS:
        print(f"    {username:<8} {role}")
    print("=" * 56)


if __name__ == "__main__":
    main()
