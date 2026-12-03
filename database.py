"""MySQL 数据库连接与会话管理。

本模块负责建立 SQLAlchemy 引擎、提供会话工厂，并暴露 FastAPI 依赖：

- ``engine``        ：全局数据库引擎（自带连接池，线程安全）
- ``SessionLocal``  ：会话工厂
- ``Base``          ：ORM 基类，models.py 中的表模型继承它
- ``get_db``        ：FastAPI 依赖，每个请求一个会话，请求结束自动关闭
- ``init_db``       ：建表（幂等，已存在的表不会被改动）
- ``check_database``：健康检查用的连通性探测

连接参数全部支持环境变量覆盖（也可直接给 ``DATABASE_URL``）：
    DB_USER / DB_PASSWORD / DB_HOST / DB_PORT / DB_NAME
    DATABASE_URL=mysql+pymysql://user:pass@127.0.0.1:3306/login_system?charset=utf8mb4

第一次运行前需要先建库（表由 init_db 自动创建）：
    CREATE DATABASE login_system
        DEFAULT CHARACTER SET utf8mb4
        COLLATE utf8mb4_unicode_ci;
"""

from __future__ import annotations

import logging
import os
import time
from collections.abc import Generator
from urllib.parse import quote_plus

from sqlalchemy import create_engine, text
from sqlalchemy.exc import OperationalError, SQLAlchemyError
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

logger = logging.getLogger(__name__)

# --------------------------------------------------------------------------- #
# 连接配置
# --------------------------------------------------------------------------- #
DB_USER = os.getenv("DB_USER", "root")
DB_PASSWORD = os.getenv("DB_PASSWORD", "123456")
DB_HOST = os.getenv("DB_HOST", "127.0.0.1")
DB_PORT = os.getenv("DB_PORT", "3306")
DB_NAME = os.getenv("DB_NAME", "login_system")

DATABASE_URL = os.getenv("DATABASE_URL") or (
    f"mysql+pymysql://{quote_plus(DB_USER)}:{quote_plus(DB_PASSWORD)}"
    f"@{DB_HOST}:{DB_PORT}/{DB_NAME}?charset=utf8mb4"
)

_engine_options: dict = {
    "pool_pre_ping": True,  # 取连接前先探活，避免 MySQL 空闲断连后报 "server has gone away"
    "echo": os.getenv("DB_ECHO", "0") == "1",
    "future": True,
}
if not DATABASE_URL.startswith("sqlite"):
    _engine_options.update(
        pool_size=int(os.getenv("DB_POOL_SIZE", "10")),
        max_overflow=int(os.getenv("DB_MAX_OVERFLOW", "20")),
        pool_recycle=int(os.getenv("DB_POOL_RECYCLE", "3600")),
        pool_timeout=int(os.getenv("DB_POOL_TIMEOUT", "30")),
    )
else:
    # SQLite 用于本地测试：FastAPI 会把同步接口放到线程池，必须允许跨线程使用连接
    _engine_options["connect_args"] = {"check_same_thread": False}

engine = create_engine(DATABASE_URL, **_engine_options)

# expire_on_commit=False：commit 后对象仍可读取属性，方便把刚写入的记录返回给前端
SessionLocal = sessionmaker(
    bind=engine,
    autoflush=False,
    autocommit=False,
    expire_on_commit=False,
)


class Base(DeclarativeBase):
    """所有 ORM 模型的公共基类。"""


# --------------------------------------------------------------------------- #
# 会话
# --------------------------------------------------------------------------- #
def get_db() -> Generator[Session, None, None]:
    """FastAPI 依赖：为每个请求提供一个数据库会话。

    用法::

        @router.post("/login")
        def login(db: Session = Depends(get_db)):
            ...
    """
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


# --------------------------------------------------------------------------- #
# 初始化 / 健康检查
# --------------------------------------------------------------------------- #
def init_db(retries: int | None = None, delay: float | None = None) -> None:
    """创建所有尚不存在的表（幂等）。

    MySQL 刚启动或容器网络未就绪时会连接失败，这里默认重试 5 次（每次间隔 2 秒）。
    """
    import models  # noqa: F401  # 导入以把 ORM 模型注册到 Base.metadata

    tries = retries if retries is not None else int(os.getenv("DB_INIT_RETRIES", "5"))
    wait = delay if delay is not None else float(os.getenv("DB_INIT_RETRY_DELAY", "2"))
    tries = max(tries, 1)

    last_error: OperationalError | None = None
    for attempt in range(1, tries + 1):
        try:
            Base.metadata.create_all(bind=engine)
            logger.info(
                "数据库初始化完成，表：%s",
                ", ".join(sorted(Base.metadata.tables)),
            )
            return
        except OperationalError as exc:
            last_error = exc
            if attempt >= tries:
                break
            logger.warning(
                "连接 MySQL 失败（第 %d/%d 次），%.1f 秒后重试：%s",
                attempt,
                tries,
                wait,
                exc,
            )
            time.sleep(wait)

    raise RuntimeError("数据库初始化失败：无法连接 MySQL，请检查服务是否启动及账号密码") from last_error


def check_database() -> bool:
    """探测数据库是否可用（健康检查用，不抛异常）。"""
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        return True
    except SQLAlchemyError as exc:
        logger.warning("数据库健康检查失败：%s", exc)
        return False
