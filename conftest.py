"""pytest 全局配置。

在导入应用之前设置测试专用环境变量：
- SQLite 文件库（不碰 MySQL 开发库）
- Redis DB 15（不碰开发用的 DB 0）
- 较低的限流阈值，方便测 429
"""

from __future__ import annotations

import os
from pathlib import Path

os.environ["JWT_SECRET"] = "test-secret-0123456789abcdef0123456789abcdef"
os.environ["DATABASE_URL"] = "sqlite:///./test_app.db"
os.environ["REDIS_URL"] = "redis://127.0.0.1:6379/15"
os.environ["LOGIN_RATE_LIMIT"] = "5"
os.environ["LOGIN_RATE_WINDOW"] = "60"
os.environ["REGISTER_RATE_LIMIT"] = "20"
os.environ["LOGIN_FAIL_LIMIT"] = "5"
os.environ["LOGIN_LOCK_SECONDS"] = "600"

TEST_DB = Path("test_app.db")
if TEST_DB.exists():
    TEST_DB.unlink()

import fakeredis  # noqa: E402
import pytest  # noqa: E402
import redis as redis_lib  # noqa: E402

# 测试用内存 Redis（带 Lua 支持），不依赖本机 6379
_fake_redis = fakeredis.FakeRedis(decode_responses=True)
redis_lib.Redis.from_url = staticmethod(lambda *args, **kwargs: _fake_redis)


@pytest.fixture(scope="session")
def client():
    from fastapi.testclient import TestClient

    from main import app

    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture(scope="session", autouse=True)
def seeded(client):
    import bcrypt

    from database import SessionLocal
    from models import User

    def hash_password(raw: str) -> str:
        return bcrypt.hashpw(raw.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")

    with SessionLocal() as db:
        for username, role in (("admin", User.ROLE_ADMIN), ("alice", User.ROLE_USER)):
            if db.query(User).filter_by(username=username).first() is None:
                db.add(User(username=username, password=hash_password("123456"), role=role))
        db.commit()
    yield


@pytest.fixture(autouse=True)
def clean_redis(client):
    _fake_redis.flushdb()
    yield
    _fake_redis.flushdb()


@pytest.fixture(autouse=True)
def clear_cookies(client):
    client.cookies.clear()
    yield
    client.cookies.clear()
