"""核心接口回归测试。

覆盖：健康检查、登录成功/失败、注册（成功/重复/弱密码）、刷新轮换、登出失效、
权限（未登录 401 / 普通用户 403）、限流 429、422、角色变更审计、trace_id 贯穿。
"""

from __future__ import annotations

import pytest


def login(client, username="alice", password="123456"):
    return client.post("/api/auth/login", json={"username": username, "password": password})


def bearer(token):
    return {"Authorization": f"Bearer {token}"}


def test_healthz(client):
    r = client.get("/healthz")
    body = r.json()
    assert r.status_code == 200
    assert body["code"] == "OK"
    assert body["data"]["database"] is True
    assert body["data"]["redis"] is True
    assert body["trace_id"] == r.headers["X-Trace-ID"]


def test_login_success(client):
    r = login(client)
    body = r.json()
    assert r.status_code == 200
    assert body["code"] == "OK"
    assert body["data"]["username"] == "alice"
    assert body["data"]["role"] == "user"
    assert body["data"]["access_token"]
    assert body["trace_id"] == r.headers["X-Trace-ID"]


def test_login_wrong_password(client):
    r = login(client, password="wrong")
    assert r.status_code == 401
    assert r.json()["code"] == "BAD_CREDENTIALS"


def test_register_success_and_duplicate(client):
    r = client.post(
        "/api/auth/register",
        json={"username": "newbie01", "password": "Abc12345"},
    )
    assert r.status_code == 201
    assert r.json()["data"]["username"] == "newbie01"

    r = client.post(
        "/api/auth/register",
        json={"username": "newbie01", "password": "Abc12345"},
    )
    assert r.status_code == 409
    assert r.json()["code"] == "USERNAME_TAKEN"


@pytest.mark.parametrize("password", ["abc123", "abcdefgh"])
def test_register_weak_password(client, password):
    r = client.post(
        "/api/auth/register",
        json={"username": "weakuser", "password": password},
    )
    assert r.status_code == 422
    assert r.json()["code"] == "VALIDATION_ERROR"
    assert r.json()["data"]["fields"]


def test_unauthenticated_me(client):
    r = client.get("/api/auth/me")
    assert r.status_code == 401
    assert r.json()["code"] == "UNAUTHORIZED"


def test_user_cannot_access_admin(client):
    token = login(client).json()["data"]["access_token"]
    r = client.get("/api/admin/users", headers=bearer(token))
    assert r.status_code == 403
    assert r.json()["code"] == "FORBIDDEN"


def test_admin_can_list_users(client):
    token = login(client, username="admin").json()["data"]["access_token"]
    r = client.get("/api/admin/users", headers=bearer(token))
    assert r.status_code == 200
    usernames = {item["username"] for item in r.json()["data"]}
    assert {"admin", "alice"} <= usernames


def test_refresh_rotation_and_replay(client):
    first = login(client).json()["data"]["access_token"]
    old_refresh = client.cookies.get("refresh_token")
    assert old_refresh

    r = client.post("/api/auth/refresh")
    assert r.status_code == 200
    new_token = r.json()["data"]["access_token"]
    new_refresh = client.cookies.get("refresh_token")
    assert new_token != first
    assert new_refresh and new_refresh != old_refresh

    client.cookies.clear()
    r = client.post(
        "/api/auth/refresh",
        headers={"Cookie": "refresh_token=" + old_refresh},
    )
    assert r.status_code == 401
    assert r.json()["code"] == "REFRESH_REVOKED"


def test_logout_invalidates_tokens(client):
    token = login(client).json()["data"]["access_token"]
    r = client.post("/api/auth/logout", headers=bearer(token))
    assert r.status_code == 200

    r = client.get("/api/auth/me", headers=bearer(token))
    assert r.status_code == 401
    assert r.json()["code"] == "TOKEN_REVOKED"

    r = client.post("/api/auth/refresh")
    assert r.status_code == 401
    assert r.json()["code"] in {"REFRESH_MISSING", "REFRESH_REVOKED"}


def test_login_rate_limit(client):
    codes = []
    for index in range(6):
        r = client.post(
            "/api/auth/login",
            json={"username": f"ratelimit{index}", "password": "wrong"},
        )
        codes.append(r.status_code)
    assert codes[:5] == [401] * 5
    assert codes[5] == 429
    assert r.json()["code"] == "RATE_LIMITED"
    assert "Retry-After" in r.headers


def test_validation_error_shape(client):
    r = client.post("/api/auth/login", json={"username": "alice"})
    assert r.status_code == 422
    body = r.json()
    assert body["code"] == "VALIDATION_ERROR"
    assert body["data"]["fields"]
    assert body["trace_id"] == r.headers["X-Trace-ID"]


def test_role_change_audit(client):
    admin_token = login(client, username="admin").json()["data"]["access_token"]
    users = client.get("/api/admin/users", headers=bearer(admin_token)).json()["data"]
    alice = next(item for item in users if item["username"] == "alice")

    trace_id = "roletrace00000001"
    r = client.patch(
        f"/api/admin/users/{alice['id']}/role",
        json={"role": "admin"},
        headers={**bearer(admin_token), "X-Trace-ID": trace_id},
    )
    assert r.status_code == 200
    assert r.json()["data"]["role"] == "admin"
    assert r.headers["X-Trace-ID"] == trace_id

    changes = client.get("/api/admin/role-changes", headers=bearer(admin_token)).json()["data"]
    latest = changes[0]
    assert latest["operator_username"] == "admin"
    assert latest["target_username"] == "alice"
    assert (latest["old_role"], latest["new_role"]) == ("user", "admin")
    assert latest["trace_id"] == trace_id

    r = client.patch(
        f"/api/admin/users/{alice['id']}/role",
        json={"role": "user"},
        headers=bearer(admin_token),
    )
    assert r.status_code == 200


def test_cannot_change_own_role(client):
    admin_token = login(client, username="admin").json()["data"]["access_token"]
    users = client.get("/api/admin/users", headers=bearer(admin_token)).json()["data"]
    admin = next(item for item in users if item["username"] == "admin")
    r = client.patch(
        f"/api/admin/users/{admin['id']}/role",
        json={"role": "user"},
        headers=bearer(admin_token),
    )
    assert r.status_code == 400
    assert r.json()["code"] == "CANNOT_CHANGE_SELF"


def test_my_logs_only_returns_own(client):
    token = login(client).json()["data"]["access_token"]
    r = client.get("/api/auth/my-logs?limit=5", headers=bearer(token))
    assert r.status_code == 200
    items = r.json()["data"]
    assert items
    assert {"id", "ip_address", "login_time", "trace_id", "status"} <= items[0].keys()


def test_trace_id_propagation(client):
    trace_id = "tracetest00000001"
    r = client.post(
        "/api/auth/login",
        json={"username": "alice", "password": "123456"},
        headers={"X-Trace-ID": trace_id},
    )
    assert r.status_code == 200
    assert r.headers["X-Trace-ID"] == trace_id
    assert r.json()["trace_id"] == trace_id
