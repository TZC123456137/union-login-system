"""统一响应格式：``{code, msg, data, trace_id}``。

三层配合：
1. ``ApiResponse``：标准响应结构；
2. ``ok()`` / ``fail()``：函数封装，显式构造响应；
3. ``inject_envelope()``：中间件用，把任意 JSON 响应自动包成标准结构并填 trace_id。

成功：code="OK"，msg="ok"，data 是业务数据；
失败：code 是错误码（TOKEN_EXPIRED 等），msg 是人类可读信息，data 可为 None 或补充信息。
"""

from __future__ import annotations

import json
from typing import Any

from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from starlette.responses import Response

TRACE_ID_HEADER = "X-Trace-ID"


class ApiResponse(BaseModel):
    """标准响应体。"""

    code: str = "OK"
    msg: str = "ok"
    data: Any = None
    trace_id: str = "-"


def ok(
    data: Any = None,
    msg: str = "ok",
    code: str = "OK",
    status_code: int = 200,
) -> JSONResponse:
    """成功响应（端点想显式控制 msg/code 时用）。

    返回 JSONResponse，所以端点即使声明了 response_model 也能直接用；
    trace_id 先占位，中间件会替换成真实值。
    """
    body = ApiResponse(code=code, msg=msg, data=jsonable_encoder(data), trace_id="-")
    return JSONResponse(status_code=status_code, content=body.model_dump())


def fail(
    message: str,
    *,
    code: str = "BAD_REQUEST",
    status_code: int = 400,
    data: Any = None,
    trace_id: str = "-",
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    """失败响应（异常处理器用）。"""
    final_headers = {TRACE_ID_HEADER: trace_id}
    if headers:
        final_headers.update(headers)
    return JSONResponse(
        status_code=status_code,
        content={"code": code, "msg": message, "data": data, "trace_id": trace_id},
        headers=final_headers,
    )


def _is_envelope(payload: Any) -> bool:
    return isinstance(payload, dict) and "code" in payload and "msg" in payload


async def inject_envelope(response: Response, trace_id: str) -> Response:
    """把 JSON 响应统一成 ``{code, msg, data, trace_id}``。

    - 已经是标准结构（异常处理器返回的）→ 只补 trace_id；
    - 普通 JSON → 包一层，原内容放进 data；
    - 非 JSON（HTML/静态文件）和 204 → 原样返回。
    """
    if response.status_code == 204:
        return response

    content_type = response.headers.get("content-type", "")
    if not content_type.startswith("application/json"):
        return response

    body = b"".join([chunk async for chunk in response.body_iterator])
    if not body:
        return response

    try:
        payload = json.loads(body)
    except (ValueError, TypeError):
        return response

    if _is_envelope(payload):
        payload["trace_id"] = trace_id
        payload.setdefault("data", None)
    elif response.status_code >= 400:
        # 裸 JSON 的错误响应（比如 /healthz 的 503）也给出和状态码一致的 code
        payload = {
            "code": f"HTTP_{response.status_code}",
            "msg": "请求失败",
            "data": payload,
            "trace_id": trace_id,
        }
    else:
        payload = {"code": "OK", "msg": "ok", "data": payload, "trace_id": trace_id}

    new_body = json.dumps(payload, ensure_ascii=False, default=str).encode("utf-8")
    headers = {
        key: value
        for key, value in response.headers.items()
        if key.lower() != "content-length"
    }
    return Response(
        content=new_body,
        status_code=response.status_code,
        headers=headers,
        media_type=content_type,
        background=response.background,
    )
