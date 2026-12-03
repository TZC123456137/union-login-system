"""统一业务异常。

所有业务错误都用 ``raise AppError(...)``，由 main.py 里的异常处理器
统一转成 ``{"code", "message", "trace_id"}`` 格式，并带上 X-Trace-ID 响应头。
"""

from __future__ import annotations


class AppError(Exception):
    """业务异常基类。"""

    def __init__(
        self,
        message: str,
        *,
        code: str = "BAD_REQUEST",
        status_code: int = 400,
        data=None,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.code = code
        self.status_code = status_code
        self.data = data
        self.headers = headers


class AuthError(AppError):
    """401：未登录 / token 无效 / token 被撤销。"""

    def __init__(self, message: str = "未登录或登录已失效", *, code: str = "UNAUTHORIZED") -> None:
        super().__init__(message, code=code, status_code=401)
