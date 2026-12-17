"""The password check Radicale calls, on its own port (README: The password check)."""

import logging
import sqlite3

from starlette.applications import Starlette
from starlette.concurrency import run_in_threadpool
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import BaseRoute, Route

from latchkey import passwords
from latchkey.store import Store

log = logging.getLogger("latchkey")


def create_check(store: Store, also: list[BaseRoute]) -> Starlette:
    async def token(request: Request) -> Response:
        form = await request.form(max_files=0, max_fields=10)
        grant, username, password = (form.get(k) for k in ("grant_type", "username", "password"))
        if grant != "password":
            return JSONResponse({"error": "unsupported_grant_type"}, 400)
        if not isinstance(username, str) or not isinstance(password, str) or not username or not password:
            return JSONResponse({"error": "invalid_request"}, 400)
        if await run_in_threadpool(store.check, username.lower(), passwords.digest(password)):
            return JSONResponse({"access_token": "unused", "token_type": "Bearer"})
        log.info("refused a password for %r", username[:80])
        return JSONResponse({"error": "invalid_grant"}, 400)

    def healthz(request: Request) -> Response:
        try:
            store.ready()
        except sqlite3.Error as error:
            log.error("the database can't be read: %s", error)
            return Response("the database can't be read\n", 503)
        return Response("ok\n")

    return Starlette(routes=[Route("/token", token, methods=["POST"]), Route("/healthz", healthz), *also])
