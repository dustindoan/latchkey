"""Puts the page on one port, and the password check and SCIM on another, in one process."""

import socket

import httpx2
import uvicorn
from starlette.types import ASGIApp, Receive, Scope, Send

from latchkey.check import create_check
from latchkey.config import CHECK_PORT, PAGE_PORT, Config
from latchkey.page import create_page
from latchkey.scim import scim_routes
from latchkey.store import Store


def create_app(cfg: Config, transport: httpx2.AsyncBaseTransport | None = None) -> ASGIApp:
    store = Store(cfg.db)
    page, check = create_page(cfg, store, transport), create_check(store, scim_routes(cfg.scim_token, store))

    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        # The port the connection arrived on, which the caller can't choose. Not the Host header.
        on_check_port = scope["type"] == "http" and scope["server"][1] == CHECK_PORT
        await (check if on_check_port else page)(scope, receive, send)

    return app


def serve(cfg: Config) -> None:
    sockets = []
    for port in (PAGE_PORT, CHECK_PORT):
        sock = socket.socket()
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("0.0.0.0", port))
        sockets.append(sock)
    # No access log: it would be a line for every request a phone makes.
    config = uvicorn.Config(create_app(cfg), proxy_headers=False, server_header=False, access_log=False)
    uvicorn.Server(config).run(sockets=sockets)
