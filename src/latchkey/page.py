"""The page where people make and remove device passwords, and its sign-in (README: The page)."""

import logging
import re
import time
from datetime import datetime, timedelta
from pathlib import Path

import httpx2
from authlib.integrations.starlette_client import OAuth, OAuthError
from joserfc.errors import JoseError
from starlette.applications import Starlette
from starlette.datastructures import MutableHeaders
from starlette.middleware import Middleware
from starlette.middleware.sessions import SessionMiddleware
from starlette.requests import Request
from starlette.responses import RedirectResponse, Response
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles
from starlette.templating import Jinja2Templates
from starlette.types import ASGIApp, Receive, Scope, Send

from latchkey import passwords
from latchkey.config import Config
from latchkey.store import NameTaken, Person, Store

log = logging.getLogger("latchkey")

HERE = Path(__file__).parent
SIGNED_IN_FOR = 3600
NAME_LENGTH = 40
# Safe as a folder name and in a web address, which is what the contacts server makes of it.
USERNAME = re.compile(r"[a-z0-9][a-z0-9._@-]{0,63}")

HEADERS = {
    "Cache-Control": "no-store",
    "Content-Security-Policy": (
        "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self'; "
        "form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
    ),
    # Not no-referrer: that makes browsers send "Origin: null" with a form, and every form would be refused.
    "Referrer-Policy": "same-origin",
    "X-Content-Type-Options": "nosniff",
}


class SafeHeaders:
    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        async def with_headers(message):
            if message["type"] == "http.response.start":
                MutableHeaders(scope=message).update(HEADERS)
            await send(message)

        await self.app(scope, receive, with_headers)


def day(moment: int | None) -> str:
    """When, to the day: 'today', 'yesterday', '3 Dec 2026'."""
    if moment is None:
        return "never"
    then, today = datetime.fromtimestamp(moment).date(), datetime.now().date()
    if then >= today:
        return "today"
    if then == today - timedelta(days=1):
        return "yesterday"
    return f"{then.day} {then:%b %Y}"


def create_page(cfg: Config, store: Store, transport: httpx2.AsyncBaseTransport | None = None) -> Starlette:
    """`transport` stands in for the network in tests."""
    templates = Jinja2Templates(HERE / "templates")
    templates.env.filters["day"] = day
    templates.env.globals.update(server=cfg.server, admin=cfg.admin_hint, name_length=NAME_LENGTH)

    provider = OAuth().register(
        "provider",
        server_metadata_url=f"{cfg.oidc_issuer}/.well-known/openid-configuration",
        client_id=cfg.oidc_client_id,
        client_secret=cfg.oidc_client_secret,
        client_kwargs={
            "scope": "openid profile",
            "code_challenge_method": "S256",
            **({"transport": transport} if transport else {}),
        },
    )

    def problem(request: Request, status: int, title: str, text: str) -> Response:
        return templates.TemplateResponse(request, "problem.html", {"title": title, "text": text}, status)

    def signed_in(request: Request) -> Person | None:
        # The session cookie carries its own end, SIGNED_IN_FOR after the sign-in.
        person = store.person(request.session.get("sub", ""))
        return person if person and person.active and request.session["at"] > person.revoked_at else None

    def refuse_form(request: Request, person: Person | None) -> Response | None:
        """Why this form can't be accepted, if it can't."""
        if request.headers.get("origin") != cfg.public_url:
            log.warning("refused a form sent from %r", request.headers.get("origin"))
            return problem(request, 403, "That didn't come from this page", "Open the page and try again.")
        if person is None:
            return problem(request, 401, "Your sign-in ran out", "Nothing was changed. Sign in again to carry on.")
        return None

    def devices_page(request: Request, person: Person, error: str = "", name: str = "") -> Response:
        context = {"person": person, "devices": store.devices(person.sub), "error": error, "name": name}
        return templates.TemplateResponse(request, "devices.html", context, 400 if error else 200)

    def home(request: Request) -> Response:
        person = signed_in(request)
        return devices_page(request, person) if person else RedirectResponse("/auth/login", 303)

    async def add(request: Request) -> Response:
        person = signed_in(request)
        if refusal := refuse_form(request, person):
            return refusal
        form = await request.form(max_files=0, max_fields=5)
        name = " ".join(str(form.get("name", "")).split())
        if not name:
            return devices_page(request, person, "Give the device a name first.")
        if len(name) > NAME_LENGTH or not name.isprintable():
            return devices_page(request, person, f"Use a plain name of up to {NAME_LENGTH} characters.")
        password = passwords.generate()
        try:
            store.add_device(person.sub, name, passwords.digest(password))
        except NameTaken:
            text = f"You already have a device called {name}. Remove it first, or use another name."
            return devices_page(request, person, text, name)
        log.info("%s added a device: %s", person.username, name)
        context = {"person": person, "name": name, "password": password}
        return templates.TemplateResponse(request, "added.html", context)

    async def remove(request: Request) -> Response:
        person = signed_in(request)
        if refusal := refuse_form(request, person):
            return refusal
        if name := store.remove_device(person.sub, request.path_params["device"]):
            log.info("%s removed a device: %s", person.username, name)
        return RedirectResponse("/", 303)

    # ─── Signing in ──────────────────────────────────────────────────────────

    async def login(request: Request) -> Response:
        request.session.clear()
        try:
            return await provider.authorize_redirect(request, f"{cfg.public_url}/auth/callback")
        except httpx2.HTTPError as error:
            log.error("the identity provider can't be reached: %s", error)
            return problem(request, 503, "Sign-in isn't working right now", "Devices already added keep working.")

    async def callback(request: Request) -> Response:
        failed = "Sign-in didn't finish", "Try again."
        try:
            claims = (await provider.authorize_access_token(request)).get("userinfo") or {}
        except (OAuthError, JoseError, httpx2.HTTPError) as error:
            log.warning("sign-in failed: %s", error)
            return problem(request, 400, *failed)
        finally:
            request.session.clear()
        sub, username = claims.get("sub"), str(claims.get("preferred_username") or "").lower()
        if not sub:
            log.warning("sign-in failed: the identity provider sent no id for the person")
            return problem(request, 400, *failed)

        if store.person(sub) is None and not USERNAME.fullmatch(username):
            log.warning("can't use the username %r", username[:80])
            text = f"Contacts can't use your username as it is. Ask {cfg.admin_hint} to change it."
            return problem(request, 403, "That username won't work here", text)
        try:
            person = store.sign_in(sub, username)
        except NameTaken:
            log.warning("refused %r, which belongs to another account", username)
            text = f"Contacts under the name {username} belong to another account. Ask {cfg.admin_hint} for help."
            return problem(request, 403, "That name is taken", text)
        # A second later than any revoke that came before it.
        request.session.update(sub=sub, at=max(int(time.time()), person.revoked_at + 1))
        return RedirectResponse("/", 303)

    return Starlette(
        routes=[
            Route("/", home),
            Route("/devices", add, methods=["POST"]),
            Route("/devices/{device:int}/remove", remove, methods=["POST"]),
            Route("/auth/login", login),
            Route("/auth/callback", callback),
            Mount("/static", StaticFiles(directory=HERE / "static")),
        ],
        middleware=[
            Middleware(SafeHeaders),
            Middleware(
                SessionMiddleware,
                secret_key=cfg.session_secret,
                session_cookie="__Host-latchkey",
                max_age=SIGNED_IN_FOR,
                same_site="lax",
                https_only=True,
            ),
        ],
    )
