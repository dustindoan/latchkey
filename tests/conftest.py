"""A latchkey with a stand-in identity provider, and a browser to sign in with."""

import base64
import hashlib
import html
import re
import time
from urllib.parse import parse_qs, urlencode, urlsplit

import httpx2
import pytest
from joserfc import jwt
from joserfc.jwk import RSAKey
from starlette.applications import Starlette
from starlette.responses import JSONResponse, RedirectResponse
from starlette.routing import Route
from starlette.testclient import TestClient

from latchkey.app import create_app
from latchkey.config import CHECK_PORT, Config
from latchkey.store import Store

PAGE = "https://passwords.example.org"
ISSUER = "https://id.example.org"
SCIM_TOKEN = "t" * 32


class Provider:
    """Signs in whoever `who` says, and checks what a real provider would."""

    def __init__(self) -> None:
        self.who = {"sub": "id-anna", "preferred_username": "anna"}
        self.claims = {}  # overrides, to forge a bad answer
        self.key = self.signing_key = RSAKey.generate_key(2048, {"kid": "k1"})
        self.codes = {}
        self.down = False
        routes = [
            Route("/.well-known/openid-configuration", self.discovery),
            Route("/authorize", self.authorize),
            Route("/token", self.token, methods=["POST"]),
            Route("/jwks", lambda _: JSONResponse({"keys": [self.key.as_dict(private=False)]})),
        ]
        self.app = httpx2.ASGITransport(Starlette(routes=routes))

    def discovery(self, _):
        return JSONResponse(
            {
                "issuer": ISSUER,
                "authorization_endpoint": f"{ISSUER}/authorize",
                "token_endpoint": f"{ISSUER}/token",
                "jwks_uri": f"{ISSUER}/jwks",
                "id_token_signing_alg_values_supported": ["RS256"],
            }
        )

    def authorize(self, request):
        q = request.query_params
        assert q["client_id"] == "latchkey" and q["redirect_uri"] == f"{PAGE}/auth/callback"
        assert q["code_challenge_method"] == "S256"
        code = f"code-{len(self.codes)}"
        self.codes[code] = dict(q)
        return RedirectResponse(f"{q['redirect_uri']}?{urlencode({'code': code, 'state': q['state']})}")

    async def token(self, request):
        form = await request.form()
        asked = self.codes.pop(form["code"])
        challenge = base64.urlsafe_b64encode(hashlib.sha256(form["code_verifier"].encode()).digest()).rstrip(b"=")
        assert asked["code_challenge"] == challenge.decode()
        assert request.headers["authorization"] == "Basic " + base64.b64encode(b"latchkey:client-secret").decode()
        now = int(time.time())
        claims = {"iss": ISSUER, "aud": "latchkey", "iat": now, "exp": now + 300, "nonce": asked["nonce"]}
        id_token = jwt.encode({"alg": "RS256", "kid": "k1"}, claims | self.who | self.claims, self.signing_key)
        return JSONResponse({"access_token": "x", "token_type": "Bearer", "id_token": id_token})

    async def handle(self, request):
        if self.down:
            raise httpx2.ConnectError("down")
        return await self.app.handle_async_request(request)


class Network(httpx2.AsyncBaseTransport):
    def __init__(self, provider: Provider) -> None:
        self.handle_async_request = provider.handle


class Browser(TestClient):
    """Follows a sign-in through the provider, and sends forms as a browser does."""

    def __init__(self, app, provider: Provider) -> None:
        super().__init__(app, base_url=PAGE, follow_redirects=False)
        self.provider = provider

    def sign_in(self, **who) -> httpx2.Response:
        if who:
            self.provider.who = who
        to_provider = self.get("/auth/login")
        assert to_provider.status_code == 302 and to_provider.headers["location"].startswith(f"{ISSUER}/authorize?")
        query = {k: v[0] for k, v in parse_qs(urlsplit(to_provider.headers["location"]).query).items()}
        back = self.provider.authorize(type("Request", (), {"query_params": query}))
        return self.get(back.headers["location"])

    def form(self, path: str, origin: str | None = PAGE, **fields) -> httpx2.Response:
        return self.post(path, data=fields, headers={"Origin": origin} if origin else {})

    def add(self, name: str) -> str:
        answer = self.form("/devices", name=name)
        assert answer.status_code == 200, answer.text
        return html.unescape(re.search(r'<dd id="password">(.*?)</dd>', answer.text)[1])

    def device_ids(self) -> list[int]:
        return [int(n) for n in re.findall(r"/devices/(\d+)/remove", self.get("/").text)]


@pytest.fixture
def provider():
    return Provider()


@pytest.fixture
def cfg(tmp_path):
    return Config(
        public_url=PAGE,
        server="dav.example.org",
        oidc_issuer=ISSUER,
        oidc_client_id="latchkey",
        oidc_client_secret="client-secret",
        session_secret="s" * 32,
        scim_token=SCIM_TOKEN,
        db=str(tmp_path / "latchkey.db"),
    )


@pytest.fixture
def app(cfg, provider):
    return create_app(cfg, Network(provider))


@pytest.fixture
def browser(app, provider):
    return Browser(app, provider)


@pytest.fixture
def store(app, cfg):
    return Store(cfg.db)


@pytest.fixture
def radicale(app):
    """Asks about a password the way Radicale does. True if it would let them in."""
    client = TestClient(app, base_url=f"http://latchkey:{CHECK_PORT}")

    def ask(username: str, password: str) -> bool:
        form = {"username": username, "password": password, "grant_type": "password", "client_id": "radicale"}
        answer = client.post("/token", data=form)
        assert answer.status_code in (200, 400)
        return answer.status_code == 200 and "access_token" in answer.json()

    ask.client = client
    return ask


@pytest.fixture
def sync(radicale):
    """Syncs as Pocket ID 2.19.3 does: list, then add, update and delete until the list matches `people`."""

    def run(people: dict[str, bool]) -> None:
        def send(method, path, body=None, want=(200, 201, 204)):
            answer = radicale.client.request(
                method, f"/scim{path}", json=body, headers={"Authorization": f"Bearer {SCIM_TOKEN}"}
            )
            assert answer.status_code in want, answer.text
            return answer

        here = send("GET", "/Users?startIndex=1&count=1000").json()
        assert here["totalResults"] == here["itemsPerPage"] == len(here["Resources"])
        groups = send("GET", "/Groups?startIndex=1&count=1000").json()
        assert groups["Resources"] == []
        known = {person["externalId"]: person["id"] for person in here["Resources"]}
        for sub, active in people.items():
            body = {"schemas": [], "externalId": sub, "userName": f"new-{sub}", "active": active}
            answer = send("PUT", f"/Users/{known[sub]}", body) if sub in known else send("POST", "/Users", body)
            assert answer.json()["id"] and answer.json()["externalId"] == sub
        for sub in known.keys() - people.keys():
            send("DELETE", f"/Users/{known[sub]}")
        members = [{"value": sub} for sub in people]
        send("POST", "/Groups", {"schemas": [], "externalId": "g", "displayName": "Admins", "members": members})

    return run
