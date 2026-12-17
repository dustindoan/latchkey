"""Settings, from the environment (README: How to run it)."""

import os
from collections.abc import Mapping
from dataclasses import dataclass

PAGE_PORT = 8080
CHECK_PORT = 8081
DEFAULT_DB = "/data/latchkey.db"


class BadSettings(Exception):
    """Something is missing or wrong. The message says what."""


@dataclass(frozen=True)
class Config:
    public_url: str  # no trailing slash, so it is also the page's Origin
    server: str
    oidc_issuer: str
    oidc_client_id: str
    oidc_client_secret: str
    session_secret: str
    scim_token: str = ""
    db: str = DEFAULT_DB
    admin_hint: str = "the admin"


def db_path(env: Mapping[str, str] = os.environ) -> str:
    return env.get("LATCHKEY_DB") or DEFAULT_DB


def from_env(env: Mapping[str, str] = os.environ) -> Config:
    required = (
        "LATCHKEY_PUBLIC_URL",
        "LATCHKEY_SERVER",
        "LATCHKEY_OIDC_ISSUER",
        "LATCHKEY_OIDC_CLIENT_ID",
        "LATCHKEY_OIDC_CLIENT_SECRET",
        "LATCHKEY_SESSION_SECRET",
    )
    if missing := [name for name in required if not env.get(name)]:
        raise BadSettings("Not set: " + ", ".join(missing))

    public_url = env["LATCHKEY_PUBLIC_URL"].rstrip("/")
    scheme, _, host = public_url.partition("://")
    if scheme != "https" or not host or "/" in host:
        raise BadSettings("LATCHKEY_PUBLIC_URL must be https://, then a name and no path")
    scim_token = env.get("LATCHKEY_SCIM_TOKEN", "")
    for name, value in {
        "LATCHKEY_SESSION_SECRET": env["LATCHKEY_SESSION_SECRET"],
        "LATCHKEY_SCIM_TOKEN": scim_token,
    }.items():
        if value and len(value) < 32:
            raise BadSettings(f"{name} must be 32 characters or more: openssl rand -hex 32")

    return Config(
        public_url=public_url,
        server=env["LATCHKEY_SERVER"],
        oidc_issuer=env["LATCHKEY_OIDC_ISSUER"].rstrip("/"),
        oidc_client_id=env["LATCHKEY_OIDC_CLIENT_ID"],
        oidc_client_secret=env["LATCHKEY_OIDC_CLIENT_SECRET"],
        session_secret=env["LATCHKEY_SESSION_SECRET"],
        scim_token=scim_token,
        db=db_path(env),
        admin_hint=env.get("LATCHKEY_ADMIN_HINT") or "the admin",
    )
