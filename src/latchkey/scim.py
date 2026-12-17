"""Who still has access, as the identity provider tells it (README: When someone leaves).

Only what Pocket ID sends. It lists the people here, then adds, updates or deletes until the list matches its own.
"""

import logging
import secrets
import sqlite3
import time
from collections.abc import Awaitable, Callable

from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from latchkey.store import Store

log = logging.getLogger("latchkey")

USER = "urn:ietf:params:scim:schemas:core:2.0:User"
LIST = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
ERROR = "urn:ietf:params:scim:api:messages:2.0:Error"

# Pocket ID syncs every hour, so this is a few missed in a row.
STALE_AFTER = 3 * 3600


class ScimResponse(JSONResponse):
    media_type = "application/scim+json"


def error(status: int, detail: str) -> Response:
    return ScimResponse({"schemas": [ERROR], "status": str(status), "detail": detail}, status)


def listing(request: Request, resources: list[dict]) -> Response:
    start = max(int(request.query_params.get("startIndex", 1)), 1)
    count = max(int(request.query_params.get("count", 1000)), 0)
    page = resources[start - 1 : start - 1 + count]
    body = {"totalResults": len(resources), "startIndex": start, "itemsPerPage": len(page), "Resources": page}
    return ScimResponse({"schemas": [LIST], **body})


def scim_routes(token: str, store: Store) -> list[Route]:
    """None without a token, so an unset one can't mean an open door."""
    if not token:
        return []
    expected = f"Bearer {token}".encode()

    Handler = Callable[[Request], Awaitable[Response]]

    def guarded(handler: Handler) -> Handler:
        async def check(request: Request) -> Response:
            if not secrets.compare_digest(request.headers.get("authorization", "").encode(), expected):
                log.warning("refused a SCIM request without the right token")
                return error(401, "wrong or missing token")
            try:
                return await handler(request)
            except ValueError:
                return error(400, "not a request this understands")

        return check

    def set_access(sub: str, active: bool) -> None:
        if username := store.set_access(sub, active):
            log.info("the identity provider switched access %s for %s", "on" if active else "off", username)

    async def list_users(request: Request) -> Response:
        # A sync starts here. If this can't be written down, nothing else could be, and the sync fails.
        store.note_sync()
        people = [person for person, _ in store.people() if person.active]
        # No "last modified", so that Pocket ID says again at every sync who is active. A missed change mends itself.
        return listing(
            request,
            [
                {"schemas": [USER], "id": p.sub, "externalId": p.sub, "userName": p.username, "active": True}
                for p in people
            ],
        )

    async def put_user(request: Request) -> Response:
        body = await request.json()
        sub = request.path_params.get("id") or (body.get("externalId") if isinstance(body, dict) else None)
        if not isinstance(sub, str) or not sub or not isinstance(body.get("active"), bool):
            return error(400, "a user needs an externalId, and active as true or false")
        set_access(sub, body["active"])
        return ScimResponse(body | {"id": sub}, 201 if request.method == "POST" else 200)

    async def delete_user(request: Request) -> Response:
        set_access(request.path_params["id"], False)
        return Response(status_code=204)

    async def list_groups(request: Request) -> Response:
        return listing(request, [])

    async def add_group(request: Request) -> Response:
        body = await request.json()
        if not isinstance(body, dict):
            return error(400, "not a group")
        return ScimResponse(body | {"id": str(body.get("externalId", ""))}, 201)

    def health(request: Request) -> Response:
        try:
            last, people = store.last_sync(), [person for person, _ in store.people()]
        except sqlite3.Error:
            return Response("the database can't be read\n", 503)
        if last is None:
            return Response("the identity provider has never synced\n", 503)
        ago = int(time.time()) - last
        if ago > STALE_AFTER:
            return Response(f"the identity provider last synced {ago // 60} minutes ago\n", 503)
        if people and not any(person.active for person in people):
            return Response("the identity provider has switched everybody's access off\n", 503)
        return Response("ok\n")

    return [
        Route("/healthz/sync", health),
        Route("/scim/Users", guarded(list_users), methods=["GET"]),
        Route("/scim/Users", guarded(put_user), methods=["POST"]),
        Route("/scim/Users/{id}", guarded(put_user), methods=["PUT"]),
        Route("/scim/Users/{id}", guarded(delete_user), methods=["DELETE"]),
        Route("/scim/Groups", guarded(list_groups), methods=["GET"]),
        Route("/scim/Groups", guarded(add_group), methods=["POST"]),
    ]
