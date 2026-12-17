"""The database: who has which username on the contacts server, and their devices."""

import logging
import sqlite3
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass

log = logging.getLogger("latchkey")

SCHEMA = """
CREATE TABLE IF NOT EXISTS people (
    sub        TEXT PRIMARY KEY,             -- the identity provider's permanent id
    username   TEXT NOT NULL UNIQUE,         -- on the contacts server; never changes
    active     INTEGER NOT NULL DEFAULT 1,   -- 0: the identity provider says they have left
    revoked_at INTEGER NOT NULL DEFAULT 0    -- page sign-ins up to here no longer count
) STRICT;
CREATE TABLE IF NOT EXISTS devices (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    sub       TEXT NOT NULL REFERENCES people(sub) ON DELETE CASCADE,
    name      TEXT NOT NULL COLLATE NOCASE,
    digest    TEXT NOT NULL UNIQUE,
    added     INTEGER NOT NULL,
    last_used INTEGER,
    UNIQUE (sub, name)
) STRICT;
CREATE TABLE IF NOT EXISTS synced (
    at INTEGER NOT NULL                      -- one row: the identity provider's last sync
) STRICT;
"""

# A sync asks about the password on every request. "Last used" doesn't need a write for each.
LAST_USED_EVERY = 3600


class NameTaken(Exception):
    """Somebody else has this username, or this person already has a device with this name."""


@dataclass(frozen=True)
class Person:
    sub: str
    username: str
    active: bool
    revoked_at: int


@dataclass(frozen=True)
class Device:
    id: int
    name: str
    added: int
    last_used: int | None


class Store:
    def __init__(self, path: str) -> None:
        self._path = path
        with self._db() as db:
            # Not WAL mode: a backup could then fail to open the file read-only. There are few writes to speed up.
            db.executescript(SCHEMA)

    @contextmanager
    def _db(self) -> Iterator[sqlite3.Connection]:
        db = sqlite3.connect(self._path, timeout=5)
        try:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA foreign_keys = ON")
            with db:  # commits, or undoes everything on an error
                yield db
        finally:
            db.close()

    def ready(self) -> None:
        """Raises sqlite3.Error if the database can't be read."""
        with self._db() as db:
            db.execute("SELECT 1 FROM devices LIMIT 1").fetchone()

    # ─── The password check ──────────────────────────────────────────────────

    def check(self, username: str, digest: str) -> bool:
        with self._db() as db:
            row = db.execute(
                "SELECT d.id, d.last_used FROM devices d JOIN people p USING (sub)"
                " WHERE d.digest = ? AND p.username = ? AND p.active",
                (digest, username),
            ).fetchone()
        if row is None:
            return False
        now = int(time.time())
        if row["last_used"] is None or now - row["last_used"] >= LAST_USED_EVERY:
            try:
                with self._db() as db:
                    db.execute("UPDATE devices SET last_used = ? WHERE id = ?", (now, row["id"]))
            except sqlite3.Error as error:  # a full disk shouldn't sign every phone out
                log.warning("could not note when a device was last used: %s", error)
        return True

    # ─── People ──────────────────────────────────────────────────────────────

    def sign_in(self, sub: str, username: str) -> Person:
        """The person with this permanent id, with access on. Someone new takes `username`, if nobody else has it."""
        with self._db() as db:
            known = db.execute("UPDATE people SET active = 1 WHERE sub = ?", (sub,)).rowcount
            if not known:
                try:
                    db.execute("INSERT INTO people (sub, username) VALUES (?, ?)", (sub, username))
                except sqlite3.IntegrityError:
                    raise NameTaken(username) from None
        person = self.person(sub)
        assert person is not None
        return person

    def person(self, sub: str) -> Person | None:
        with self._db() as db:
            row = db.execute("SELECT sub, username, active, revoked_at FROM people WHERE sub = ?", (sub,)).fetchone()
        return Person(**row) if row else None

    def people(self) -> list[tuple[Person, int]]:
        """Everyone, and how many devices each has."""
        with self._db() as db:
            rows = db.execute("SELECT sub, username, active, revoked_at FROM people ORDER BY username").fetchall()
            counts = dict(db.execute("SELECT sub, count(*) FROM devices GROUP BY sub").fetchall())
        return [(Person(**row), counts.get(row["sub"], 0)) for row in rows]

    def set_access(self, sub: str, active: bool) -> str | None:
        """Switch someone's access on or off. Their username if that changed anything."""
        with self._db() as db:
            row = db.execute(
                "UPDATE people SET active = ? WHERE sub = ? AND active != ? RETURNING username", (active, sub, active)
            ).fetchone()
        return row["username"] if row else None

    # ─── The identity provider's syncs ───────────────────────────────────────

    def note_sync(self) -> None:
        with self._db() as db:
            db.execute("DELETE FROM synced")
            db.execute("INSERT INTO synced (at) VALUES (?)", (int(time.time()),))

    def last_sync(self) -> int | None:
        with self._db() as db:
            row = db.execute("SELECT at FROM synced").fetchone()
        return row["at"] if row else None

    def revoke(self, username: str) -> list[str] | None:
        """End someone's device passwords and page sign-ins. The devices' names, or None if there is no such person."""
        with self._db() as db:
            person = db.execute(
                "UPDATE people SET revoked_at = ? WHERE username = ? RETURNING sub", (int(time.time()), username)
            ).fetchone()
            if person is None:
                return None
            gone = db.execute("DELETE FROM devices WHERE sub = ? RETURNING name", (person["sub"],)).fetchall()
        return sorted(row["name"] for row in gone)

    def release(self, username: str) -> bool:
        """Forget who has this username, and their devices. The next account to sign in with it takes it."""
        with self._db() as db:
            return db.execute("DELETE FROM people WHERE username = ?", (username,)).rowcount > 0

    # ─── Devices ─────────────────────────────────────────────────────────────

    def devices(self, sub: str) -> list[Device]:
        with self._db() as db:
            rows = db.execute(
                "SELECT id, name, added, last_used FROM devices WHERE sub = ? ORDER BY added, id", (sub,)
            ).fetchall()
        return [Device(**row) for row in rows]

    def add_device(self, sub: str, name: str, digest: str) -> None:
        with self._db() as db:
            try:
                db.execute(
                    "INSERT INTO devices (sub, name, digest, added) VALUES (?, ?, ?, ?)",
                    (sub, name, digest, int(time.time())),
                )
            except sqlite3.IntegrityError:
                raise NameTaken(name) from None

    def remove_device(self, sub: str, device_id: int) -> str | None:
        """The removed device's name, or None if this person has no such device."""
        with self._db() as db:
            row = db.execute("DELETE FROM devices WHERE id = ? AND sub = ? RETURNING name", (device_id, sub)).fetchone()
        return row["name"] if row else None
