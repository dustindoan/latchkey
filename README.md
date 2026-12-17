# latchkey

A password for each device, for a contacts server that phones can only sign in to with a password.

Phones and computers sign in to a CardDAV account with a username and password and nothing else,
so a server behind passkeys has no way to let them in. `latchkey` fills that gap the way iCloud's
app-specific passwords do. You sign in to its page with your passkey, name a device, and get a
password for it, **shown once**. When the device is lost or sold you remove it, and only that
device is signed out.

*Status: **v0.1.0, 2026-12-16.** Its tests pass, and it has worked with Radicale 3.9.3,
Pocket ID 2.19.3 and Caddy in a throwaway stack. No real phone has used it yet.*

It was made for [Radicale](https://radicale.org), which asks it about each sign-in. Radicale needs
no plugin for that, only settings.

## What it is not

- **Not an identity provider.** People sign in to its page through yours (OpenID Connect). It has
  no accounts, no passkeys and no password of its own.
- **Not a proxy.** Contacts never pass through it. It answers one question: is this password good
  for this username?
- **Not a password manager.** It keeps only a hash of each password, so it can't show one again.
- **Not for several services at once.** One `latchkey` serves one contacts server. A password made
  here opens everything that person has there.

## What it owns, calls, exposes

| | |
|---|---|
| **Owns** | Which person has which username on the contacts server, and the device passwords (hashed), in one SQLite file |
| **Calls** | The identity provider, only when someone signs in to the page |
| **Exposes** | The page on port 8080; the password check, and a way for the identity provider to say who has left, on port 8081; and a command for the admin |

```
 browser ──passkey, through the identity provider──▶ :8080  the page    ┐
                                                                        ├ one SQLite file
 phone ──password──▶ Radicale ──"is this one good?"──▶ :8081  the check ┤
 identity provider ──"they have left"──▶ :8081/scim    who has access ──┘
```

**Never publish port 8081.** It says whether a guess is right, without the delay Radicale adds to
wrong ones. Each port answers only its own routes, so a proxy in front of 8080 can't expose the
check by accident.

## The contract

### The password check, `:8081`

`POST /token`, a form with `grant_type=password`, `username` and `password`. This is the OAuth 2.0
password grant as Radicale's `oauth2` sign-in speaks it, and nothing more.

| Answer | When |
|---|---|
| 200 `{"access_token": "unused", "token_type": "Bearer"}` | the password belongs to one of that person's devices |
| 400 `{"error": "invalid_grant"}` | anything else: a wrong password, a removed device, someone else's password, nobody by that name, someone whose access is off |
| 400 `{"error": "unsupported_grant_type"}` or `{"error": "invalid_request"}` | it isn't a password grant, or a field is missing |

- The `access_token` is a fixed word and opens nothing. Radicale only checks that there is one.
- Passwords match with or without their dashes, and in capitals or not. Usernames match in capitals
  or not.
- Every answer reads the database, so a removed device is refused from its next request.

`GET /healthz` answers 200 when the database can be read, and 503 when it can't.

**Put a health check in front of the contacts server.** When `latchkey` can't answer, Radicale
tells the phone 401, which a phone takes to mean its password is wrong. Asking `/healthz` first
turns that into "server unavailable". In a Caddyfile:

```
dav.example.org {
	forward_auth latchkey:8081 {
		uri /healthz
	}
	reverse_proxy radicale:5232
}
```

### Radicale's settings

```ini
[auth]
type = oauth2
oauth2_token_endpoint = http://latchkey:8081/token
lc_username = True
```

### The page, `:8080`

Signing in uses the authorization code flow with PKCE, with the scopes `openid profile`. The
callback to register is `<LATCHKEY_PUBLIC_URL>/auth/callback`.

**Who gets in is the identity provider's decision.** Anyone it lets through to this client can make
passwords for their own contacts. Limit the client to the right group there.

**Usernames.** The first time someone signs in, their `preferred_username` becomes their username
on the contacts server, in lower case. From then on it is tied to the provider's permanent id for
them (`sub`):

- Changing their username at the provider changes nothing here, so they keep their contacts.
- Somebody else who takes that name at the provider is refused, so they can't open those contacts.

A page sign-in lasts an hour.

### When someone leaves: SCIM, `:8081/scim`

Without this, a device keeps syncing after its owner has left, until the admin runs `revoke`. With
it, the identity provider says who has left, and `latchkey` switches their access off.

Set `LATCHKEY_SCIM_TOKEN`, then give the provider the address `http://latchkey:8081/scim` and that
token. It is written for [Pocket ID](https://pocket-id.org/docs/configuration/scim), and has been
tested with 2.19.3 and 3.2.0. It handles what Pocket ID sends and isn't a general SCIM server.

Pocket ID syncs every hour, and some minutes after a change. It aims for five. Measured, it was
5 to 13 minutes. Its **Sync now** button does it at once.

| The provider says | `latchkey` does |
|---|---|
| this person is deleted, or may no longer use this app (`DELETE /Users/…`) | switches their access off |
| this person is disabled (`"active": false`) | switches their access off |
| this person is active | switches their access on |
| anything about groups | accepts it and keeps nothing |

- **Off, never deleted.** Their devices are refused and they can't use the page, but the passwords
  are kept. Back in the provider means back here, with nothing to type again. That is deliberate:
  a provider whose app has no allowed groups says that *everybody* has left, and that can be a slip.
- **People are matched by their permanent id** (`sub`, which SCIM calls `externalId`), never by name.
- **Only people who have signed in to the page are kept.** Others are accepted and forgotten, so the
  provider offers them again each time.
- Signing in to the page switches access on as well, since the provider has just let them in.

`GET /healthz/sync` needs no token. **Watch it:** a sync that quietly stops would leave people who
have left with access.

| Answer | When |
|---|---|
| 200 | the provider has synced in the last 3 hours |
| 503 | it hasn't, or it has switched everybody off |
| 404 | `LATCHKEY_SCIM_TOKEN` isn't set |

### The admin's command

```bash
docker exec latchkey latchkey people          # who there is, their devices, whose access is off
docker exec latchkey latchkey revoke NAME     # end all of someone's device passwords
docker exec latchkey latchkey release NAME    # let a new account take over that name
```

**When someone leaves,** remove them from the identity provider. With SCIM set up, that ends their
access at the next sync. Without SCIM, or to delete their device passwords for good, run `revoke`
as well, after removing them there.

`release` is for an account that was deleted and made again, which gives the person a new permanent
id. It also ends the old devices' passwords. **Whoever signs in with that name next gets its
contacts.**

None of these touches a contact.

## How to run it

Settings come from the environment. All but the last three are required.

| Variable | |
|---|---|
| `LATCHKEY_PUBLIC_URL` | where people reach the page, such as `https://passwords.example.org`. It must be https |
| `LATCHKEY_SERVER` | the contacts server's name as a phone needs it, such as `dav.example.org`. Shown on the page |
| `LATCHKEY_OIDC_ISSUER` | the identity provider, such as `https://id.example.org` |
| `LATCHKEY_OIDC_CLIENT_ID`, `LATCHKEY_OIDC_CLIENT_SECRET` | its client for this page |
| `LATCHKEY_SESSION_SECRET` | signs the page's sign-in cookie, 32 characters or more: `openssl rand -hex 32`. Changing it signs everyone out of the page and no device |
| `LATCHKEY_SCIM_TOKEN` | what the identity provider must send to `/scim`, 32 characters or more. Unset, `/scim` doesn't exist |
| `LATCHKEY_DB` | the database file. Default `/data/latchkey.db` |
| `LATCHKEY_ADMIN_HINT` | who to ask for help, shown on error pages. Default "the admin" |

The image runs as any uid, with a read-only root, no capabilities, and `/data` as its only writable
path. It needs to reach the identity provider and nothing else.

**Back up the database with SQLite's own `.backup`,** which works read-only and while `latchkey`
runs. A plain copy can catch it mid-write. Losing the database loses no contacts: everyone makes new
passwords. Until they do, nobody's devices can sync.

## How to work on it

```bash
uv sync
uv run pytest
uv run ruff check . && uv run ruff format --check .
```

| File | |
|---|---|
| `passwords.py` | making, tidying and hashing a password |
| `store.py` | the database: people and their devices |
| `check.py` | the password check on 8081 |
| `scim.py` | who still has access, from the identity provider, on 8081 |
| `page.py` | the page and its sign-in on 8080 |
| `app.py` | puts the two on their own ports |
| `cli.py` | the command: `serve`, `people`, `revoke`, `release` |

### Choices worth knowing

- **SHA-256, not bcrypt.** Slow hashes protect passwords that people choose. These are 16 random
  characters from a set of 31, about 79 bits, which can't be guessed from the hash. A contacts sync
  checks the password on every request, so speed matters here.
- **The password is in the answer to the form, not on a page of its own.** Nothing has to hold it
  in between. Reloading that answer asks for a second device with the same name, which is refused.
- **Every form checks `Origin`.** Cookies marked `SameSite` still travel between sibling
  subdomains, so another app on the same domain could otherwise submit these forms.
