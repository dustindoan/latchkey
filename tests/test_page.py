"""The page: signing in, and making and removing devices."""

import pytest
from joserfc.jwk import RSAKey

from latchkey import page
from latchkey.cli import main
from latchkey.config import BadSettings, from_env


def test_signed_out_there_is_only_the_sign_in(browser):
    assert browser.get("/").headers["location"] == "/auth/login"
    assert browser.form("/devices", name="iPhone").status_code == 401
    assert browser.form("/devices/1/remove").status_code == 401


def test_signing_in(browser):
    assert browser.sign_in().headers["location"] == "/"
    home = browser.get("/")
    assert home.status_code == 200 and "Signed in as anna" in home.text and "None yet." in home.text


def test_the_password_is_shown_once(browser):
    browser.sign_in()
    phone = browser.add("iPhone")
    home = browser.get("/").text
    assert "iPhone" in home and "never used" in home and phone not in home


def test_reloading_the_answer_makes_no_second_password(browser):
    browser.sign_in()
    browser.add("iPhone")
    again = browser.form("/devices", name=" iphone ")
    assert again.status_code == 400 and "already have a device called iphone" in again.text
    assert len(browser.device_ids()) == 1


@pytest.mark.parametrize("name", ["", "   ", "x" * 41, "a\x00b", "a‮b"])
def test_names_it_will_not_take(browser, name):
    browser.sign_in()
    assert browser.form("/devices", name=name).status_code == 400
    assert browser.device_ids() == []


def test_a_name_is_shown_as_text_not_as_html(browser):
    browser.sign_in()
    answer = browser.form("/devices", name="<script>alert(1)</script>")
    assert "<script>alert" not in answer.text and "<script>alert" not in browser.get("/").text


def test_nobody_can_remove_somebody_elses_device(browser, radicale):
    browser.sign_in()
    phone = browser.add("iPhone")
    (annas,) = browser.device_ids()
    browser.sign_in(sub="id-ben", preferred_username="ben")
    assert browser.form(f"/devices/{annas}/remove").status_code == 303
    assert radicale("anna", phone)


@pytest.mark.parametrize("origin", [None, "null", "https://media.example.org", "http://passwords.example.org"])
def test_forms_from_other_pages_are_refused(browser, origin):
    browser.sign_in()
    browser.add("Mac")
    (mac,) = browser.device_ids()
    assert browser.form("/devices", origin, name="iPhone").status_code == 403
    assert browser.form(f"/devices/{mac}/remove", origin).status_code == 403
    assert browser.device_ids() == [mac]


def test_headers_and_cookie(browser):
    answer = browser.sign_in()
    cookie = answer.headers["set-cookie"]
    assert cookie.startswith("__Host-latchkey=")
    assert {"secure", "httponly", "samesite=lax", "path=/"} <= {part.strip().lower() for part in cookie.split(";")}
    for path in ("/", "/static/page.css", "/nothing"):
        headers = browser.get(path).headers
        assert headers["cache-control"] == "no-store" and "default-src 'none'" in headers["content-security-policy"]


def test_a_sign_in_lasts_an_hour(browser, monkeypatch):
    browser.sign_in()
    real = page.time.time
    for later in (1800, 3599):  # using the page doesn't extend it
        monkeypatch.setattr(page.time, "time", lambda later=later: real() + later)
        assert browser.get("/").status_code == 200
    monkeypatch.setattr(page.time, "time", lambda: real() + 3601)
    assert browser.get("/").status_code == 303


# ─── Whose contacts they are ─────────────────────────────────────────────────


def test_a_new_username_at_the_provider_changes_nothing_here(browser, radicale):
    browser.sign_in(sub="id-anna", preferred_username="Anna")
    phone = browser.add("iPhone")
    browser.sign_in(sub="id-anna", preferred_username="annabel")
    assert "Signed in as anna<" in browser.get("/").text
    assert radicale("anna", phone) and radicale("anna", browser.add("Mac"))


def test_a_rename_to_somebody_elses_old_name_changes_nothing(browser):
    browser.sign_in(sub="id-ben", preferred_username="ben")
    browser.sign_in(sub="id-anna", preferred_username="anna")
    assert browser.sign_in(sub="id-anna", preferred_username="ben").status_code == 303
    assert "Signed in as anna<" in browser.get("/").text


def test_a_rename_to_something_unusable_locks_nobody_out(browser):
    browser.sign_in(sub="id-anna", preferred_username="anna")
    assert browser.sign_in(sub="id-anna", preferred_username="zoë").status_code == 303
    assert "Signed in as anna<" in browser.get("/").text


def test_somebody_else_cannot_take_a_username(browser):
    browser.sign_in(sub="id-anna", preferred_username="anna")
    answer = browser.sign_in(sub="id-mallory", preferred_username="ANNA")
    assert answer.status_code == 403 and "belong to another account" in answer.text
    assert browser.get("/").status_code == 303


@pytest.mark.parametrize("username", ["", "../ben", "a/b", ".hidden", "zoë", "a b", "a\nb", "x" * 65])
def test_usernames_that_would_not_work_are_refused(browser, store, username):
    assert browser.sign_in(sub="id-x", preferred_username=username).status_code == 403
    assert store.people() == []


# ─── A sign-in that isn't right ──────────────────────────────────────────────


@pytest.mark.parametrize(
    "forged",
    [{"aud": "another-app"}, {"iss": "https://evil.example"}, {"nonce": "x"}, {"exp": 1000}, {"sub": ""}],
    ids=lambda f: next(iter(f)),
)
def test_a_forged_answer_is_refused(browser, provider, store, forged):
    provider.claims = forged
    assert browser.sign_in().status_code == 400
    assert browser.get("/").status_code == 303 and store.people() == []


def test_an_answer_signed_by_someone_else_is_refused(browser, provider, store):
    provider.signing_key = RSAKey.generate_key(2048, {"kid": "k1"})
    assert browser.sign_in().status_code == 400 and store.people() == []


def test_a_callback_nobody_asked_for_is_refused(browser):
    assert browser.get("/auth/callback?code=x&state=y").status_code == 400
    assert browser.get("/auth/callback?error=access_denied").status_code == 400
    assert browser.get("/auth/callback").status_code == 400


def test_with_the_provider_down_devices_still_work(browser, provider, radicale):
    browser.sign_in()
    phone = browser.add("iPhone")
    provider.down = True
    assert radicale("anna", phone)


def test_the_provider_being_down_is_said_plainly(browser, provider):
    provider.down = True
    answer = browser.get("/auth/login")
    assert answer.status_code == 503 and "Devices already added keep working." in answer.text


# ─── The admin's command, and settings ───────────────────────────────────────


@pytest.fixture
def command(app, cfg, monkeypatch, capsys):
    monkeypatch.setenv("LATCHKEY_DB", cfg.db)

    def run(*args):
        code = main(list(args))
        return code, "".join(capsys.readouterr())

    return run


def test_revoke_ends_their_devices_and_their_open_page(browser, radicale, command):
    browser.sign_in()
    phone = browser.add("iPhone")
    assert command("people") == (0, "anna\t1 device\n")
    code, said = command("revoke", "Anna")
    assert code == 0 and "Ended 1 device password for anna." in said and "iPhone" in said
    assert not radicale("anna", phone)
    assert browser.form("/devices", name="Another").status_code == 401
    # The name still belongs to them, and they can come back if the provider lets them.
    assert browser.sign_in(sub="id-new", preferred_username="anna").status_code == 403
    assert browser.sign_in(sub="id-anna", preferred_username="anna").status_code == 303
    assert radicale("anna", browser.add("iPhone"))


def test_release_lets_a_new_account_take_the_name(browser, radicale, command):
    browser.sign_in()
    phone = browser.add("iPhone")
    assert command("release", "anna")[0] == 0
    assert not radicale("anna", phone) and browser.get("/").status_code == 303
    assert browser.sign_in(sub="id-new", preferred_username="anna").status_code == 303


def test_commands_say_when_there_is_nobody(command):
    assert command("revoke", "nobody")[0] == 1 and command("release", "nobody")[0] == 1


def test_settings_are_checked_at_the_start():
    good = {
        "LATCHKEY_PUBLIC_URL": "https://passwords.example.org/",
        "LATCHKEY_SERVER": "dav.example.org",
        "LATCHKEY_OIDC_ISSUER": "https://id.example.org",
        "LATCHKEY_OIDC_CLIENT_ID": "latchkey",
        "LATCHKEY_OIDC_CLIENT_SECRET": "x",
        "LATCHKEY_SESSION_SECRET": "s" * 32,
    }
    assert from_env(good).public_url == "https://passwords.example.org"
    for name in good:
        with pytest.raises(BadSettings, match=name):
            from_env(good | {name: ""})
    for name, value in [
        ("LATCHKEY_PUBLIC_URL", "http://passwords.example.org"),
        ("LATCHKEY_PUBLIC_URL", "https://example.org/passwords"),
        ("LATCHKEY_SESSION_SECRET", "short"),
        ("LATCHKEY_SCIM_TOKEN", "short"),
    ]:
        with pytest.raises(BadSettings, match=name):
            from_env(good | {name: value})
