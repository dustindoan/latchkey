"""The password check: the contract with Radicale."""

import re
import sqlite3

from starlette.testclient import TestClient

from latchkey import passwords, store


def test_a_password_is_random_and_easy_to_type():
    made = {passwords.generate() for _ in range(200)}
    assert len(made) == 200
    assert all(re.fullmatch(r"([a-hjkmnp-z2-9]{4}-){3}[a-hjkmnp-z2-9]{4}", p) for p in made)


def test_every_device_has_its_own_password(browser, radicale):
    browser.sign_in()
    phone, mac = browser.add("iPhone"), browser.add("Mac")
    assert phone != mac
    assert radicale("anna", phone) and radicale("anna", mac)


def test_it_forgives_how_a_password_is_typed(browser, radicale):
    browser.sign_in()
    phone = browser.add("iPhone")
    assert radicale("Anna", phone.upper())
    assert radicale("anna", phone.replace("-", ""))
    assert radicale("anna", f" {phone.replace('-', ' ')} ")


def test_wrong_guesses_are_refused(browser, radicale):
    browser.sign_in()
    phone = browser.add("iPhone")
    for username, password in [("anna", phone[:-1]), ("anna", phone + "a"), ("ben", phone), ("anna", "-"), ("", phone)]:
        assert not radicale(username, password), (username, password)
    assert not radicale("anna' OR '1'='1", phone)


def test_a_password_opens_only_its_owners_contacts(app, provider, browser, radicale):
    browser.sign_in()
    annas = browser.add("iPhone")
    browser.sign_in(sub="id-ben", preferred_username="ben")
    bens = browser.add("iPhone")
    assert radicale("ben", bens) and not radicale("anna", bens) and not radicale("ben", annas)


def test_removing_a_device_ends_only_that_one_at_once(browser, radicale):
    browser.sign_in()
    phone, mac = browser.add("iPhone"), browser.add("Mac")
    assert radicale("anna", phone)
    first, _ = browser.device_ids()
    assert browser.form(f"/devices/{first}/remove").status_code == 303
    assert not radicale("anna", phone) and radicale("anna", mac)


def test_it_speaks_the_password_grant(radicale):
    post = radicale.client.post
    assert post("/token", data={"grant_type": "client_credentials"}).json() == {"error": "unsupported_grant_type"}
    assert post("/token", data={"grant_type": "password", "username": "a"}).json() == {"error": "invalid_request"}
    wrong = post("/token", data={"grant_type": "password", "username": "a", "password": "b"})
    assert (wrong.status_code, wrong.json()) == (400, {"error": "invalid_grant"})


def test_each_port_has_only_its_own_routes(app, browser, radicale):
    form = {"grant_type": "password", "username": "a", "password": "b"}
    assert browser.post("/token", data=form).status_code == 404
    assert browser.get("/healthz").status_code == 404
    assert radicale.client.get("/").status_code == 404
    assert radicale.client.get("/auth/login").status_code == 404
    # Naming the other port in the Host header changes nothing.
    liar = TestClient(app, base_url="https://passwords.example.org", headers={"Host": "latchkey:8081"})
    assert liar.post("/token", data=form).status_code == 404


def test_health_follows_the_database(radicale, cfg):
    assert radicale.client.get("/healthz").status_code == 200
    with sqlite3.connect(cfg.db) as db:
        db.execute("DROP TABLE devices")
    assert radicale.client.get("/healthz").status_code == 503


def test_last_used_is_noted_at_most_hourly(browser, radicale, store, monkeypatch):
    browser.sign_in()
    phone = browser.add("iPhone")
    used = lambda: store.devices("id-anna")[0].last_used  # noqa: E731
    assert used() is None
    radicale("anna", phone)
    first = used()
    clock = first + 3599
    monkeypatch.setattr("latchkey.store.time.time", lambda: clock)
    radicale("anna", phone)
    assert used() == first
    clock = first + 3600
    radicale("anna", phone)
    assert used() == first + 3600


def test_a_sign_in_survives_a_database_it_cannot_write_to(browser, radicale, monkeypatch):
    browser.sign_in()
    phone = browser.add("iPhone")
    real = store.Store._db

    class ReadOnly:
        def __init__(self, inner):
            self.inner = inner

        def __enter__(self):
            db = self.inner.__enter__()
            db.execute("PRAGMA query_only = ON")
            return db

        def __exit__(self, *error):
            return self.inner.__exit__(*error)

    monkeypatch.setattr(store.Store, "_db", lambda self: ReadOnly(real(self)))
    assert radicale("anna", phone)


def test_passwords_are_kept_only_as_hashes_and_never_logged(browser, radicale, cfg, tmp_path, caplog):
    caplog.set_level("DEBUG")
    browser.sign_in()
    phone = browser.add("iPhone")
    radicale("anna", phone)
    radicale("anna", "wrong-pass-word-here")
    on_disk = b"".join(f.read_bytes() for f in tmp_path.iterdir())
    for secret in (phone, phone.replace("-", ""), "wrong-pass-word-here"):
        assert secret.encode() not in on_disk and secret not in caplog.text
