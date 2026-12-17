"""Who still has access, as the identity provider tells it."""

from dataclasses import replace

import pytest
from conftest import PAGE, SCIM_TOKEN, Network
from starlette.testclient import TestClient

from latchkey import scim
from latchkey.app import create_app
from latchkey.cli import main


@pytest.fixture
def phone(browser):
    browser.sign_in()  # as anna, id-anna
    return browser.add("iPhone")


def test_a_sync_that_changes_nothing(sync, radicale, browser, phone):
    for _ in range(2):
        sync({"id-anna": True})
        assert radicale("anna", phone) and browser.get("/").status_code == 200


@pytest.mark.parametrize("left", [{}, {"id-anna": False}], ids=["deleted or out of the group", "disabled"])
def test_someone_who_left_is_off_and_comes_back_as_they_were(sync, radicale, browser, phone, left):
    sync(left)
    assert not radicale("anna", phone)
    assert browser.get("/").status_code == 303 and browser.form("/devices", name="Mac").status_code == 401
    sync(left)  # still gone at the next one
    assert not radicale("anna", phone)
    sync({"id-anna": True})
    assert radicale("anna", phone)
    assert len(browser.device_ids()) == 1


def test_someone_deleted_is_no_longer_listed(sync, radicale, phone):
    listed = lambda: [  # noqa: E731
        (p["externalId"], p["userName"])
        for p in radicale.client.get("/scim/Users", headers={"Authorization": f"Bearer {SCIM_TOKEN}"}).json()[
            "Resources"
        ]
    ]
    assert listed() == [("id-anna", "anna")]
    sync({})
    assert listed() == []


def test_only_the_one_who_left_is_off(sync, radicale, browser, phone):
    browser.sign_in(sub="id-ben", preferred_username="ben")
    bens = browser.add("iPhone")
    sync({"id-anna": True})
    assert radicale("anna", phone) and not radicale("ben", bens)


def test_signing_in_switches_access_back_on(sync, radicale, browser, phone):
    sync({})
    browser.sign_in()
    assert radicale("anna", phone)


def test_what_revoke_ended_stays_ended(sync, radicale, browser, phone, cfg, monkeypatch):
    monkeypatch.setenv("LATCHKEY_DB", cfg.db)
    assert main(["revoke", "anna"]) == 0
    sync({})
    sync({"id-anna": True})
    assert not radicale("anna", phone)


def test_a_name_from_the_provider_moves_nobody(sync, store, phone):
    sync({"id-anna": True, "id-stranger": True})  # it calls them new-id-anna and new-id-stranger
    assert [person.username for person, _ in store.people()] == ["anna"]


def test_it_needs_the_token(radicale, phone):
    for token in (None, "", "Bearer ", "Bearer wrong", "Bearer " + "t" * 31, "Basic " + "t" * 32, "t" * 32, "Bearer é"):
        headers = {"Authorization": token.encode()} if token is not None else {}
        for method, path in [
            ("GET", "/Users"),
            ("POST", "/Users"),
            ("PUT", "/Users/id-anna"),
            ("DELETE", "/Users/id-anna"),
        ]:
            assert radicale.client.request(method, f"/scim{path}", headers=headers).status_code == 401
    assert radicale("anna", phone)


def test_without_a_token_set_there_is_no_scim(cfg, provider):
    app = create_app(replace(cfg, scim_token=""), Network(provider))
    client = TestClient(app, base_url="http://latchkey:8081")
    for token in ("", "Bearer ", "Bearer"):
        assert client.get("/scim/Users", headers={"Authorization": token}).status_code == 404
    assert client.get("/healthz/sync").status_code == 404 and client.get("/healthz").status_code == 200


def test_it_is_not_on_the_pages_port(app):
    page = TestClient(app, base_url=PAGE)
    assert page.get("/scim/Users").status_code == 404 and page.get("/healthz/sync").status_code == 404


@pytest.mark.parametrize("body", [b"", b"{", b"[]", b'"x"', b"{}", b'{"externalId": "id-anna"}', b'{"active": false}'])
def test_a_request_it_cannot_read_changes_nothing(radicale, phone, body):
    headers = {"Authorization": f"Bearer {SCIM_TOKEN}"}
    assert radicale.client.post("/scim/Users", content=body, headers=headers).status_code == 400
    assert radicale.client.put("/scim/Users/id-anna", content=b'{"active": "no"}', headers=headers).status_code == 400
    assert radicale("anna", phone)


def test_the_sync_health_goes_red_when_syncs_stop(sync, radicale, phone, monkeypatch):
    health = lambda: radicale.client.get("/healthz/sync")  # noqa: E731
    assert health().status_code == 503 and "never" in health().text
    sync({"id-anna": True})
    assert health().status_code == 200
    real = scim.time.time
    monkeypatch.setattr(scim.time, "time", lambda: real() + 3 * 3600 + 60)
    assert health().status_code == 503 and "181 minutes ago" in health().text
    # People's devices don't depend on it.
    assert radicale.client.get("/healthz").status_code == 200 and radicale("anna", phone)


def test_the_sync_health_goes_red_when_everybody_is_off(sync, radicale, phone):
    sync({})
    answer = radicale.client.get("/healthz/sync")
    assert answer.status_code == 503 and "everybody" in answer.text


def test_people_says_who_is_off(sync, phone, cfg, monkeypatch, capsys):
    monkeypatch.setenv("LATCHKEY_DB", cfg.db)
    sync({})
    main(["people"])
    said = capsys.readouterr().out
    assert "anna\t1 device\taccess off" in said and "last synced 0 minutes ago" in said
