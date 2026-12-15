"""FLUX_TRAP_FAMILIES narrows the trap surface to the listed families."""
import importlib

import pytest


def _reload(monkeypatch, value):
    if value is None:
        monkeypatch.delenv("FLUX_TRAP_FAMILIES", raising=False)
    else:
        monkeypatch.setenv("FLUX_TRAP_FAMILIES", value)
    import flux.server as mod
    return importlib.reload(mod)


@pytest.fixture
def restore(monkeypatch):
    yield
    monkeypatch.delenv("FLUX_TRAP_FAMILIES", raising=False)
    import flux.server as mod
    importlib.reload(mod)


# Paths other families answer with something other than the plain miss.
OTHER_FAMILY_PATHS = [
    "/wp-login.php",
    "/SDK/webLanguage",
    "/remote/login",
    "/.git/config",
    "/phpinfo.php",
    "/etc/passwd",
]


async def test_listed_family_still_answers(monkeypatch, restore, aiohttp_client):
    mod = _reload(monkeypatch, "wp_login")
    client = await aiohttp_client(mod.create_app())
    resp = await client.get("/wp-login.php")
    assert resp.status == 200


@pytest.mark.parametrize("path", OTHER_FAMILY_PATHS[1:])
async def test_unlisted_paths_answer_as_a_plain_miss(monkeypatch, restore, aiohttp_client, path):
    mod = _reload(monkeypatch, "wp_login")
    client = await aiohttp_client(mod.create_app())
    resp = await client.get(path)
    assert resp.status == 404
    assert await resp.read() == b"not found\n"
    assert resp.headers["Content-Type"] == "text/plain; charset=utf-8"


async def test_filtered_request_is_logged(monkeypatch, restore, aiohttp_client):
    mod = _reload(monkeypatch, "wp_login")
    records = []
    monkeypatch.setattr(mod, "append_log", records.append)
    client = await aiohttp_client(mod.create_app())
    await client.get("/SDK/webLanguage")
    assert records and records[-1]["result"] == "not-handled"
    assert records[-1]["trapFamilyFiltered"] is True
    assert records[-1]["path"] == "/SDK/webLanguage"


async def test_several_families(monkeypatch, restore, aiohttp_client):
    mod = _reload(monkeypatch, " wp_login , HIKVISION ")
    assert mod.TRAP_FAMILIES == ("wp_login", "hikvision")
    client = await aiohttp_client(mod.create_app())
    assert (await client.get("/wp-login.php")).status == 200
    assert (await client.get("/SDK/webLanguage")).status == 200
    assert (await client.get("/remote/login")).status == 404


def test_unknown_family_stops_start_up(monkeypatch, restore):
    mod = _reload(monkeypatch, "wp_login,no_such_family")
    with pytest.raises(ValueError, match="no_such_family"):
        mod.create_app()


def test_known_families_include_the_path_predicates(monkeypatch, restore):
    mod = _reload(monkeypatch, None)
    known = mod.trap_family_predicates()
    assert known["wp_login"] is mod.is_wp_login_path
    assert "hikvision" in known


@pytest.mark.parametrize("path", OTHER_FAMILY_PATHS)
async def test_unset_keeps_every_family(monkeypatch, restore, aiohttp_client, path):
    mod = _reload(monkeypatch, None)
    assert mod.TRAP_FAMILIES == ()
    records = []
    monkeypatch.setattr(mod, "append_log", records.append)
    client = await aiohttp_client(mod.create_app())
    await client.get(path)
    assert not any(r.get("trapFamilyFiltered") for r in records)
