"""Freigaben in deploy/haproxy.cfg.template: Lesen nur, was die Werkzeuge brauchen."""
import re
from pathlib import Path

import pytest

VORLAGE = (Path(__file__).parents[1] / "deploy" / "haproxy.cfg.template").read_text()


def muster(anfang, ende):
    treffer = re.findall(rf"^    {re.escape(anfang)} (\S+){re.escape(ende)}$", VORLAGE, re.MULTILINE)
    assert len(treffer) == 1
    return re.compile(treffer[0], re.IGNORECASE)


LESEN = muster("http-request allow if { path,url_dec -m reg -i", " } { env(CONTAINERS) -m bool }")
AUFWAERTS = muster("http-request deny if { path,url_dec -m reg", " }")


@pytest.mark.parametrize("pfad", [
    "/containers/json", "/v1.51/containers/json", "/v1.51/containers/uptime-kuma/json", "/containers/a.b_c-1/logs",
    "/v1.51/containers/0123abc/stats",
])
def test_lesen_erlaubt(pfad):
    assert LESEN.search(pfad)
    assert not AUFWAERTS.search(pfad)


@pytest.mark.parametrize("pfad", [
    "/containers/kuma/archive", "/v1.51/containers/kuma/export", "/containers/kuma/top", "/containers/kuma/changes",
    "/containers/kuma/attach/ws", "/containers/kuma/archive/json", "/containers/create", "/containers/kuma/jsonx",
])
def test_lesen_gesperrt(pfad):
    assert not LESEN.search(pfad)


@pytest.mark.parametrize("pfad", ["/info/../containers/kuma/export", "/containers/kuma/start/../archive", "/info/.."])
def test_kein_weg_nach_oben(pfad):
    assert AUFWAERTS.search(pfad)
