"""Wegwerf-Freigaben und nachgebautes Docker für die Tests. Beides steht bereit, bevor server.py geladen wird, weil der
Server seine Einstellungen beim Import aus der Umgebung liest. Alle Geheimnisse hier sind erfunden."""

import os
import sys
import tempfile
from types import SimpleNamespace

import docker
import pytest

_ordner = tempfile.mkdtemp()
APPDATA = os.path.join(_ordner, "appdata")
VORLAGEN = os.path.join(_ordner, "vorlagen")
os.makedirs(APPDATA)
os.makedirs(VORLAGEN)
TOKEN = "t" * 40

for name in ("SCHREIBEN_ERLAUBT", "GESPERRT", "GESCHUETZT", "ENV_KLARTEXT", "NUR_LESBAR", "MAX_DATEI_KB", "ZUGRIFFSPROTOKOLL"):
    os.environ.pop(name, None)
os.environ.update({"MCP_TOKEN": TOKEN, "APPDATA_PFAD": APPDATA, "VORLAGEN_PFAD": VORLAGEN})
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "app"))


class Container:
    def __init__(self, name, env=(), protokoll=b""):
        self.name = name
        self.status = "running"
        self.aktionen = []
        self.protokoll = protokoll
        self.attrs = {
            "State": {"Status": "running", "StartedAt": "2026-12-01T10:00:00Z", "Health": {"Status": "healthy"}},
            "Config": {"Image": f"beispiel/{name}:latest", "Env": list(env)},
            "NetworkSettings": {"Ports": {"80/tcp": [{"HostPort": "8080"}]}},
            "RestartCount": 0,
        }

    def reload(self):
        pass

    def logs(self, **kw):
        return self.protokoll

    def start(self):
        self.aktionen.append("start")

    def stop(self, timeout=None):
        self.aktionen.append("stop")

    def restart(self, timeout=None):
        self.aktionen.append("restart")


@pytest.fixture
def behaelter(monkeypatch):
    """Nachgebautes Docker mit drei Containern; gibt sie nach Namen zurück."""
    import server

    alle = {c.name: c for c in (
        Container("beispiel", env=["TZ=Europe/Berlin", "PORT=8080", "API_TOKEN=12345", "ADRESSE=https://u:pw@example.org"],
                  protokoll=b"Start ok\nAuthorization: Bearer abcdefgh12345678\nFehler: kaputt\n"),
        Container("unraid-mcp"),
        Container("unraid-mcp-docker"),
    )}

    def holen(name):
        if name not in alle:
            raise docker.errors.NotFound(name)
        return alle[name]

    monkeypatch.setattr(server, "_docker", SimpleNamespace(
        containers=SimpleNamespace(get=holen, list=lambda all=False: list(alle.values()))))
    return alle


@pytest.fixture
def freigabe(tmp_path, monkeypatch):
    """Frische Freigaben je Test mit offenem, gesperrtem und nur lesbarem Ordner."""
    import server

    appdata, vorlagen = tmp_path / "appdata", tmp_path / "vorlagen"
    for ordner in ("filen-webdav", "kassensturz", "stichtag", "jobradar"):
        (appdata / ordner).mkdir(parents=True)
        (appdata / ordner / "notiz.txt").write_text(f"Inhalt {ordner}\n", encoding="utf-8")
    vorlagen.mkdir()
    (tmp_path / "draussen.txt").write_text("nicht freigegeben", encoding="utf-8")
    monkeypatch.setitem(server.WURZELN, "appdata", (str(appdata), True))
    monkeypatch.setitem(server.WURZELN, "vorlagen", (str(vorlagen), False))
    return tmp_path
