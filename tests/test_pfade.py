"""Pfadsperren: Was liegt außerhalb der Freigabe, was ist gesperrt, was ist nur lesbar?"""

import json
import re

import pytest
import server


@pytest.mark.parametrize("pfad", [
    "", "/", "etc/passwd", "/etc/passwd", "boot/config",
    "appdata/../draussen.txt", "appdata/filen-webdav/../../draussen.txt", "appdata/../../../../etc/passwd",
    "appdata//kassensturz/notiz.txt", "vorlagen/../draussen.txt", "vorlagen/../appdata/kassensturz/notiz.txt",
])
def test_ausserhalb_der_freigabe(freigabe, pfad):
    with pytest.raises(server.Fehler):
        server.datei_lesen(pfad)


def test_ordner_mit_gleichem_anfang_gehoert_nicht_dazu(freigabe):
    (freigabe / "appdata-alt").mkdir()
    (freigabe / "appdata-alt" / "x.txt").write_text("x")
    with pytest.raises(server.Fehler, match="außerhalb"):
        server.datei_lesen("appdata/../appdata-alt/x.txt")


def test_verknuepfung_fuehrt_nicht_hinaus(freigabe):
    offen = freigabe / "appdata" / "filen-webdav"
    (offen / "raus.txt").symlink_to(freigabe / "draussen.txt")
    (offen / "raus").symlink_to(freigabe)
    for pfad in ("raus.txt", "raus/draussen.txt"):
        with pytest.raises(server.Fehler, match="außerhalb"):
            server.datei_lesen(f"appdata/filen-webdav/{pfad}")
        with pytest.raises(server.Fehler, match="außerhalb"):
            server.datei_schreiben(f"appdata/filen-webdav/{pfad}", "neu")
    assert (freigabe / "draussen.txt").read_text() == "nicht freigegeben"


@pytest.mark.parametrize("ordner", ["kassensturz", "stichtag"])
def test_gesperrte_ordner(freigabe, ordner):
    for pfad in (f"appdata/{ordner}/notiz.txt", f"appdata/filen-webdav/../{ordner}/notiz.txt"):
        with pytest.raises(server.Fehler, match="gesperrt"):
            server.datei_lesen(pfad)
        with pytest.raises(server.Fehler, match="gesperrt"):
            server.datei_schreiben(pfad, "neu")
    with pytest.raises(server.Fehler, match="gesperrt"):
        server.ordner_inhalt(f"appdata/{ordner}")


def test_verknuepfung_in_gesperrten_ordner(freigabe):
    (freigabe / "appdata" / "filen-webdav" / "kasse").symlink_to(freigabe / "appdata" / "kassensturz")
    with pytest.raises(server.Fehler, match="gesperrt"):
        server.datei_lesen("appdata/filen-webdav/kasse/notiz.txt")


def test_gesperrte_ordner_fehlen_in_der_liste(freigabe):
    for tiefe in (1, 2, 4):
        liste = server.ordner_inhalt("appdata", tiefe)
        assert "filen-webdav/" in liste
        assert "kassensturz" not in liste
        assert "stichtag" not in liste


@pytest.mark.parametrize("datei", [
    ".env", "rclone.conf", "RCLONE.CONF", "server.key", "zertifikat.pem", "app.p12", "app.pfx", "tresor.kdbx",
    "secrets.yaml", "secret.txt", "id_rsa", "id_ed25519", "dienst.env", ".env.local", ".vnc-password", "passwort.txt",
    "token.json", "auth.json", ".credentials.json", "upload.jks", "tailscaled.state",
    ".env.20261212-102402.bak", "dienst.env.bak", "rclone.conf.20261212-102402.bak", "server.key.old", ".env.bak.old", ".env~",
])
def test_dateien_mit_zugangsdaten(freigabe, datei):
    ziel = freigabe / "appdata" / "filen-webdav" / datei
    ziel.write_text("streng-geheim")
    with pytest.raises(server.Fehler, match="Zugangsdaten"):
        server.datei_lesen(f"appdata/filen-webdav/{datei}")
    with pytest.raises(server.Fehler, match="Zugangsdaten"):
        server.datei_schreiben(f"appdata/filen-webdav/{datei}", "neu")
    assert ziel.read_text() == "streng-geheim"


@pytest.mark.parametrize("ordner", ["secrets", "Secret", ".ssh", ".tailscale_state", "credentials", "unter/secrets/tief"])
def test_ordner_mit_zugangsdaten(freigabe, ordner):
    ziel = freigabe / "appdata" / "filen-webdav" / ordner
    ziel.mkdir(parents=True)
    (ziel / "zugang.txt").write_text("streng-geheim")
    pfad = f"appdata/filen-webdav/{ordner}"
    with pytest.raises(server.Fehler, match="Zugangsdaten"):
        server.datei_lesen(f"{pfad}/zugang.txt")
    with pytest.raises(server.Fehler, match="Zugangsdaten"):
        server.datei_schreiben(f"{pfad}/neu.txt", "neu")
    with pytest.raises(server.Fehler, match="Zugangsdaten"):
        server.ordner_inhalt(pfad)
    liste = server.ordner_inhalt("appdata/filen-webdav", 4)
    assert f"{ordner.split('/')[0]}/" in liste
    assert "zugang.txt" not in liste


@pytest.mark.parametrize("datei", [
    ".env.example", "dienst.env.example", "options.json", "docker-compose.yml", "haproxy.cfg.template", "environment.md",
    "AUFGABEN.md.20261214-225836.bak", "ha-mcp-geheimnisse.sh", "tokens.css", "authentik.yaml", "keyboard.conf",
])
def test_gewoehnliche_dateien_bleiben_lesbar(freigabe, datei):
    (freigabe / "appdata" / "filen-webdav" / datei).write_text("{}")
    assert server.datei_lesen(f"appdata/filen-webdav/{datei}") == "{}"


def test_schreiben_nur_in_freigegebenen_ordnern(freigabe):
    assert server.datei_lesen("appdata/jobradar/notiz.txt") == "Inhalt jobradar\n"
    for pfad in ("appdata/jobradar/notiz.txt", "appdata/neu/datei.txt", "appdata/datei.txt",
                 "appdata/filen-webdav/../jobradar/notiz.txt"):
        with pytest.raises(server.Fehler, match="Schreiben nur"):
            server.datei_schreiben(pfad, "neu")
    with pytest.raises(server.Fehler, match="nur lesbar"):
        server.datei_schreiben("vorlagen/my-beispiel.xml", "neu")
    assert not (freigabe / "appdata" / "neu").exists()


def test_schreiben_legt_kopie_an(freigabe):
    ordner = freigabe / "appdata" / "filen-webdav"
    (ordner / "notiz.txt").chmod(0o640)
    meldung = server.datei_schreiben("appdata/filen-webdav/notiz.txt", "neu\n")
    kopie = ordner / re.search(r"Kopie: (\S+)\)?$", meldung).group(1)
    assert kopie.read_text() == "Inhalt filen-webdav\n"
    assert (ordner / "notiz.txt").read_text() == "neu\n"
    assert (ordner / "notiz.txt").stat().st_mode & 0o777 == 0o640
    assert not list(ordner.glob(".unraid-mcp-*"))


def test_schreiben_legt_neue_datei_samt_ordner_an(freigabe):
    meldung = server.datei_schreiben("appdata/filen-webdav/unter/neu.txt", "äöü")
    assert "Kopie" not in meldung
    assert (freigabe / "appdata" / "filen-webdav" / "unter" / "neu.txt").read_text(encoding="utf-8") == "äöü"


def test_ungueltiges_json_laesst_die_datei_unveraendert(freigabe):
    ziel = freigabe / "appdata" / "filen-webdav" / "options.json"
    ziel.write_text(json.dumps({"a": 1}))
    with pytest.raises(server.Fehler, match="Ungültiges JSON"):
        server.datei_schreiben("appdata/filen-webdav/options.json", "{kaputt")
    assert json.loads(ziel.read_text()) == {"a": 1}


def test_zu_grosse_dateien(freigabe, monkeypatch):
    monkeypatch.setattr(server, "MAX_LESEN", 10)
    with pytest.raises(server.Fehler, match="größer"):
        server.datei_lesen("appdata/filen-webdav/notiz.txt")
    with pytest.raises(server.Fehler, match="größer"):
        server.datei_schreiben("appdata/filen-webdav/neu.txt", "x" * 11)


def test_ersetzen_aendert_nur_die_eine_stelle(freigabe):
    datei = freigabe / "appdata" / "filen-webdav" / "tafel.md"
    datei.write_bytes(b"| A | offen |\r\n| B | offen |\r\n")
    meldung = server.datei_ersetzen("appdata/filen-webdav/tafel.md", "| A | offen |", "| A | fertig |")
    assert datei.read_bytes() == b"| A | fertig |\r\n| B | offen |\r\n"
    assert "Kopie:" in meldung
    for alt in ("| A | offen |", "offen |\r\n| C", "|", ""):
        with pytest.raises(server.Fehler):
            server.datei_ersetzen("appdata/filen-webdav/tafel.md", alt, "x")


def test_ersetzen_achtet_dieselben_sperren(freigabe):
    for pfad in ("appdata/kassensturz/notiz.txt", "appdata/jobradar/notiz.txt", "vorlagen/x.txt", "appdata/filen-webdav/../jobradar/notiz.txt"):
        with pytest.raises(server.Fehler):
            server.datei_ersetzen(pfad, "Inhalt", "x")


def test_ersetzen_verraet_kein_geheimnis(freigabe):
    """Richtig und falsch geraten gibt dieselbe Antwort."""
    datei = freigabe / "appdata" / "filen-webdav" / "dienst.conf"
    datei.write_text("port=1\nAPI_TOKEN=abc123\n", encoding="utf-8")
    texte = set()
    for alt in ("abc", "xyz", "API_TOKEN=a", "API_TOKEN=x"):
        with pytest.raises(server.Fehler) as fehler:
            server.datei_ersetzen("appdata/filen-webdav/dienst.conf", alt, "y")
        texte.add(str(fehler.value))
    assert len(texte) == 1
    server.datei_ersetzen("appdata/filen-webdav/dienst.conf", "port=1", "port=2")
    assert datei.read_text(encoding="utf-8") == "port=2\nAPI_TOKEN=abc123\n"


@pytest.mark.parametrize("name", [
    "sicherung.sh", "neu/tief/wache.SH", "docker-compose.yml", "docker-compose.override.yaml", "compose.yaml",
    "Dockerfile", "helfer/Dockerfile.neu", "server.mjs", "runner.cjs", "app.js", "werkzeug.py", "package.json",
])
def test_skripte_sind_nur_lesbar(freigabe, name):
    """Skripte und Compose-Dateien startet root: Sie dürfen weder geändert noch angelegt werden."""
    datei = freigabe / "appdata" / "filen-webdav" / name
    pfad = f"appdata/filen-webdav/{name}"
    with pytest.raises(server.Fehler, match="nur lesbar"):
        server.datei_schreiben(pfad, "neu")
    assert not datei.parent.exists() or not datei.exists()
    datei.parent.mkdir(parents=True, exist_ok=True)
    datei.write_text("echo alt\n")
    assert server.datei_lesen(pfad) == "echo alt\n"
    for schreiben in (lambda: server.datei_schreiben(pfad, "neu"), lambda: server.datei_ersetzen(pfad, "alt", "neu")):
        with pytest.raises(server.Fehler, match="nur lesbar"):
            schreiben()
    assert datei.read_text() == "echo alt\n"


def test_verknuepfung_auf_skript_ist_nur_lesbar(freigabe):
    offen = freigabe / "appdata" / "filen-webdav"
    (offen / "wache.sh").write_text("echo alt\n")
    (offen / "harmlos.txt").symlink_to(offen / "wache.sh")
    with pytest.raises(server.Fehler, match="nur lesbar"):
        server.datei_schreiben("appdata/filen-webdav/harmlos.txt", "neu")


def test_nur_lesbar_laesst_sich_abschalten(freigabe, monkeypatch):
    monkeypatch.setattr(server, "NUR_LESBAR", set())
    server.datei_schreiben("appdata/filen-webdav/wache.sh", "echo neu\n")
    assert (freigabe / "appdata" / "filen-webdav" / "wache.sh").read_text() == "echo neu\n"


def test_skript_ohne_endung_ist_nur_lesbar(freigabe):
    """Erkennbar an der ersten Zeile: weder ändern noch anlegen, auch nicht durch harmlosen Inhalt ersetzen."""
    offen = freigabe / "appdata" / "filen-webdav"
    (offen / "anmelden").write_text("#!/bin/bash\necho alt\n")
    for schreiben in (
        lambda: server.datei_schreiben("appdata/filen-webdav/anmelden", "harmlos"),
        lambda: server.datei_ersetzen("appdata/filen-webdav/anmelden", "alt", "neu"),
        lambda: server.datei_schreiben("appdata/filen-webdav/neu", "#!/bin/sh\nid\n"),
        lambda: server.datei_schreiben("appdata/filen-webdav/notiz.txt", "#!/usr/bin/env python3\n"),
    ):
        with pytest.raises(server.Fehler, match="nur lesbar"):
            schreiben()
    assert (offen / "anmelden").read_text() == "#!/bin/bash\necho alt\n"
    assert not (offen / "neu").exists()


@pytest.mark.parametrize("name", ["options.json", "kuma-monitore/x.json", "NOTIZ.md", "regeln.yaml", "liste.txt"])
def test_daten_bleiben_schreibbar(freigabe, name):
    inhalt = "{}" if name.endswith(".json") else "# Titel\n"
    assert "geschrieben" in server.datei_schreiben(f"appdata/filen-webdav/{name}", inhalt)
