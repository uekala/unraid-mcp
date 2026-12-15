"""Maskierung: Geheimnisse erscheinen nie im Klartext und gehen beim Zurückschreiben nicht verloren."""

import json

import pytest
import server

# Zusammengesetzt, damit die Geheimnissuche in der CI hier nicht anschlägt
JWT = ".".join(["eyJ" + "a" * 12, "b" * 12, "c" * 12])


def test_json_wird_nach_schluesselnamen_maskiert(freigabe):
    daten = {"benutzer": "tester", "Passwort": "x1", "api_token": "x2", "tief": [{"client_secret": "x3", "port": 80}], "key": ""}
    (freigabe / "appdata" / "filen-webdav" / "options.json").write_text(json.dumps(daten))
    aus = json.loads(server.datei_lesen("appdata/filen-webdav/options.json"))
    assert aus == {"benutzer": "tester", "Passwort": "***", "api_token": "***",
                   "tief": [{"client_secret": "***", "port": 80}], "key": ""}


def test_json_zurueckschreiben_behaelt_geheimnisse(freigabe):
    ziel = freigabe / "appdata" / "filen-webdav" / "options.json"
    ziel.write_text(json.dumps({"passwort": "echt", "port": 80, "konten": [{"token": "t1"}, {"token": "t2"}]}))
    neu = json.loads(server.datei_lesen("appdata/filen-webdav/options.json"))
    neu["port"] = 81
    server.datei_schreiben("appdata/filen-webdav/options.json", json.dumps(neu))
    assert json.loads(ziel.read_text()) == {"passwort": "echt", "port": 81, "konten": [{"token": "t1"}, {"token": "t2"}]}


def test_json_neues_geheimnis_wird_uebernommen(freigabe):
    ziel = freigabe / "appdata" / "filen-webdav" / "options.json"
    ziel.write_text(json.dumps({"passwort": "alt"}))
    server.datei_schreiben("appdata/filen-webdav/options.json", json.dumps({"passwort": "neu"}))
    assert json.loads(ziel.read_text()) == {"passwort": "neu"}


def test_maskierter_text_wird_nicht_zurueckgeschrieben(freigabe):
    ziel = freigabe / "appdata" / "filen-webdav" / "dienst.conf"
    ziel.write_text("passwort=echt\n")
    with pytest.raises(server.Fehler, match=r"\*\*\*"):
        server.datei_schreiben("appdata/filen-webdav/dienst.conf", server.datei_lesen("appdata/filen-webdav/dienst.conf"))
    assert ziel.read_text() == "passwort=echt\n"


@pytest.mark.parametrize(("zeile", "erwartet"), [
    ("WEB_PASSWORD=abc", "WEB_PASSWORD=***"),
    ("export API_KEY='abc'", "export API_KEY=***"),
    ("# alt: ", "# alt: "),
    ("#OLD_TOKEN=abc", "#OLD_TOKEN=***"),
    ("  client_secret: abc def", "  client_secret: ***"),
    ("PORT=8080", "PORT=8080"),
])
def test_zeilen_in_textdateien(zeile, erwartet):
    assert server.maskiere_text(zeile) == erwartet


def test_unraid_vorlage(freigabe):
    (freigabe / "vorlagen" / "my-beispiel.xml").write_text(
        '<Container><Name>beispiel</Name>'
        '<Config Name="Port" Target="80" Mask="false">8080</Config>'
        '<Config Name="Zugang" Target="ZUGANG" Mask="true">geheim-1</Config>'
        '<Config Name="Web" Target="WEB_PASSWORD" Mask="false">geheim-2</Config>'
        '<ApiToken>geheim-3</ApiToken></Container>')
    aus = server.datei_lesen("vorlagen/my-beispiel.xml")
    assert "geheim" not in aus
    assert aus.count("***") == 3
    assert "8080" in aus
    assert "<Name>beispiel</Name>" in aus


@pytest.mark.parametrize("art", ["text", "xml", "frei"])
def test_tokens_verschwinden_ueberall(art):
    aus = server.maskiere_text(f"Kopf {JWT} und Authorization: Bearer abcdefgh12345678, basic YWJjZGVmZ2g=", art)
    assert JWT not in aus
    assert "abcdefgh12345678" not in aus
    assert "YWJjZGVmZ2g" not in aus


def test_umgebung_zeigt_nur_unkritisches():
    env = ["TZ=Europe/Berlin", "PORT=8080", "AN=true", "LEER=", "API_TOKEN=12345", "DB_PASSWORD=true",
           "ADRESSE=https://u:pw@example.org", "KUNDE=mustermann"]
    assert server.maskiere_env(env) == {
        "TZ": "Europe/Berlin", "PORT": "8080", "AN": "true", "LEER": "", "API_TOKEN": "***", "DB_PASSWORD": "***",
        "ADRESSE": "***", "KUNDE": "***"}
    assert server.maskiere_env(None) == {}


def test_container_details_und_protokoll(behaelter):
    umgebung = json.loads(server.container_details("beispiel"))["umgebung"]
    assert umgebung == {"TZ": "Europe/Berlin", "PORT": "8080", "API_TOKEN": "***", "ADRESSE": "***"}
    protokoll = server.container_protokoll("beispiel")
    assert "Start ok" in protokoll
    assert "abcdefgh12345678" not in protokoll
