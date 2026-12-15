"""Token-Prüfung und Zugriffsprotokoll der ASGI-Hülle."""

import asyncio
import json

import pytest
import server

TOKEN = "t" * 40


def anfrage(kopf=(), pfad="/mcp", koerper=(b"{}",), ziel=None):
    """Eine HTTP-Anfrage durch die Hülle schicken. Ergebnis: Status, Kopfzeilen, Antwort und was die App bekam."""
    erhalten = []

    async def app(scope, receive, send):
        erhalten.append((await receive())["body"])
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"drin"})

    gesendet = []
    teile = [{"type": "http.request", "body": k, "more_body": i < len(koerper) - 1} for i, k in enumerate(koerper)]

    async def empfangen():
        return teile.pop(0) if teile else {"type": "http.disconnect"}

    async def senden(nachricht):
        gesendet.append(nachricht)

    scope = {"type": "http", "method": "POST", "path": pfad, "headers": list(kopf), "client": ("192.0.2.1", 1234)}
    asyncio.run(server.mit_token(ziel or app)(scope, empfangen, senden))
    return gesendet[0]["status"], dict(gesendet[0]["headers"]), gesendet[1]["body"], erhalten


@pytest.mark.parametrize("wert", [
    None, b"", b"Bearer", b"Bearer ", b"Bearer falsch", b"Bearer " + b"t" * 39, b"Bearer " + b"t" * 41,
    b"bearer " + TOKEN.encode(), b"Basic " + TOKEN.encode(), TOKEN.encode(),
    "Bearer ümläut".encode(), b"Bearer \xff\xfe",
])
def test_ohne_gueltiges_token_kein_zugang(wert):
    status, kopf, antwort, erhalten = anfrage([] if wert is None else [(b"authorization", wert)])
    assert status == 401
    assert kopf[b"www-authenticate"] == b"Bearer"
    assert json.loads(antwort) == {"error": "unauthorized"}
    assert erhalten == []


def test_jeder_pfad_ausser_gesund_braucht_das_token():
    for pfad in ("/", "/mcp/", "/gesund/", "/gesund/../mcp", "/GESUND"):
        assert anfrage(pfad=pfad)[0] == 401
    status, _, antwort, erhalten = anfrage(pfad="/gesund")
    assert (status, antwort, erhalten) == (200, f"ok {server.VERSION}".encode(), [])


def test_mit_token_kommt_der_koerper_vollstaendig_an():
    status, _, antwort, erhalten = anfrage([(b"authorization", f"Bearer {TOKEN}".encode())], koerper=(b'{"a":', b"1}"))
    assert (status, antwort, erhalten) == (200, b"drin", [b'{"a":1}'])


def test_zu_grosse_anfrage(monkeypatch):
    monkeypatch.setattr(server, "MAX_ANFRAGE", 10)
    status, _, _, erhalten = anfrage([(b"authorization", f"Bearer {TOKEN}".encode())], koerper=(b"x" * 8, b"x" * 8))
    assert (status, erhalten) == (413, [])


@pytest.mark.parametrize("token", ["", "kurz", "t" * 31])
def test_start_ohne_ausreichendes_token_bricht_ab(monkeypatch, token):
    monkeypatch.setattr(server, "TOKEN", token)
    monkeypatch.setattr(server.uvicorn, "run", lambda *a, **k: pytest.fail("Server darf nicht starten"))
    with pytest.raises(SystemExit, match="MCP_TOKEN"):
        server.main()


def test_protokoll_nennt_ziel_aber_keine_inhalte(capsys):
    koerper = json.dumps({"method": "tools/call", "params": {"name": "datei_schreiben", "arguments": {
        "pfad": "appdata/x\n2026 zugriff 200 gefaelscht", "inhalt": "streng-geheim"}}}).encode()
    anfrage([(b"authorization", f"Bearer {TOKEN}".encode())], koerper=(koerper,))
    anfrage([(b"authorization", b"Bearer falsches-token")])
    zeilen = capsys.readouterr().out.splitlines()
    assert len(zeilen) == 2
    assert "werkzeug=datei_schreiben pfad=appdata/x_2026_zugriff_200_gefaelscht" in zeilen[0]
    assert "zugriff 401" in zeilen[1]
    assert "abgewiesen" in zeilen[1]
    assert not any(g in z for z in zeilen for g in ("streng-geheim", TOKEN, "falsches-token"))
