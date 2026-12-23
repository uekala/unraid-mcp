"""Token-Prüfung und Zugriffsprotokoll der ASGI-Hülle."""

import asyncio
import json

import pytest
import server

TOKEN = "t" * 40


def anfrage(kopf=(), pfad="/mcp", koerper=(b"{}",), ziel=None, liste=None):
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
    asyncio.run(server.mit_token(ziel or app, liste)(scope, empfangen, senden))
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


LESER, SCHREIBER = "l" * 40, "s" * 40
LISTE = [("haupt", TOKEN, True), ("leser", LESER, False), ("schreiber", SCHREIBER, True)]


def aufruf(token, koerper):
    koerper = koerper if isinstance(koerper, bytes) else json.dumps(koerper).encode()
    return anfrage([(b"authorization", f"Bearer {token}".encode()), (b"content-length", b"1")], koerper=(koerper,), liste=LISTE)


def werkzeug(name, **argumente):
    return {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": name, "arguments": argumente}}


def test_weitere_zugaenge_kommen_aus_der_umgebung(capsys):
    liste = server.zugaenge({
        "MCP_TOKEN": TOKEN, "MCP_NAME": "erster", "MCP_TOKEN_NOTEBOOK": LESER, "MCP_TOKEN_PC": SCHREIBER,
        "MCP_ROLLE_PC": " Schreiben ", "MCP_TOKEN_LEER": "", "MCP_TOKEN_KURZ": "x" * 31, "MCP_TOKEN_DOPPELT": TOKEN,
        "MCP_TOKEN_ROLLE": "r" * 40, "MCP_ROLLE_ROLLE": "alles", "MCP_TOKEN_klein": "k" * 40})
    assert liste == [("erster", TOKEN, True), ("notebook", LESER, False), ("pc", SCHREIBER, True)]
    aus = capsys.readouterr().out
    assert all(f"„{n}“ gilt nicht" in aus for n in ("kurz", "doppelt", "rolle"))
    assert not any(t in aus for t in (TOKEN, LESER, SCHREIBER, "x" * 31, "r" * 40))


def test_jedes_werkzeug_ist_eingeordnet():
    """Ein neues Werkzeug muss hier bewusst einsortiert werden."""
    alle = {t.name for t in asyncio.run(server.mcp.list_tools())}
    aendernd = {"container_aktion", "datei_schreiben", "datei_ersetzen", "jobradar_stellen_anlegen", "jobradar_lauf_eintragen"}
    assert alle == server.NUR_LESEN | aendernd and not server.NUR_LESEN & aendernd


@pytest.mark.parametrize("name", ["container_aktion", "datei_schreiben", "datei_ersetzen", "jobradar_stellen_anlegen", "gibt_es_nicht"])
def test_leser_erreicht_kein_aenderndes_werkzeug(name, capsys):
    status, _, antwort, erhalten = aufruf(LESER, werkzeug(name, pfad="appdata/x"))
    daten = json.loads(antwort)
    assert (status, erhalten, daten["id"], daten["result"]["isError"]) == (200, [], 7, True)
    assert f"gesperrt POST /mcp wer=leser von=192.0.2.1 werkzeug={name} pfad=appdata/x" in capsys.readouterr().out
    for token in (TOKEN, SCHREIBER):
        assert len(aufruf(token, werkzeug(name))[3]) == 1


def test_leser_darf_lesen_und_das_protokoll_nennt_ihn(capsys):
    anfragen = [werkzeug("datei_lesen", pfad="appdata/ä"), {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}]
    for a in anfragen:
        status, _, _, erhalten = aufruf(LESER, a)
        assert status == 200 and json.loads(erhalten[0]) == a
    assert "wer=leser" in capsys.readouterr().out


@pytest.mark.parametrize("koerper", [
    # Doppelte Schlüssel, auch verschachtelt und mit Umschreibung: Prüfung und Server könnten Verschiedenes lesen
    b'{"method":"tools/call","method":"tools/list","params":{"name":"datei_schreiben"}}',
    b'{"method":"tools/call","params":{"name":"datei_lesen","name":"datei_schreiben"}}',
    b'{"method":"tools/call","params":{"name":"datei_lesen","n\\u0061me":"datei_schreiben"}}',
    b'[{"method":"tools/call","params":{"name":"datei_schreiben"}}]', b"[]", b"{kaputt", b"\xff", b"null", b"[" * 100_000,
], ids=range(9))
def test_unklare_anfragen_eines_lesers_kommen_nicht_durch(koerper):
    status, _, _, erhalten = aufruf(LESER, koerper)
    assert (status, erhalten) == (400, [])


def test_weitergereicht_wird_genau_das_gepruefte():
    gesehen = {}

    async def app(scope, receive, send):
        gesehen.update(laenge=dict(scope["headers"])[b"content-length"], koerper=(await receive())["body"])
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b""})

    anfrage([(b"authorization", f"Bearer {LESER}".encode()), (b"content-length", b"99")],
            koerper=(b'{ "method" : "ping" }',), ziel=app, liste=LISTE)
    assert gesehen == {"laenge": b"18", "koerper": b'{"method": "ping"}'}


def zustand(kopf=(), ip="192.168.1.5", methode="GET"):
    gesendet = []

    async def app(scope, receive, send):
        pytest.fail("darf nicht bis zur App kommen")

    async def senden(nachricht):
        gesendet.append(nachricht)

    scope = {"type": "http", "method": methode, "path": "/zustand", "headers": list(kopf), "client": (ip, 1234)}
    asyncio.run(server.mit_token(app)(scope, None, senden))
    return gesendet[0]["status"], gesendet[1]["body"].decode()


@pytest.fixture
def frisch(monkeypatch):
    monkeypatch.setattr(server, "_ZUSTAND", {"bis": 0.0, "namen": []})


def test_zustand_nennt_nur_haengende_container(behaelter, frisch):
    assert '<p id="anzahl">0</p><p id="namen">keine</p>' in zustand()[1]
    server._ZUSTAND["bis"] = 0.0
    behaelter["beispiel"].attrs["State"]["Health"]["Status"] = "unhealthy"
    behaelter["unraid-mcp"].attrs["State"] = {"Status": "restarting"}
    behaelter["unraid-mcp-docker"].attrs["State"] = {"Status": "exited", "Health": {"Status": "unhealthy"}}
    status, text = zustand()
    assert status == 200 and '<p id="anzahl">2</p><p id="namen">beispiel, unraid-mcp</p>' in text


@pytest.mark.parametrize("kopf, ip, methode", [
    ([(b"tailscale-funnel-request", b"?1")], "192.168.1.5", "GET"),
    ([(b"tailscale-user-login", b"a@example.org")], "192.168.1.5", "GET"),
    ([(b"x-forwarded-for", b"192.168.1.5")], "192.168.1.5", "GET"),
    ([], "8.8.8.8", "GET"), ([], "?", "GET"), ([], "192.168.1.5", "POST"),
])
def test_zustand_nur_direkt_aus_dem_heimnetz(behaelter, frisch, kopf, ip, methode):
    status, text = zustand(kopf, ip, methode)
    assert status == 401 and "beispiel" not in text


def test_zustand_ohne_docker(monkeypatch, frisch):
    def kaputt():
        raise server.docker.errors.DockerException("weg")
    monkeypatch.setattr(server, "dk", kaputt)
    assert zustand()[0] == 503
