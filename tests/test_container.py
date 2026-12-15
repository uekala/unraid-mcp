"""Container steuern: nur die drei erlaubten Aktionen, der eigene Server bleibt an."""

import pytest
import server


@pytest.mark.parametrize("aktion", ["start", "stop", "restart"])
def test_erlaubte_aktionen(behaelter, aktion):
    assert aktion in server.container_aktion("beispiel", aktion)
    assert behaelter["beispiel"].aktionen == [aktion]


@pytest.mark.parametrize("aktion", ["kill", "remove", "exec_run", "Stop", ""])
def test_andere_aktionen_werden_abgelehnt(behaelter, aktion):
    with pytest.raises(server.Fehler, match="start, stop oder restart"):
        server.container_aktion("beispiel", aktion)
    assert behaelter["beispiel"].aktionen == []


@pytest.mark.parametrize("name", ["unraid-mcp", "unraid-mcp-docker"])
def test_eigener_server_wird_nicht_gestoppt(behaelter, name):
    with pytest.raises(server.Fehler, match="nicht gestoppt"):
        server.container_aktion(name, "stop")
    assert behaelter[name].aktionen == []


def test_unbekannter_container_nennt_die_vorhandenen(behaelter):
    with pytest.raises(server.Fehler, match="beispiel, unraid-mcp, unraid-mcp-docker"):
        server.container_protokoll("gibtsnicht")


def test_liste_und_suche_im_protokoll(behaelter):
    assert "beispiel | running (healthy) | beispiel/beispiel:latest" in server.container_liste()
    assert server.container_protokoll("beispiel", suche="FEHLER") == "Fehler: kaputt"
