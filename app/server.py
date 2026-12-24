"""Unraid MCP – Fernzugriff auf Container, Protokolle und Appdata eines Unraid-Servers über das Model Context Protocol.

Zugriff nur mit Bearer-Token (MCP_TOKEN, weitere Zugänge mit eigenem Token und eigener Rolle). Keine freie Shell: Container steuern, Protokolle lesen,
Dateien unter den freigegebenen Wurzeln lesen und schreiben.
"""

import asyncio
import base64
import contextlib
import datetime as dt
import fnmatch
import functools
import hmac
import html
import ipaddress
import json
import os
import re
import shutil
import socket
import struct
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

import docker
import uvicorn
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.transport_security import TransportSecuritySettings

with open(os.path.join(os.path.dirname(__file__), "VERSION")) as _f:
    VERSION = _f.read().strip()
TOKEN = os.environ.get("MCP_TOKEN", "")
MIN_TOKEN = 32
PORT = int(os.environ.get("PORT", "8765"))
MAX_LESEN = int(os.environ.get("MAX_DATEI_KB", "1024")) * 1024
MAX_AUSGABE = 60_000

# Freigegebene Wurzeln: Name -> (Pfad im Container, schreibbar)
WURZELN = {
    "appdata": (os.environ.get("APPDATA_PFAD", "/appdata"), True),
    "vorlagen": (os.environ.get("VORLAGEN_PFAD", "/vorlagen"), False),
}
def _liste(name, standard):
    return {x.strip().strip("/") for x in os.environ.get(name, standard).split(",") if x.strip()}


# Ordner direkt unter appdata: SCHREIBEN = nur diese dürfen geändert werden, GESPERRT = weder lesen noch schreiben
SCHREIBEN = _liste("SCHREIBEN_ERLAUBT", "filen-webdav")
GESPERRT = _liste("GESPERRT", "kassensturz,stichtag")
# Dateinamen (Muster), die auch in freigegebenen Ordnern nur lesbar sind: Skripte und Compose-Dateien startet auf dem
# Server meist root, von Hand oder per Cron; Dockerfiles und Programmdateien werden beim nächsten Bau zu einem Dienst.
# Wer sie ändern dürfte, hätte damit Zugriff auf den Server oder auf die Geheimnisse des Dienstes.
NUR_LESBAR = _liste(
    "NUR_LESBAR",
    "*.sh,docker-compose*.y*ml,compose*.y*ml,Dockerfile*,.dockerignore,*.mjs,*.cjs,*.js,*.py,package.json,package-lock.json")
# Dateien mit Zugangsdaten, die nie gelesen oder geschrieben werden (auch nicht maskiert)
GEHEIME_DATEI = re.compile(
    r"(\.env$|^\.env\b|^rclone\.conf$|\.(key|pem|p12|pfx|jks|keystore|kdbx)$|^secrets?\b|^id_(rsa|ed25519)"
    r"|^\.?(auth|credentials?|tokens?)(\.(json|txt))?$"
    r"|^\.?[^.]*pass(word|wort|wd)[^.]*(\.txt)?$|^tailscaled\.state)", re.IGNORECASE)
# Ordner, deren Inhalt als Zugangsdaten gilt – auf jeder Ebene
GEHEIMER_ORDNER = re.compile(r"^\.?(secrets?|credentials?|ssh|gnupg|tailscale([_-]?state)?)$", re.IGNORECASE)
# Vorlagen ohne echte Werte bleiben lesbar; Sicherungskopien sind so geheim wie ihr Original
_BEISPIEL = re.compile(r"\.(example|beispiel|sample|template)$", re.IGNORECASE)
_KOPIE = re.compile(r"(\.\d{8}-\d{6})?\.(bak|old|orig|save)$|~$", re.IGNORECASE)
# Container, die dieser Server nie stoppt
GESCHUETZT = _liste("GESCHUETZT", "unraid-mcp,unraid-mcp-docker")
GEHEIM = re.compile(r"(pass|token|secret|key|pwd|credential)", re.IGNORECASE)
MASKE = "***"
# container_details: Der Wert einer Umgebungsvariable erscheint nur im Klartext, wenn ihr Name hier steht oder der Wert
# eine reine Zahl oder ein Schalter ist. Am Namen allein lässt sich nicht erkennen, ob ein Wert geheim ist.
# ENV_KLARTEXT (kommagetrennt) ergänzt die Liste um eigene Namen.
ENV_KLARTEXT = {
    "TZ",
    "PATH",
    "LANG",
    "LC_ALL",
    "HOME",
    "HOSTNAME",
    "NODE_ENV",
    "NODE_VERSION",
    "YARN_VERSION",
    "PYTHON_VERSION",
} | _liste("ENV_KLARTEXT", "")
_HARMLOS = re.compile(r"\d{1,10}|true|false|yes|no|on|off|ja|nein", re.IGNORECASE)
# Werte, die unabhängig vom Dateityp nie im Klartext erscheinen: JWTs (z. B. HA-Tokens) und Bearer/Basic-Angaben
_JWT = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
_AUTH = re.compile(r"(\b(?:Bearer|Basic)\s+)[A-Za-z0-9._~+/=-]{8,}", re.IGNORECASE)
# Zeilen der Form SCHLUESSEL=Wert oder schluessel: Wert (.env, .conf, .ini, .yaml)
_ZUWEISUNG = re.compile(r"^(\s*(?:#\s*)?(?:export\s+)?[\"']?([\w.-]+)[\"']?\s*[=:]\s*)(\S.*?)\s*$")
# Unraid-Vorlagen: <Config Name=".." Target=".." Mask="true">Wert</Config> und Elemente mit geheimem Namen
_XML_CONFIG = re.compile(r"(<Config\b([^>]*)>)([^<]+)(</Config>)", re.IGNORECASE)
_XML_ELEMENT = re.compile(r"(<([\w.-]+)>)([^<]+)(</\2>)")

_docker = None


class Fehler(ToolError):
    """Erwarteter Fehler – der Text erreicht den Aufrufer."""


def _lesen(pfad):
    with open(pfad) as f:
        return f.read()


def dk():
    global _docker
    if _docker is None:
        _docker = docker.from_env()
    return _docker


def kuerzen(text, grenze=MAX_AUSGABE):
    if len(text) <= grenze:
        return text
    return f"… ({len(text) - grenze} Zeichen am Anfang weggelassen)\n" + text[-grenze:]


def container(name):
    try:
        return dk().containers.get(name)
    except docker.errors.NotFound:
        namen = sorted(c.name for c in dk().containers.list(all=True))
        raise Fehler(f"Container „{name}“ gibt es nicht. Vorhanden: {', '.join(namen)}") from None


def maskiere_env(env):
    """Umgebungsvariablen eines Containers: Klartext nur für Namen aus ENV_KLARTEXT sowie für reine Zahlen und
    Schalterwerte, alles andere als ***. Namen, die nach einem Geheimnis klingen (GEHEIM), bleiben immer maskiert."""
    aus = {}
    for zeile in env or []:
        k, _, v = zeile.partition("=")
        offen = not GEHEIM.search(k) and (k in ENV_KLARTEXT or _HARMLOS.fullmatch(v))
        aus[k] = v if (not v or offen) else MASKE
    return aus


def maskiere_json(obj):
    if isinstance(obj, dict):
        return {k: (MASKE if (isinstance(v, str) and v and GEHEIM.search(k)) else maskiere_json(v)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [maskiere_json(v) for v in obj]
    return obj


def _attribut(attrs, name):
    m = re.search(rf'\b{name}="([^"]*)"', attrs, re.IGNORECASE)
    return m.group(1) if m else ""


def maskiere_text(text, art="text"):
    """Geheimnisse in Text maskieren. art: "xml" (Unraid-Vorlagen), "text" (env/conf/ini/yaml) oder "frei"
    (nur JWTs und Bearer/Basic, z. B. für Protokolle und bereits maskiertes JSON)."""
    if art == "xml":
        def config(m):
            attrs = m.group(2)
            geheim = (_attribut(attrs, "Mask").lower() == "true" or GEHEIM.search(_attribut(attrs, "Name"))
                      or GEHEIM.search(_attribut(attrs, "Target")))
            return m.group(1) + (MASKE if geheim and m.group(3).strip() else m.group(3)) + m.group(4)
        text = _XML_CONFIG.sub(config, text)
        text = _XML_ELEMENT.sub(
            lambda m: m.group(1) + (MASKE if GEHEIM.search(m.group(2)) and m.group(3).strip() else m.group(3)) + m.group(4),
            text)
    elif art == "text":
        zeilen = []
        for z in text.split("\n"):
            m = _ZUWEISUNG.match(z)
            if m and GEHEIM.search(m.group(2)):
                z = m.group(1) + MASKE
            zeilen.append(z)
        text = "\n".join(zeilen)
    text = _JWT.sub(MASKE, text)
    return _AUTH.sub(lambda m: m.group(1) + MASKE, text)


def masken_zurueck(neu, alt):
    """Werte "***" in neuen JSON-Daten durch die alten Geheimnisse ersetzen."""
    if isinstance(neu, dict) and isinstance(alt, dict):
        return {k: (alt.get(k) if (v == MASKE and GEHEIM.search(k) and k in alt) else masken_zurueck(v, alt.get(k)))
                for k, v in neu.items()}
    if isinstance(neu, list) and isinstance(alt, list):
        return [masken_zurueck(v, alt[i] if i < len(alt) else None) for i, v in enumerate(neu)]
    return neu


def geheime_datei(name):
    """Enthält eine Datei dieses Namens Zugangsdaten? Kopien (.bak, .old …) zählen wie das Original."""
    while (ohne := _KOPIE.sub("", name)) != name:
        name = ohne
    return bool(GEHEIME_DATEI.search(name)) and not _BEISPIEL.search(name)


def nur_lesbar(name):
    return any(fnmatch.fnmatchcase(name.lower(), muster.lower()) for muster in NUR_LESBAR)


def aufloesen(pfad, schreiben=False):
    """'appdata/filen-webdav/data/options.json' -> echter Pfad, nur innerhalb der Wurzel."""
    teile = pfad.strip().strip("/").split("/", 1)
    if teile[0] not in WURZELN:
        raise Fehler(f"Pfad muss mit einer Wurzel beginnen: {', '.join(WURZELN)} (z. B. appdata/filen-webdav)")
    basis, schreibbar = WURZELN[teile[0]]
    if schreiben and not schreibbar:
        raise Fehler(f"„{teile[0]}“ ist nur lesbar")
    if not os.path.isdir(basis):
        raise Fehler(f"„{teile[0]}“ ist im Container nicht eingebunden ({basis})")
    basis = os.path.realpath(basis)
    ziel = os.path.realpath(os.path.join(basis, teile[1] if len(teile) > 1 else ""))
    if ziel != basis and not ziel.startswith(basis + os.sep):
        raise Fehler("Pfad liegt außerhalb der Freigabe")
    if teile[0] == "appdata":
        rel = os.path.relpath(ziel, basis)
        oben = "" if rel == "." else rel.split(os.sep)[0]
        if oben in GESPERRT:
            raise Fehler(f"„appdata/{oben}“ ist gesperrt")
        if schreiben and oben not in SCHREIBEN:
            erlaubt = ", ".join(sorted(SCHREIBEN)) or "keine"
            raise Fehler(f"Schreiben nur unter appdata/{{{erlaubt}}} erlaubt")
    if schreiben and nur_lesbar(os.path.basename(ziel)):
        raise Fehler(f"„{os.path.basename(ziel)}“ ist nur lesbar: Skripte, Compose- und Programmdateien ändert der "
                     "Besitzer am Server")
    teile_rel = [] if ziel == basis else os.path.relpath(ziel, basis).split(os.sep)
    if any(GEHEIMER_ORDNER.search(t) for t in teile_rel) or (teile_rel and geheime_datei(teile_rel[-1])):
        raise Fehler("Pfad enthält Zugangsdaten und ist gesperrt")
    return ziel


mcp = MCPServer(
    name="unraid",
    title="Unraid",
    version=VERSION,
    instructions=(
        "Zugriff auf den Unraid-Server: Docker-Container auflisten, Protokolle lesen, starten/stoppen/neu starten, "
        "Einstellungen ansehen und Dateien unter appdata lesen; ändern nur in den freigegebenen Ordnern, gesperrte Ordner und "
        "Dateien mit Zugangsdaten (rclone.conf, .env, Schlüssel) sind nicht erreichbar (vorlagen = Unraid-Vorlagen, nur lesen). "
        "Skripte, Compose-Dateien, Dockerfiles und Programmdateien (*.sh, *.mjs, *.js, *.py) sind nur lesbar: "
        "Änderungen daran dem Nutzer als Befehl geben. "
        "Jobradar: Profil, Regeln und Stellen lesen, neue Stellen anlegen und Suchläufe vermerken (jobradar_*). "
        "Geheimnisse (Passwörter, Tokens, Schlüssel) erscheinen als *** – in JSON, in .env/.conf-Zeilen, in Vorlagen und in "
        "Protokollen; beim Schreiben einer JSON-Datei bleibt ein *** der alte Wert, andere Dateien mit *** werden nicht "
        "geschrieben. Vor dem Schreiben wird eine .bak-Kopie angelegt. Nach Änderungen an Einstellungen den Container "
        "neu starten."
    ),
)


def werkzeug(fn):
    """Als MCP-Werkzeug anmelden; Docker- und Dateifehler mit ihrem Text zurückgeben."""
    @functools.wraps(fn)
    def huelle(*a, **k):
        try:
            return fn(*a, **k)
        except ToolError:
            raise
        except (docker.errors.DockerException, OSError) as e:
            raise Fehler(str(e)) from e
    return mcp.tool()(huelle)


@werkzeug
def container_liste(nur_laufende: bool = False) -> str:
    """Alle Docker-Container mit Zustand, Image, Ports und Startzeit."""
    zeilen = []
    for c in sorted(dk().containers.list(all=not nur_laufende), key=lambda c: c.name):
        a = c.attrs
        ports = []
        for innen, aussen in (a.get("NetworkSettings", {}).get("Ports") or {}).items():
            for p in aussen or []:
                ports.append(f"{p.get('HostPort')}->{innen}")
        st = a.get("State", {})
        gesund = (st.get("Health") or {}).get("Status")
        zeilen.append(
            f"{c.name} | {st.get('Status')}{' (' + gesund + ')' if gesund else ''} | "
            f"{a.get('Config', {}).get('Image')} | seit {st.get('StartedAt', '')[:19]} | "
            f"Neustarts {a.get('RestartCount', 0)} | {', '.join(ports) or '-'}"
        )
    return "Name | Zustand | Image | gestartet | Neustarts | Ports\n" + "\n".join(zeilen)


@werkzeug
def container_protokoll(name: str, zeilen: int = 200, suche: str = "", seit_minuten: int = 0) -> str:
    """Protokoll (stdout/stderr) eines Containers. suche filtert Zeilen (Groß/klein egal);
    mit suche werden bis zu 20.000 Zeilen durchsucht und die letzten `zeilen` Treffer gezeigt."""
    c = container(name)
    kw = {"timestamps": True, "tail": 20000 if suche else max(1, min(zeilen, 5000))}
    if seit_minuten > 0:
        kw["since"] = int(time.time() - seit_minuten * 60)
    text = c.logs(**kw).decode("utf-8", "replace")
    liste = text.splitlines()
    if suche:
        s = suche.lower()
        liste = [z for z in liste if s in z.lower()][-max(1, zeilen):]
    return kuerzen(maskiere_text("\n".join(liste), "frei")) or "(keine Zeilen)"


@werkzeug
def container_details(name: str) -> str:
    """Einstellungen eines Containers: Image, Umgebungsvariablen, Pfade, Ports, Netzwerk. Werte von Umgebungsvariablen
    erscheinen als ***, außer bei unkritischen Namen (ENV_KLARTEXT), reinen Zahlen und Schaltern."""
    c = container(name)
    a = c.attrs
    hc = a.get("HostConfig", {})
    daten = {
        "name": c.name,
        "image": a.get("Config", {}).get("Image"),
        "image_id": a.get("Image", "")[:19],
        "zustand": a.get("State", {}),
        "neustart_regel": hc.get("RestartPolicy"),
        "netzwerk": hc.get("NetworkMode"),
        "ports": hc.get("PortBindings"),
        "pfade": [f"{m.get('Source')} -> {m.get('Destination')} ({'rw' if m.get('RW') else 'ro'})" for m in a.get("Mounts", [])],
        "umgebung": maskiere_env(a.get("Config", {}).get("Env")),
        "labels": {k: v for k, v in (a.get("Config", {}).get("Labels") or {}).items() if k.startswith(("net.unraid", "org.opencontainers.image.version"))},
        "speicher_grenze": hc.get("Memory"),
    }
    return kuerzen(maskiere_text(json.dumps(daten, indent=1, ensure_ascii=False, default=str), "frei"))


@werkzeug
def container_aktion(name: str, aktion: str) -> str:
    """Container steuern: aktion = start, stop oder restart."""
    if aktion not in ("start", "stop", "restart"):
        raise Fehler("aktion muss start, stop oder restart sein")
    if name in GESCHUETZT and aktion == "stop":
        raise Fehler(f"„{name}“ gehört zu diesem MCP-Server und wird nicht gestoppt")
    c = container(name)
    getattr(c, aktion)(timeout=30) if aktion != "start" else c.start()
    c.reload()
    return f"{c.name}: {aktion} ausgeführt, Zustand jetzt {c.status}"


@werkzeug
def container_statistik(name: str = "") -> str:
    """CPU- und Speicherverbrauch der laufenden Container (oder eines einzelnen)."""
    ziele = [container(name)] if name else dk().containers.list()
    zeilen = []
    for c in sorted(ziele, key=lambda c: c.name):
        s = c.stats(stream=False)
        cpu = s.get("cpu_stats", {})
        vor = s.get("precpu_stats", {})
        delta = cpu.get("cpu_usage", {}).get("total_usage", 0) - vor.get("cpu_usage", {}).get("total_usage", 0)
        sys_delta = cpu.get("system_cpu_usage", 0) - vor.get("system_cpu_usage", 0)
        kerne = cpu.get("online_cpus") or 1
        prozent = (delta / sys_delta * kerne * 100) if sys_delta > 0 else 0
        mem = s.get("memory_stats", {})
        zeilen.append(f"{c.name} | CPU {prozent:.1f} % | RAM {mem.get('usage', 0) / 2**20:.0f} MiB"
                      f" von {mem.get('limit', 0) / 2**30:.1f} GiB")
    return "\n".join(zeilen) or "(keine laufenden Container)"


@werkzeug
def system_status() -> str:
    """Laufzeit, Last, Arbeitsspeicher, Docker-Übersicht und Platz der Freigaben."""
    aus = []
    try:
        sek = float(_lesen("/proc/uptime").split()[0])
        aus.append(f"Laufzeit: {dt.timedelta(seconds=int(sek))}")
        aus.append("Last (1/5/15 min): " + " ".join(_lesen("/proc/loadavg").split()[:3]))
        mem = {z.split(":")[0]: int(z.split()[1]) for z in _lesen("/proc/meminfo").splitlines() if z.split(":")[0] in ("MemTotal", "MemAvailable")}
        aus.append(f"RAM: {(mem['MemTotal'] - mem['MemAvailable']) / 2**20:.1f} von {mem['MemTotal'] / 2**20:.1f} GiB belegt")
    except Exception as e:
        aus.append(f"/proc nicht lesbar: {e}")
    info = dk().info()
    aus.append(f"Docker {info.get('ServerVersion')}: {info.get('ContainersRunning')} laufen, "
               f"{info.get('ContainersStopped')} gestoppt, {info.get('Images')} Images, Host {info.get('Name')}, "
               f"{info.get('OperatingSystem')}, Kernel {info.get('KernelVersion')}, {info.get('NCPU')} Kerne")
    for wurzel, (pfad, _) in WURZELN.items():
        if os.path.isdir(pfad):
            du = shutil.disk_usage(pfad)
            aus.append(f"{wurzel}: {du.used / 2**30:.1f} von {du.total / 2**30:.1f} GiB belegt, {du.free / 2**30:.1f} GiB frei")
    return "\n".join(aus)


@werkzeug
def ordner_inhalt(pfad: str = "appdata", tiefe: int = 1) -> str:
    """Dateien und Ordner unter einer Freigabe, z. B. 'appdata' oder 'appdata/filen-webdav'. tiefe 1–4."""
    basis = aufloesen(pfad)
    if not os.path.isdir(basis):
        raise Fehler("Kein Ordner")
    tiefe = max(1, min(tiefe, 4))
    zeilen = []
    start = basis.rstrip(os.sep).count(os.sep)
    for wurzel, ordner, dateien in os.walk(basis):
        ebene = wurzel.count(os.sep) - start
        if ebene >= tiefe:
            ordner[:] = []
            continue
        if ebene == 0 and os.path.realpath(wurzel) == os.path.realpath(WURZELN["appdata"][0]):
            ordner[:] = [o for o in ordner if o not in GESPERRT]
        ordner.sort()
        rel = os.path.relpath(wurzel, basis)
        vor = "" if rel == "." else rel + "/"
        for o in ordner:
            zeilen.append(f"{vor}{o}/")
        for d in sorted(dateien):
            try:
                st = os.stat(os.path.join(wurzel, d))
                zeilen.append(f"{vor}{d}  {st.st_size} B  {dt.datetime.fromtimestamp(st.st_mtime):%Y-%m-%d %H:%M}")
            except OSError:
                zeilen.append(f"{vor}{d}  (nicht lesbar)")
        ordner[:] = [o for o in ordner if not GEHEIMER_ORDNER.search(o)]
        if len(zeilen) > 2000:
            zeilen.append("… (gekürzt)")
            break
    return kuerzen("\n".join(zeilen)) or "(leer)"


@werkzeug
def datei_lesen(pfad: str) -> str:
    """Textdatei lesen, z. B. 'appdata/filen-webdav/data/options.json'. Geheimnisse erscheinen als ***: in JSON nach
    Schlüsselnamen, in .env/.conf/.yaml-Zeilen (SCHLUESSEL=Wert), in Unraid-Vorlagen (Mask="true") sowie Tokens überall."""
    ziel = aufloesen(pfad)
    if not os.path.isfile(ziel):
        raise Fehler("Keine Datei")
    if os.path.getsize(ziel) > MAX_LESEN:
        raise Fehler(f"Datei größer als {MAX_LESEN // 1024} KB")
    with open(ziel, "rb") as f:
        text = f.read().decode("utf-8", "replace")
    if ziel.lower().endswith(".json"):
        try:
            return maskiere_text(json.dumps(maskiere_json(json.loads(text)), indent=2, ensure_ascii=False), "frei")
        except ValueError:
            pass
    return maskiere_text(text, "xml" if ziel.lower().endswith(".xml") else "text")


def _anfang(ziel):
    with open(ziel, "rb") as f:
        return f.read(2)


@werkzeug
def datei_schreiben(pfad: str, inhalt: str) -> str:
    """Textdatei in einem freigegebenen Ordner unter appdata schreiben (neu oder ersetzen). Vorher entsteht eine Kopie <datei>.<zeit>.bak.
    In JSON-Dateien wird *** durch den bisherigen geheimen Wert ersetzt. Ungültiges JSON wird abgelehnt."""
    ziel = aufloesen(pfad, schreiben=True)
    if os.path.isdir(ziel):
        raise Fehler("Pfad ist ein Ordner")
    if len(inhalt.encode()) > MAX_LESEN:
        raise Fehler(f"Inhalt größer als {MAX_LESEN // 1024} KB")
    vorhanden = os.path.isfile(ziel)
    # Skripte ohne passende Endung erkennt man an der ersten Zeile (#!)
    if NUR_LESBAR and (inhalt.startswith("#!") or (vorhanden and _anfang(ziel) == b"#!")):
        raise Fehler("Skripte (erste Zeile beginnt mit #!) sind nur lesbar: Die ändert der Besitzer am Server")
    if ziel.endswith(".json"):
        try:
            neu = json.loads(inhalt)
        except ValueError as e:
            raise Fehler(f"Ungültiges JSON: {e}") from e
        if vorhanden:
            with contextlib.suppress(ValueError):
                neu = masken_zurueck(neu, json.loads(_lesen(ziel)))
        inhalt = json.dumps(neu, indent=2, ensure_ascii=False) + "\n"
    elif MASKE in inhalt and vorhanden:
        raise Fehler("Inhalt enthält *** – nur in JSON-Dateien werden maskierte Werte übernommen")
    os.makedirs(os.path.dirname(ziel), exist_ok=True)
    sicherung = ""
    if vorhanden:
        sicherung = f"{ziel}.{dt.datetime.now():%Y%m%d-%H%M%S}.bak"
        shutil.copy2(ziel, sicherung)
        st = os.stat(ziel)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(ziel), prefix=".unraid-mcp-")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(inhalt)
    if vorhanden:
        os.chmod(tmp, st.st_mode & 0o7777)
        with contextlib.suppress(OSError):
            os.chown(tmp, st.st_uid, st.st_gid)
    else:
        os.chmod(tmp, 0o644)
    os.replace(tmp, ziel)
    return f"geschrieben: {pfad} ({len(inhalt.encode())} B)" + (f", Kopie: {os.path.basename(sicherung)}" if sicherung else "")


_AENDERN = threading.Lock()


@werkzeug
def datei_ersetzen(pfad: str, alt: str, neu: str) -> str:
    """Eine Stelle in einer Textdatei ersetzen, ohne die ganze Datei zu schicken. alt muss so, wie datei_lesen es zeigt,
    genau einmal vorkommen; hat inzwischen jemand anderes die Stelle geändert, passiert nichts. Für gemeinsam gepflegte
    Dateien besser als datei_schreiben, weil fremde Änderungen an anderen Stellen erhalten bleiben. Nicht für JSON."""
    ziel = aufloesen(pfad, schreiben=True)
    if ziel.lower().endswith(".json"):
        raise Fehler("JSON-Dateien bitte mit datei_schreiben ändern")
    if not os.path.isfile(ziel):
        raise Fehler("Keine Datei")
    if os.path.getsize(ziel) > MAX_LESEN:
        raise Fehler(f"Datei größer als {MAX_LESEN // 1024} KB")
    if not alt or MASKE in alt or MASKE in neu:
        raise Fehler("alt darf nicht leer sein, und *** ist weder in alt noch in neu erlaubt")
    with _AENDERN:
        with open(ziel, encoding="utf-8", newline="") as f:
            text = f.read()
        # Gesucht wird auch in der maskierten Fassung: Sonst ließe sich ein Geheimnis durch Probieren erraten.
        sichtbar = maskiere_text(text, "xml" if ziel.lower().endswith(".xml") else "text")
        if sichtbar.count(alt) != 1 or text.count(alt) != 1:
            raise Fehler("alt kommt nicht genau einmal vor – Datei neu lesen und eine eindeutige Stelle angeben")
        return datei_schreiben(pfad, text.replace(alt, neu))


# ---------- Jobradar (eigener Dienst im Heimnetz) ----------
# Die Werkzeuge rufen die REST-API des Jobradar-Containers auf. Adresse und Anmeldung bleiben im Server:
# Die Adresse ergibt sich aus dem veröffentlichten Port des Containers und dem Gateway des eigenen Netzes,
# Benutzer und Passwort stehen in der Env-Datei des Containers (nur intern gelesen, nie ausgegeben).
JOBRADAR_CONTAINER = os.environ.get("JOBRADAR_CONTAINER", "jobradar")
JOBRADAR_URL = os.environ.get("JOBRADAR_URL", "").rstrip("/")
JOBRADAR_ENV = os.environ.get("JOBRADAR_ENV", "/appdata/jobradar/jobradar.env")
STELLEN_MAX = 30
STELLEN_FELDER = {"title", "company", "location", "url", "source", "description", "salary_min", "salary_max",
                  "remote_type", "score", "published_at"}


def _gateway():
    with open("/proc/net/route") as f:
        for zeile in f.readlines()[1:]:
            teile = zeile.split()
            if len(teile) > 2 and teile[1] == "00000000":
                return socket.inet_ntoa(struct.pack("<L", int(teile[2], 16)))
    raise Fehler("Kein Gateway gefunden; JOBRADAR_URL setzen")


def _jobradar_basis():
    if JOBRADAR_URL:
        return JOBRADAR_URL
    ports = (container(JOBRADAR_CONTAINER).attrs.get("NetworkSettings", {}).get("Ports") or {}).get("8099/tcp") or []
    if not ports or not ports[0].get("HostPort"):
        raise Fehler("Jobradar veröffentlicht keinen Port; JOBRADAR_URL setzen")
    return f"http://{_gateway()}:{ports[0]['HostPort']}"


def _jobradar_anmeldung():
    werte = {}
    try:
        with open(JOBRADAR_ENV) as f:
            for zeile in f:
                k, sep, v = zeile.strip().partition("=")
                if sep and not k.startswith("#"):
                    werte[k.strip()] = v.strip().strip("\"'")
    except OSError:
        pass
    passwort = werte.get("JOBRADAR_WEB_PASSWORD", "")
    if not passwort:
        return None
    benutzer = werte.get("JOBRADAR_WEB_USER") or "jobradar"
    return "Basic " + base64.b64encode(f"{benutzer}:{passwort}".encode()).decode()


def jobradar_api(methode, pfad, daten=None, abfrage=None):
    url = _jobradar_basis() + pfad
    if abfrage:
        url += "?" + urllib.parse.urlencode({k: v for k, v in abfrage.items() if v not in (None, "")})
    kopf = {"Accept": "application/json"}
    anmeldung = _jobradar_anmeldung()
    if anmeldung:
        kopf["Authorization"] = anmeldung
    rumpf = None
    if daten is not None:
        rumpf = json.dumps(daten).encode()
        kopf["Content-Type"] = "application/json"
    anfrage = urllib.request.Request(url, data=rumpf, method=methode, headers=kopf)
    try:
        with urllib.request.urlopen(anfrage, timeout=30) as antwort:
            text = antwort.read().decode()
    except urllib.error.HTTPError as e:
        raise Fehler(f"Jobradar antwortet {e.code} auf {methode} {pfad}: {e.read().decode(errors='replace')[:500]}") from e
    except (urllib.error.URLError, OSError) as e:
        raise Fehler(f"Jobradar nicht erreichbar ({methode} {pfad}): {e}") from e
    return json.loads(text) if text else None


def _alle_stellen():
    stellen, offset = [], 0
    while True:
        seite = jobradar_api("GET", "/api/jobs", abfrage={"limit": 200, "offset": offset})
        stellen += seite["items"]
        offset += len(seite["items"])
        if not seite["items"] or offset >= seite["total"]:
            return stellen


def _schluessel(titel, firma):
    def norm(t):
        return re.sub(r"\s+", " ", re.sub(r"\((m|w|d|f|x|/|\s)+\)", "", (t or "").lower())).strip()
    return (norm(titel), norm(firma))


@werkzeug
def jobradar_lesen(bereich: str, status: str = "", suche: str = "") -> str:
    """Jobradar lesen. bereich: profil, regeln, quellen, stellen, laeufe oder uebersicht.
    Bei stellen alle bekannten Stellen (id, Titel, Arbeitgeber, Ort, URL, Quelle, Punkte, Status, Notiz, erstmals gesehen),
    optional gefiltert nach status (neu, merken, beworben, absage, verworfen …) und suche (Titel, Arbeitgeber, Ort)."""
    pfade = {"profil": "/api/profile", "regeln": "/api/rules", "quellen": "/api/sources", "laeufe": "/api/runs",
             "uebersicht": "/api/overview"}
    if bereich == "stellen":
        if status or suche:
            stellen, offset = [], 0
            while True:
                seite = jobradar_api("GET", "/api/jobs", abfrage={"limit": 200, "offset": offset, "status": status, "q": suche})
                stellen += seite["items"]
                offset += len(seite["items"])
                if not seite["items"] or offset >= seite["total"]:
                    break
        else:
            stellen = _alle_stellen()
        felder = ("id", "title", "company", "location", "url", "source", "score", "status", "notes", "first_seen_at")
        return kuerzen(json.dumps({"anzahl": len(stellen), "stellen": [{k: s.get(k) for k in felder} for s in stellen]},
                                  ensure_ascii=False))
    if bereich not in pfade:
        raise Fehler("bereich: profil, regeln, quellen, stellen, laeufe oder uebersicht")
    return kuerzen(json.dumps(jobradar_api("GET", pfade[bereich]), ensure_ascii=False, indent=1))


@werkzeug
def jobradar_stellen_anlegen(stellen: list[dict]) -> str:
    """Neue Stellen im Jobradar speichern (höchstens 30 je Aufruf). Felder je Stelle: title (Pflicht), company, location,
    url, source, description, salary_min, salary_max (Euro brutto pro Jahr), remote_type, score (0–100), published_at.
    Stellen mit bekannter URL oder gleichem Titel beim gleichen Arbeitgeber werden übersprungen (Dublette)."""
    if not isinstance(stellen, list) or not stellen:
        raise Fehler("stellen: Liste mit mindestens einer Stelle")
    if len(stellen) > STELLEN_MAX:
        raise Fehler(f"höchstens {STELLEN_MAX} Stellen je Aufruf")
    vorhanden = _alle_stellen()
    urls = {s["url"].strip() for s in vorhanden if s.get("url")}
    paare = {_schluessel(s.get("title"), s.get("company")) for s in vorhanden}
    angelegt, dubletten, fehler = [], [], []
    for stelle in stellen:
        fremd = set(stelle) - STELLEN_FELDER
        if fremd or not str(stelle.get("title", "")).strip():
            fehler.append(f"{stelle.get('title', '?')}: " + (f"unbekannte Felder {sorted(fremd)}" if fremd else "title fehlt"))
            continue
        url = (stelle.get("url") or "").strip()
        paar = _schluessel(stelle.get("title"), stelle.get("company"))
        if (url and url in urls) or paar in paare:
            dubletten.append(stelle["title"])
            continue
        try:
            neu = jobradar_api("POST", "/api/jobs", daten=stelle)
        except Fehler as e:
            fehler.append(f"{stelle['title']}: {e}")
            continue
        angelegt.append({"id": neu["id"], "title": neu["title"], "score": neu.get("score")})
        if url:
            urls.add(url)
        paare.add(paar)
    return json.dumps({"angelegt": angelegt, "dubletten": dubletten, "fehler": fehler}, ensure_ascii=False, indent=1)


@werkzeug
def jobradar_lauf_eintragen(status: str, gefunden: int = 0, neu: int = 0, hinweis: str = "") -> str:
    """Einen abgeschlossenen Suchlauf im Jobradar vermerken. status: success, partial oder failed;
    gefunden = Treffer vor dem Filtern, neu = gespeicherte Stellen, hinweis = kurzer Text (Quellen, Ausfälle)."""
    if status not in ("success", "partial", "failed"):
        raise Fehler("status: success, partial oder failed")
    lauf = jobradar_api("POST", "/api/runs", daten={})
    fertig = jobradar_api("POST", f"/api/runs/{lauf['id']}/finish", daten={
        "status": status, "jobs_found": max(0, gefunden), "jobs_new": max(0, neu), "error_summary": hinweis[:2000] or None})
    return json.dumps(fertig, ensure_ascii=False)


# Zugriffsprotokoll: eine Zeile pro Anfrage (Zeit, Status, Herkunft, Werkzeug, Ziel) auf stdout.
# Inhalte, Argumente außer den Zielangaben und Tokens werden nie protokolliert.
PROTOKOLL = os.environ.get("ZUGRIFFSPROTOKOLL", "1") != "0"
MAX_ANFRAGE = 8 * 1024 * 1024
_ZIEL_FELDER = ("name", "aktion", "pfad", "bereich")


def _protokoll(zeile):
    if PROTOKOLL:
        print(f"{dt.datetime.now().isoformat(timespec='seconds')} zugriff {zeile}", flush=True)


def _sauber(wert, grenze=80):
    """Für eine Protokollzeile: keine Steuerzeichen, keine Leerzeichen, gekürzt."""
    return re.sub(r"[\s\x00-\x1f\x7f]+", "_", str(wert))[:grenze]


def _herkunft(scope, kopf):
    ip = (scope.get("client") or ("?",))[0]
    teile = [f"von={_sauber(ip, 45)}"]
    if kopf.get(b"tailscale-funnel-request"):
        teile.append("funnel")
    if login := kopf.get(b"tailscale-user-login"):
        teile.append(f"tailnet={_sauber(login.decode(errors='replace'))}")
    return " ".join(teile)


def _beschreibe(roh):
    """Methoden und Werkzeuge einer JSON-RPC-Anfrage (auch Stapel) kurz zusammenfassen."""
    if not roh:
        return "-"
    try:
        daten = json.loads(roh)
    except (ValueError, RecursionError):
        return "ungueltiges-json"
    teile = []
    for nachricht in (daten if isinstance(daten, list) else [daten])[:20]:
        if not isinstance(nachricht, dict):
            continue
        methode = nachricht.get("method", "?")
        if methode != "tools/call":
            teile.append(f"methode={_sauber(methode, 40)}")
            continue
        params = nachricht.get("params") or {}
        args = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
        ziel = [f"{k}={_sauber(args[k])}" for k in _ZIEL_FELDER if k in args]
        teile.append(" ".join([f"werkzeug={_sauber(params.get('name', '?'), 40)}", *ziel]))
    return "; ".join(teile) or "-"


# Werkzeuge, die nichts verändern. Ein Zugang mit der Rolle „lesen“ erreicht nur diese; ein neues Werkzeug ist für ihn
# gesperrt, bis es hier steht.
NUR_LESEN = frozenset({
    "container_liste", "container_protokoll", "container_details", "container_statistik", "system_status",
    "ordner_inhalt", "datei_lesen", "jobradar_lesen",
})


def auffaellige_container():
    """Namen der Container, die laufen sollten, aber hängen: Gesundheitsprüfung gescheitert, Neustart-Schleife,
    angehalten oder tot. Gestoppte gehören nicht dazu, die können absichtlich aus sein."""
    aus = []
    for c in dk().containers.list(all=True):
        st = c.attrs.get("State", {})
        # Docker behält den letzten Gesundheitsstand auch nach dem Stoppen, deshalb zählt er nur bei laufenden.
        krank = st.get("Status") == "running" and (st.get("Health") or {}).get("Status") == "unhealthy"
        if krank or st.get("Status") in ("restarting", "paused", "dead"):
            aus.append(c.name)
    return sorted(aus)


_ZUSTAND = {"bis": 0.0, "namen": []}
_ZUSTAND_SPERRE = threading.Lock()


def zustand_seite():
    """Kleine HTML-Seite für Home Assistant (Integration „Scrape“). Docker wird höchstens alle 15 s gefragt."""
    with _ZUSTAND_SPERRE:
        if time.monotonic() >= _ZUSTAND["bis"]:
            _ZUSTAND.update(namen=auffaellige_container(), bis=time.monotonic() + 15)
        namen = list(_ZUSTAND["namen"])
    return (f'<!doctype html><html><body><p id="anzahl">{len(namen)}</p>'
            f'<p id="namen">{html.escape(", ".join(namen)) or "keine"}</p></body></html>').encode()


def aus_dem_heimnetz(scope, kopf):
    """Direkte Anfrage von einer privaten Adresse? Über Tailscale (Funnel, Serve) oder einen anderen Proxy
    weitergereichte Anfragen tragen immer eine dieser Kopfzeilen und zählen nicht dazu."""
    if any(k in (b"forwarded", b"x-forwarded-for", b"x-forwarded-host", b"x-real-ip") or k.startswith(b"tailscale-")
           for k in kopf):
        return False
    try:
        return ipaddress.ip_address((scope.get("client") or ("",))[0]).is_private
    except ValueError:
        return False


def zugaenge(env=None):
    """Alle Zugänge als Liste (Name, Token, darf schreiben). MCP_TOKEN ist der Hauptzugang und darf alles.
    MCP_TOKEN_<NAME> ist ein weiterer; er liest nur, außer MCP_ROLLE_<NAME> ist „schreiben“. Ein fehlerhafter weiterer
    Zugang gilt nicht und hält den Server nicht auf."""
    env = os.environ if env is None else env
    haupt = env.get("MCP_TOKEN", "")
    aus = [(_sauber(env.get("MCP_NAME", "").strip() or "haupt", 30), haupt, True)]
    for schluessel in sorted(env):
        if not (treffer := re.fullmatch(r"MCP_TOKEN_([A-Z0-9_]{1,30})", schluessel)):
            continue
        name, token = treffer[1].lower(), env[schluessel].strip()
        if not token:
            continue
        rolle = env.get(f"MCP_ROLLE_{treffer[1]}", "").strip().lower() or "lesen"
        if len(token) < MIN_TOKEN:
            print(f"Zugang „{name}“ gilt nicht: Token kürzer als {MIN_TOKEN} Zeichen", flush=True)
        elif any(token == t for _, t, _ in aus) or any(name == n for n, _, _ in aus):
            print(f"Zugang „{name}“ gilt nicht: Token oder Name ist schon vergeben", flush=True)
        elif rolle not in ("lesen", "schreiben"):
            print(f"Zugang „{name}“ gilt nicht: MCP_ROLLE_{treffer[1]} muss lesen oder schreiben sein", flush=True)
        else:
            aus.append((name, token, rolle == "schreiben"))
    return aus


def _eindeutig(paare):
    """Doppelte Schlüssel ablehnen: Sonst könnten Prüfung und Server verschiedene Werte lesen."""
    aus = dict(paare)
    if len(aus) != len(paare):
        raise ValueError("doppelter Schlüssel")
    return aus


def nur_lesend(koerper):
    """Prüft die Anfrage eines Zugangs, der nur lesen darf. Ergebnis: (Körper zum Weitergeben, None) oder
    (None, Antwort). Weiter geht genau das, was hier geprüft wurde, neu geschrieben."""
    if not koerper:
        return koerper, None
    try:
        daten = json.loads(koerper, object_pairs_hook=_eindeutig)
    except (ValueError, RecursionError):
        daten = None
    if not isinstance(daten, dict):
        return None, {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Ungültige Anfrage"}}
    if daten.get("method") == "tools/call":
        params = daten.get("params")
        name = params.get("name") if isinstance(params, dict) else None
        if not isinstance(name, str) or name not in NUR_LESEN:
            text = "Dieser Zugang darf nur lesen."
            return None, {"jsonrpc": "2.0", "id": daten.get("id"),
                          "result": {"isError": True, "content": [{"type": "text", "text": text}]}}
    return json.dumps(daten).encode(), None


def mit_token(app, liste=None):
    """ASGI-Hülle: jede HTTP-Anfrage braucht 'Authorization: Bearer <Token>' eines Zugangs (außer /gesund und
    /zustand, das nur direkt aus dem Heimnetz antwortet).
    Jede Anfrage – erlaubt oder abgewiesen – landet im Zugriffsprotokoll."""
    liste = zugaenge() if liste is None else liste

    def erkennen(auth):
        # Bytes vergleichen: compare_digest lehnt Text mit Umlauten u. Ä. mit einem Fehler ab
        if not auth.startswith(b"Bearer "):
            return None
        gefunden = None
        for name, token, schreiben in liste:      # immer alle vergleichen, damit die Dauer nichts verrät
            if hmac.compare_digest(auth[7:].strip(), token.encode()):
                gefunden = (name, schreiben)
        return gefunden

    async def antwort(send, status, text, typ=b"text/plain", extra=()):
        await send({"type": "http.response.start", "status": status,
                    "headers": [(b"content-type", typ), *extra]})
        await send({"type": "http.response.body", "body": text})

    async def huelle(scope, receive, send):
        if scope["type"] != "http":
            return await app(scope, receive, send)
        if scope.get("path") == "/gesund":
            return await antwort(send, 200, f"ok {VERSION}".encode())
        kopf = dict(scope.get("headers") or [])
        anfrage = f"{_sauber(scope.get('method'), 10)} {_sauber(scope.get('path'), 60)}"
        herkunft = _herkunft(scope, kopf)
        if scope.get("path") == "/zustand" and scope.get("method") == "GET" and aus_dem_heimnetz(scope, kopf):
            try:
                seite = await asyncio.to_thread(zustand_seite)
            except (docker.errors.DockerException, OSError):
                return await antwort(send, 503, b"docker nicht erreichbar")
            return await antwort(send, 200, seite, b"text/html; charset=utf-8")
        zugang = erkennen(kopf.get(b"authorization", b""))
        if zugang is None:
            _protokoll(f"401 {anfrage} {herkunft} abgewiesen")
            return await antwort(send, 401, b'{"error":"unauthorized"}', b"application/json",
                                 [(b"www-authenticate", b"Bearer")])
        herkunft = f"wer={zugang[0]} {herkunft}"

        # Anfragekörper einmal lesen (für das Protokoll) und unverändert weitergeben
        teile, groesse = [], 0
        while True:
            nachricht = await receive()
            if nachricht["type"] == "http.disconnect":
                return None
            teile.append(nachricht.get("body", b""))
            groesse += len(teile[-1])
            if groesse > MAX_ANFRAGE:
                _protokoll(f"413 {anfrage} {herkunft} zu-gross")
                return await antwort(send, 413, b"request too large")
            if not nachricht.get("more_body", False):
                break
        koerper = b"".join(teile)
        if not zugang[1]:
            weiter, absage = nur_lesend(koerper)
            if absage is not None:
                _protokoll(f"gesperrt {anfrage} {herkunft} {_beschreibe(koerper)} nur-lesen")
                return await antwort(send, 200 if "result" in absage else 400,
                                     json.dumps(absage, ensure_ascii=False).encode(), b"application/json")
            if weiter != koerper:
                koerper = weiter
                scope = {**scope, "headers": [(k, v) for k, v in scope["headers"] if k != b"content-length"]
                         + [(b"content-length", str(len(koerper)).encode())]}
        geliefert = False

        async def nochmal():
            nonlocal geliefert
            if not geliefert:
                geliefert = True
                return {"type": "http.request", "body": koerper, "more_body": False}
            return await receive()

        status = 0

        async def merken(nachricht):
            nonlocal status
            if nachricht["type"] == "http.response.start":
                status = nachricht["status"]
            await send(nachricht)

        beginn = time.monotonic()
        try:
            return await app(scope, nochmal, merken)
        finally:
            dauer = round((time.monotonic() - beginn) * 1000)
            _protokoll(f"{status or 'abbruch'} {anfrage} {herkunft} {_beschreibe(koerper)} ({dauer} ms)")
    return huelle


def main():
    if len(TOKEN) < MIN_TOKEN:
        raise SystemExit("MCP_TOKEN fehlt oder ist kürzer als 32 Zeichen (z. B. openssl rand -hex 32)")
    app = mcp.streamable_http_app(
        stateless_http=True,
        json_response=True,
        host="0.0.0.0",
        transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
    )
    liste = zugaenge()
    print("Zugänge: " + ", ".join(f"{n} ({'schreiben' if w else 'lesen'})" for n, _, w in liste), flush=True)
    print(f"Unraid MCP {VERSION} auf Port {PORT}, Pfad /mcp, Zugriffsprotokoll {'an' if PROTOKOLL else 'aus'}", flush=True)
    uvicorn.run(mit_token(app, liste), host="0.0.0.0", port=PORT, log_level="warning", proxy_headers=True, forwarded_allow_ips="*")


if __name__ == "__main__":
    main()
