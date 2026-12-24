# Unraid MCP

MCP-Server (Model Context Protocol) für den Fernzugriff auf einen Unraid-Server – gedacht als
eigener Connector in Claude. Läuft als Docker-Container auf Unraid.

| Werkzeug | Zweck |
|---|---|
| `container_liste` | alle Container mit Zustand, Image, Ports, Neustarts |
| `container_protokoll` | Protokoll eines Containers, mit Suche und Zeitfenster |
| `container_details` | Image, Umgebungsvariablen (Werte maskiert, außer unkritischen Namen, Zahlen und Schaltern), Pfade, Ports |
| `container_aktion` | `start`, `stop`, `restart` |
| `container_statistik` | CPU und RAM der laufenden Container |
| `system_status` | Laufzeit, Last, RAM, Docker-Übersicht, Platz |
| `ordner_inhalt` | Dateien unter `appdata` bzw. `vorlagen` |
| `datei_lesen` / `datei_schreiben` | Textdateien unter `appdata` (schreiben nur in freigegebenen Ordnern) und `vorlagen` (nur lesen) |
| `datei_ersetzen` | eine Stelle in einer Textdatei ändern; fremde Änderungen an anderen Stellen bleiben erhalten |
| `jobradar_lesen` | Profil, Regeln, Quellen, Stellen, Suchläufe oder Übersicht eines [Jobradar](https://github.com/uekala/jobradar)-Containers |
| `jobradar_stellen_anlegen` | bis zu 30 neue Stellen speichern; bekannte URL oder gleicher Titel beim gleichen Arbeitgeber gilt als Dublette |
| `jobradar_lauf_eintragen` | abgeschlossenen Suchlauf mit Treffern, neuen Stellen und Hinweis vermerken |

Keine freie Shell. Pfade beginnen mit der Wurzel: `appdata/filen-webdav/data/options.json`.

## Schutzschichten

| Schicht | Wirkung |
|---|---|
| Bearer-Token | ohne `Authorization: Bearer <MCP_TOKEN>` antwortet der Server mit 401 (offen sind nur `/gesund` und, allein für direkte Anfragen aus dem Heimnetz, `/zustand` mit den Namen hängender Container) |
| Rollen | weitere Zugänge mit eigenem Token lesen nur, solange sie nicht ausdrücklich schreiben dürfen (siehe *Mehrere Zugänge*) |
| Socket-Proxy | der MCP-Server sieht den Docker-Socket nicht selbst; der Proxy erlaubt nur Container ansehen, Protokolle, Statistik, starten, stoppen, neu starten – kein Anlegen, kein `kill`, kein `exec`, keine Images oder Volumes (eigene `deploy/haproxy.cfg.template`, siehe unten) |
| Schreib-Freigabe | schreiben nur in den Ordnern aus `SCHREIBEN_ERLAUBT` (Standard: `filen-webdav`) |
| Skripte und Programme nur lesbar | `*.sh`, Compose-Dateien, `Dockerfile*`, `*.mjs`, `*.cjs`, `*.js`, `*.py`, `package.json` und Dateien, die mit `#!` beginnen, lassen sich auch in freigegebenen Ordnern weder ändern noch anlegen (`NUR_LESBAR`): Skripte führt auf dem Server meist root aus, der Rest wird beim nächsten Bau zu einem Dienst |
| Sperre | Ordner aus `GESPERRT` (Standard: `kassensturz,stichtag`) sind weder lesbar noch sichtbar |
| Zugangsdaten-Dateien | `rclone.conf`, `*.env`, `*.key`, `*.pem`, `secrets*`, Passwort- und Token-Dateien u. Ä. samt Sicherungskopien sowie alles in Ordnern wie `secrets/`, `.ssh/` oder `.tailscale_state/` ist nie lesbar oder schreibbar (Vorlagen wie `.env.example` schon) |
| Maskierung | Passwörter, Tokens und Schlüssel erscheinen als `***`: in `container_details`, in JSON-Dateien (nach Schlüsselnamen), in `.env`-, `.conf`- und `.yaml`-Zeilen (`SCHLUESSEL=Wert`), in Unraid-Vorlagen (`Mask="true"` oder geheimer Name) und – als JWT oder `Bearer …` – überall, auch in Protokollen. Beim Zurückschreiben von JSON bleibt der alte Wert; andere Dateien mit `***` werden nicht geschrieben |
| Kopie | vor jedem Schreiben entsteht `<datei>.<JJJJMMTT-hhmmss>.bak` |
| Zugriffsprotokoll | jede Anfrage an `/mcp` – auch abgewiesene – ergibt eine Zeile in `docker logs unraid-mcp`: Zeit, Status, Zugang (`wer=…`), Herkunft, Werkzeug und Ziel (`name`, `aktion`, `pfad`, `bereich`), nie Inhalte oder Tokens. Suchen z. B. mit `docker logs unraid-mcp 2>&1 \| grep 'zugriff 401'` |

Der Token bleibt trotzdem der Schlüssel zu allen Containern: nur in Unraid und im Connector hinterlegen, bei Verdacht
neu erzeugen.

## Einrichten auf Unraid

Mit dem Plugin **Docker Compose Manager** (Community Apps):

1. Im Unraid-Terminal:

   ```bash
   mkdir -p /mnt/user/appdata/unraid-mcp && cd /mnt/user/appdata/unraid-mcp
   wget -q https://raw.githubusercontent.com/uekala/unraid-mcp/main/deploy/docker-compose.yml
   wget -q https://raw.githubusercontent.com/uekala/unraid-mcp/main/deploy/haproxy.cfg.template
   echo "MCP_TOKEN=$(openssl rand -hex 32)" > .env && chmod 600 .env
   cat .env      # Token für den Connector notieren
   ```

2. *Docker → Compose → Add New Stack*, Name `unraid-mcp`, als Ordner `/mnt/user/appdata/unraid-mcp` wählen
   (oder im Terminal `docker compose up -d` in diesem Ordner).
3. Prüfen: `curl http://localhost:8765/gesund` → `ok` und die Version

Weitere Ordner zum Schreiben freigeben: `SCHREIBEN_ERLAUBT` in der Compose-Datei ergänzen (kommagetrennt, z. B.
`filen-webdav,ladecockpit`) und den Stack neu starten.

### Warum eine eigene Proxy-Vorlage

`tecnativa/docker-socket-proxy` prüft `POST` vor allen Freigaben: Mit `POST=0` scheitern auch `start`, `stop` und
`restart` mit 403, obwohl `ALLOW_START`, `ALLOW_STOP` und `ALLOW_RESTARTS` gesetzt sind. Mit `POST=1` wäre dagegen
zusammen mit `CONTAINERS=1` auch `containers/create` offen – damit ließe sich ein Container mit Zugriff auf den Host
anlegen. In `deploy/haproxy.cfg.template` ist `POST` deshalb nur auf `/containers/<name>/start`, `/stop` und
`/restart` erlaubt. `kill`, `create`, `exec`, `update` und `DELETE` bleiben gesperrt.

Auch beim Lesen ist die Vorlage enger als das Original: Dort öffnet `CONTAINERS=1` alles unter `/containers`, auch
`archive` und `export` und damit jede Datei in jedem Container. Hier sind es nur `/containers/json` sowie `json`, `logs`
und `stats` je Container. Die Einstellungen (`json`) enthalten weiterhin die Umgebungsvariablen; `container_details`
maskiert sie.

Ohne Compose (Container über eine Unraid-Vorlage): Datei nach `/mnt/user/appdata/unraid-mcp/haproxy.cfg.template` legen
und im Proxy-Container als Pfad einbinden – Container-Pfad `/usr/local/etc/haproxy/haproxy.cfg.template`, nur lesen.

## Von außen erreichbar machen (Tailscale Funnel)

Claude verbindet sich aus der Cloud, der Server braucht also eine öffentliche HTTPS-Adresse. Mit dem
Tailscale-Plugin auf Unraid:

```bash
tailscale funnel --bg 8765
tailscale funnel status      # zeigt https://<host>.<tailnet>.ts.net
```

Funnel muss in den Tailscale-Zugriffsregeln (`nodeAttrs`, Attribut `funnel`) für diesen Rechner erlaubt sein.

## Als Connector in Claude

*Einstellungen → Connectors → Eigenen Connector hinzufügen*

| Feld | Wert |
|---|---|
| URL | `https://<host>.<tailnet>.ts.net/mcp` |
| Request header | `Authorization` = `Bearer <Token>` |

## Mehrere Zugänge

Jedes Programm bekommt besser sein eigenes Token: Dann steht im Protokoll, wer etwas getan hat, und ein Zugang lässt
sich einzeln sperren. Für einen Zugang `notebook` im Container eintragen:

| Variable | Wert |
|---|---|
| `MCP_TOKEN_NOTEBOOK` | eigenes Token, zum Beispiel aus `openssl rand -hex 32` |
| `MCP_ROLLE_NOTEBOOK` | `lesen` (Standard) oder `schreiben` |

`schreiben` erlaubt dasselbe wie `MCP_TOKEN`, in denselben freigegebenen und gesperrten Ordnern. Beim Start nennt das
Protokoll alle Zugänge mit ihrer Rolle. Zum Sperren die Variable löschen.

## Jobradar

Die Jobradar-Werkzeuge sprechen die REST-API eines Jobradar-Containers auf demselben Server an. Ohne weitere
Einstellung findet der Server ihn selbst: Container `jobradar`, sein veröffentlichter Port für `8099/tcp`, erreicht
über das Gateway des eigenen Docker-Netzes. Benutzer und Passwort liest er aus der Env-Datei des Containers
(`/appdata/jobradar/jobradar.env`, `JOBRADAR_WEB_USER` und `JOBRADAR_WEB_PASSWORD`). Sie werden nur intern für die
Anmeldung benutzt und nie ausgegeben. Wer den MCP-Token hat, kann damit Stellen lesen und anlegen, aber keine
löschen und keine Einstellungen ändern.

## Umgebungsvariablen

| Variable | Bedeutung | Standard |
|---|---|---|
| `MCP_TOKEN` | Bearer-Token, mindestens 32 Zeichen | – (Pflicht) |
| `MCP_NAME` | Name des Hauptzugangs im Protokoll | `haupt` |
| `MCP_TOKEN_<NAME>` | Token eines weiteren Zugangs, mindestens 32 Zeichen | – |
| `MCP_ROLLE_<NAME>` | `lesen` oder `schreiben` | `lesen` |
| `PORT` | Port im Container | `8765` |
| `DOCKER_HOST` | Adresse des Socket-Proxys | `tcp://unraid-mcp-docker:2375` (Compose) |
| `SCHREIBEN_ERLAUBT` | Ordner unter appdata, die geändert werden dürfen | `filen-webdav` |
| `GESPERRT` | Ordner unter appdata, die nicht erreichbar sind | `kassensturz,stichtag` |
| `NUR_LESBAR` | Dateinamen (Muster, kommagetrennt), die nie geändert oder angelegt werden; leer schaltet die Sperre ab | `*.sh,docker-compose*.y*ml,compose*.y*ml,Dockerfile*,.dockerignore,*.mjs,*.cjs,*.js,*.py,package.json,package-lock.json` |
| `MAX_DATEI_KB` | größte Datei zum Lesen/Schreiben | `1024` |
| `ZUGRIFFSPROTOKOLL` | `0` schaltet das Zugriffsprotokoll ab | `1` |
| `ENV_KLARTEXT` | weitere Namen von Umgebungsvariablen, deren Werte `container_details` im Klartext zeigt (kommagetrennt) | – (immer: `TZ`, `PATH`, `LANG`, `LC_ALL`, `HOME`, `HOSTNAME`, `NODE_ENV`, `NODE_VERSION`, `YARN_VERSION`, `PYTHON_VERSION`) |
| `APPDATA_PFAD` / `VORLAGEN_PFAD` | Einhängepunkte im Container | `/appdata` / `/vorlagen` |
| `JOBRADAR_CONTAINER` | Name des Jobradar-Containers | `jobradar` |
| `JOBRADAR_URL` | feste Adresse statt der automatischen, z. B. `http://192.168.1.10:8096` | leer |
| `JOBRADAR_ENV` | Env-Datei mit der Anmeldung | `/appdata/jobradar/jobradar.env` |
