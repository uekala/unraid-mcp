# Änderungen

## 0.7.4

- Nur lesbar sind jetzt auch `Dockerfile*`, `.dockerignore`, `*.mjs`, `*.cjs`, `*.js`, `*.py`, `package.json`,
  `package-lock.json` und jede Datei, deren erste Zeile mit `#!` beginnt. Sie werden beim nächsten Bau oder Start zu
  einem laufenden Dienst. `NUR_LESBAR` ersetzt die Liste, leer schaltet auch die Prüfung auf `#!` ab.

## 0.7.3

- Skripte (`*.sh`) und Compose-Dateien sind auch in freigegebenen Ordnern nur noch lesbar. Auf dem Server führt sie meist
  root aus; wer sie ändern kann, hätte damit Zugriff auf den ganzen Server. Andere Muster setzt `NUR_LESBAR`, leer
  schaltet die Sperre ab.

## 0.7.2

- `/zustand`: Ein gestoppter Container zählt nicht mehr als hängend, auch wenn seine letzte Gesundheitsprüfung vor dem
  Stoppen gescheitert war.

## 0.7.1

- Socket-Proxy (`deploy/haproxy.cfg.template`): Lesen ist auf Liste, Einstellungen, Protokoll und Statistik der Container
  begrenzt. Bisher waren mit `CONTAINERS=1` auch `archive` und `export` offen, also alle Dateien aus jedem Container
  (CVE-2026-78122), ebenso `attach` und `top`. Pfade mit `..` lehnt der Proxy ab. Die Werkzeuge brauchen davon nichts.
  **Zum Übernehmen** die neue Vorlage neben die Compose-Datei legen und `unraid-mcp-docker` neu starten.
- Neues Basis-Image mit Python 3.14.11 und aktuellen Debian-Paketen: schließt bekannte Lücken in OpenSSL, glibc und
  weiteren Systembibliotheken. An den Funktionen ändert sich nichts.

## 0.7.0

- Neue Seite `/zustand` für Home Assistant: Anzahl und Namen der Container, die hängen (Gesundheitsprüfung gescheitert,
  Neustart-Schleife, angehalten). Sie braucht kein Token, antwortet aber nur auf direkte Anfragen aus dem Heimnetz;
  über Tailscale Funnel oder einen Proxy bleibt es bei 401.

## 0.6.0

- Mehrere Zugänge mit eigenem Token: `MCP_TOKEN_<NAME>` legt einen weiteren an, `MCP_ROLLE_<NAME>` bestimmt, ob er
  `lesen` (Standard) oder `schreiben` darf. Wer nur liest, erreicht kein Werkzeug, das etwas verändert. `MCP_TOKEN` gilt
  weiter und darf alles; ohne neue Variablen ändert sich nichts.
- Das Zugriffsprotokoll nennt den Zugang (`wer=<name>`), gesperrte Aufrufe stehen dort als `gesperrt`. `MCP_NAME` gibt
  dem Hauptzugang einen Namen.
- Neues Werkzeug `datei_ersetzen`: ändert eine Stelle in einer Textdatei. Pflegen mehrere dieselbe Datei, überschreiben
  sie sich nicht mehr gegenseitig.

## 0.5.1

- Mehr Dateien mit Zugangsdaten sind gesperrt: alles in Ordnern wie `secrets/`, `.ssh/` und `.tailscale_state/` (auf jeder
  Ebene), alle `*.env`, Passwort-, Token- und Anmeldedateien sowie Sicherungskopien davon (`.bak`, `.old` …). Bisher
  zählte nur der Name der Datei selbst; der Inhalt solcher Ordner war lesbar. Vorlagen wie `.env.example` bleiben lesbar.
- `ordner_inhalt` zeigt solche Ordner, aber nicht mehr, was darin liegt.
- Ein Token mit Sonderzeichen ergibt 401 statt eines Serverfehlers.
- Tests für Pfadsperren, Maskierung, Containersteuerung und Token-Prüfung, sie laufen bei jedem Push.

## 0.5.0

- `container_details` maskiert die Werte von Umgebungsvariablen jetzt grundsätzlich. Im Klartext erscheinen nur
  unkritische Namen (`TZ`, `PATH`, `LANG` und ähnliche, erweiterbar über `ENV_KLARTEXT`) sowie reine Zahlen und
  Schalterwerte. Vorher entschied allein der Name (`token`, `secret`, `key` …); ein geheimer Wert in einer
  unauffällig benannten Variable erschien deshalb im Klartext.

## 0.4.0

- Zugriffsprotokoll: Jede Anfrage an `/mcp` ergibt eine Zeile auf stdout (`docker logs unraid-mcp`), auch abgewiesene.
  Sie enthält Zeit, HTTP-Status, Herkunft (Adresse, `funnel` bei Tailscale-Funnel-Anfragen, Tailnet-Login falls
  vorhanden), das aufgerufene Werkzeug und dessen Ziel (`name`, `aktion`, `pfad`, `bereich`) sowie die Dauer.
  Dateiinhalte, übrige Argumente und Tokens werden nie protokolliert. Abschalten mit `ZUGRIFFSPROTOKOLL=0`.
- Anfragen über 8 MB werden mit 413 abgewiesen.

## 0.3.0

- Neue Werkzeuge für Jobradar: `jobradar_lesen`, `jobradar_stellen_anlegen` (mit Dublettenprüfung) und
  `jobradar_lauf_eintragen`. Adresse und Anmeldung ermittelt der Server selbst; das Passwort verlässt ihn nie.

## 0.2.2

- `container_aktion` funktioniert: Der Socket-Proxy bekommt eine eigene Vorlage (`deploy/haproxy.cfg.template`), die `POST`
  nur für `start`, `stop` und `restart` zulässt. Vorher lehnte der Proxy mit `POST=0` jede Aktion mit 403 ab; `POST=1`
  hätte auch das Anlegen von Containern erlaubt.

## 0.2.1

- Geheimnisse werden jetzt auch außerhalb von JSON maskiert: in `.env`-, `.conf`- und `.yaml`-Zeilen (z. B.
  `ladecockpit.env`), in Unraid-Vorlagen (Werte mit `Mask="true"` oder geheimem Namen) sowie Tokens (JWT, `Bearer …`)
  in allen Dateien, Protokollen und Container-Einstellungen. Vorher waren diese Werte über `datei_lesen` lesbar.

## 0.2.0

- Docker nur noch über einen vorgeschalteten Socket-Proxy (`deploy/docker-compose.yml`): ansehen, Protokolle,
  Statistik, starten, stoppen, neu starten – kein Anlegen, kein `exec`.
- Schreiben nur in den Ordnern aus `SCHREIBEN_ERLAUBT` (Standard `filen-webdav`).
- `GESPERRT` (Standard `kassensturz,stichtag`): Ordner weder lesbar noch sichtbar.
- Dateien mit Zugangsdaten (`rclone.conf`, `.env`, Schlüssel) sind gesperrt.
- `ordner_inhalt` zeigt Pfade relativ statt eingerückt.

## 0.1.0

- Erste Fassung: Container, Protokolle, Appdata per MCP, Bearer-Token.
