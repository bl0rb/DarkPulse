# Technik: Datenbank, Schnittstellen, Datenschutz

## Migration

Beim Start ergänzt Lagebild fehlende Tabellen und Spalten selbst. Bestehende Tabellen werden weder umgebaut noch geleert. Vor dem Update trotzdem Datenbank und Schlüssel sichern, siehe [README](../README.md#start-mit-docker).

| Version | Neu |
| --- | --- |
| 2.1 | `dashboards`, `dashboard_prefs` |
| 2.2 | `profiles`, `days`, Spalten `watch.weight` und `watch.category` |
| 2.3 | `archive`, `archive_refs`, `rules`, `reported`, `alerts`, `deliveries` |
| 2.4 | `actors`, `risk_log` |
| 2.5 | `tasks`, `task_log` |
| 1.0.5 | `preferences` für persönliche Einstellungen. In `tasks` kommen die Felder `person` und `empfehlung` im gespeicherten JSON dazu, die Tabelle bleibt gleich |
| 1.0.7 | In `settings` kommen `marke` und `marke_logo` für die Personalisierung dazu, bei `ki` das Feld `prompts`. Die Tabellen bleiben gleich |
| 1.0.8 | `guidance` für Meldungen von NIST und BSI, in `meta` der Eintrag `nist_timelines` mit den Fristen je Verfahren |
| 1.0.9 | `tokens` für die Zugänge von KI-Programmen, in `settings` der Eintrag `mcp` mit beiden Freigaben |

**Persönliche Einstellungen:** Beim ersten Start mit dieser Tabelle bekommt jedes vorhandene Konto einen Eintrag ohne Arbeitsprofil und behält damit alles, was es kannte. Der Merker `preferences_since` in `meta` sorgt dafür, dass das nur einmal geschieht. Spätere Konten haben keinen Eintrag und beginnen mit dem Profil „Standard“. Die bisherige Wahl des Designs stand nur im Browser und wandert beim ersten Öffnen ins Konto.

Die Nummern 2.1 bis 2.5 stammen aus der früheren Zählung, alle Schritte sind in 1.0.5 enthalten. Eine ältere Fassung kann dieselbe Datenbank weiter öffnen, sie ignoriert die neuen Tabellen und Spalten. Eine Ausnahme sind Maßnahmen: Speichert eine Fassung vor 1.0.5 eine Maßnahme, gehen die Zuordnung zum Konto und die Handlungsempfehlung verloren, der Name bleibt stehen. Maßnahmen aus Hinweisen kann sie nicht speichern. Wer zurückwechselt, spielt deshalb besser die Sicherung von vor dem Update ein.

**Versionsnummern dürfen nur steigen.** App und Server bieten nur Neueres an, und der Release-Ablauf hält die höchste Nummer für die neueste.

**Wachstum:** Tageswerte, Archiv und beendete Risiken löscht Lagebild nach der eingestellten Aufbewahrung (Vorgabe 13 Monate, unter **Einstellungen → Datenquellen**). Hinweise bleiben 90 Tage, vom Risikoprofil die letzten 50 Fassungen. Maßnahmen bleiben, bis ein Verwalter sie löscht.

## Schnittstellen

Alle Aufrufe brauchen eine Sitzung, Änderungen zusätzlich eine passende `Origin`. „V“ heißt nur für Verwalter.

| Aufruf | Zweck |
| --- | --- |
| `GET /tafeln` | Eigene Dashboards, Vorlagen und Auswahllisten |
| `POST /tafeln/speichern`, `/tafeln/loeschen`, `/tafeln/wahl` | Dashboard speichern oder löschen, Standard und Wechsel festlegen |
| `GET /profil`, `POST /profil/speichern` (V) | Risikoprofil |
| `POST /watch` | Eintrag der Watchlist anlegen, mit `id` ändern. Kritikalität und Art bleiben dabei erhalten |
| `POST /watch/rate` | Kritikalität und Art eines Eintrags der Watchlist |
| `GET /risiken` | „Was betrifft uns wirklich?“ |
| `GET /data`, `GET /ransomware` | neu: `relevance=35`, `60` oder `80` und `sort=relevance` |
| `GET /radar?branche=A\|B&tage=30` | Branchenradar, 7, 30, 90 oder 365 Tage |
| `GET /empfehlungen` | Empfehlungen, Fristen je Verfahren und Meldungen von NIST und BSI |
| `GET /mcp/zugaenge`, `POST /mcp/anlegen`, `/mcp/loeschen`, `/mcp/einrichten` (V) | Zugänge für KI-Programme |
| `POST /mcp` | MCP-Endpunkt für KI-Programme, mit Zugangsschlüssel statt Sitzung, siehe unten |
| `GET /verlauf?tage=90&a=…&b=…` | Tageswerte, Risiken und Vergleich zweier Tage |
| `POST /archiv/dauer` (V) | Aufbewahrung |
| `GET /akteure`, `/akteure?id=…`, `POST /akteure/merken` | Angreifergruppen, beobachten und Schreibweisen zusammenlegen |
| `GET /abhaengigkeiten` | Abhängigkeit von Lieferanten |
| `GET /hinweise`, `POST /hinweise/erledigt` | Hinweise und Regeln lesen, bestätigen |
| `POST /regeln/speichern`, `/regeln/loeschen`, `/regeln/probe` (V) | Regeln, Probelauf ohne Versand |
| `POST /melden`, `/melden/test` (V) | Kanäle einrichten und testen |
| `GET /einstellungen` | Eigene Einstellungen, verfügbare Funktionen und Angaben zum Konto |
| `POST /einstellungen/speichern`, `/einstellungen/profil`, `/einstellungen/zuruecksetzen` | Nur geänderte Felder speichern, Arbeitsprofile anwenden und verwalten, einen Bereich zurücksetzen. Alles gilt nur für das angemeldete Konto |
| `GET /massnahmen` | Liste. Filter `status`, `prioritaet`, `frist`, `zustaendig` (`ich`, `niemand`, `k:Kennung`, `n:Name`), `herkunft`, `bezug`, `q`, dazu `sort`, `ab=1`, `anzahl`, `page`. `ansicht=board` liefert die Spalten des Boards, `id` eine Maßnahme mit Verlauf |
| `GET /massnahmen/bezuege` | Zu jeder Verknüpfung die vorhandenen Maßnahmen, für alle Quellen in einer Antwort |
| `POST /massnahmen/speichern` | Anlegen oder, mit `id` und `changed`, nur die mitgeschickten Felder ändern. Antwort 409, wenn sie inzwischen geändert wurde oder es zum selben Sachverhalt schon eine offene gibt (dann mit `vorhanden`, `doppelt: true` legt trotzdem an) |
| `POST /massnahmen/kommentar`, `/massnahmen/loeschen` (V) | Kommentieren, löschen |
| `GET /briefings?art=…` | Persönliche Briefings |
| `GET /bericht.pdf`, `/bericht.json` | Berichte: `art`, `tage`, `teile`, `lang=en` |
| `GET /tabelle.csv?art=…` | `massnahmen`, `risiken`, `lieferanten` oder `verlauf` |

## Seite und Einstellungen

- **Kein Aufblitzen:** Der Server trägt Design und Einstellungen des angemeldeten Kontos schon in die ausgelieferte Seite ein, die Einstellungen als reinen Datenblock (`<script type="application/json">`), den die Inhaltsrichtlinie nicht als Programm zulässt.
- **Kennung statt Adresse:** Die Oberfläche kennt Personen nur über eine abgeleitete Kennung, nie über die Objekt-ID von Microsoft. Zuweisbar sind alle aktiven Konten, sichtbar ist ihr Name.
- **Personenwechsel:** Gehört die ausgelieferte Seite einem anderen Konto als zuletzt, leert `theme.js` den Speicher des Browsers, bevor ein anderes Skript läuft.

## Benachrichtigungen

In einer Gruppe müssen alle Bedingungen zutreffen, eine zutreffende Gruppe genügt. Fehlt eine Angabe, trifft die Bedingung nicht zu. Beim Speichern gilt alles, was die Regel schon trifft, als bekannt.

- **Doppeltes:** Jeder Sachverhalt wird je Regel einmal gemeldet. Regeln zur Bedrohungsstufe melden erneut, wenn die Stufe zwischendurch unter der Schwelle lag.
- **Flut:** Höchstens zehn einzelne Hinweise je Regel und Durchlauf, der Rest als Sammelhinweis. Je Kanal geht alles Fällige in einer Nachricht hinaus, höchstens 20 Nachrichten je Stunde (einstellbar).
- **Ruhezeit:** Nachrichten warten bis zum Ende. Alarme dürfen sie auf Wunsch übergehen.
- **Eskalation:** Bleibt ein Hinweis unbestätigt, geht er nach der eingestellten Frist einmal an die Kanäle der zweiten Stufe. Die Frist läuft ab der ersten Nachricht, und die Ruhezeit gilt auch hier.
- **Entfallen:** Wird ein Kanal ausgeschaltet oder gelöscht, entfällt, was dort wartet, auch die nächste Tageszusammenfassung. Nach dem Einschalten kommt davon nichts nach, auch keine Eskalation, deren Frist inzwischen ablief. Eine geänderte Adresse lässt Wartendes stehen. Wer einen Hinweis bestätigt, beendet auch dessen wartende Nachrichten.
- **Fehler:** Drei Versuche im Abstand von zehn Minuten, danach steht der Fehler beim Hinweis. Lehnt der Mailserver nur einzelne Empfänger ab, gilt die Nachricht als „teilweise gesendet“, und es gibt keinen neuen Versuch.
- **Webhook:** JSON mit `source`, `sent`, `subject` und `alerts`. Mit Geheimnis trägt die Anfrage `X-Lagebild-Signature: sha256=…`, den HMAC-SHA-256 über den Inhalt.
- **Teams:** Adresse eines Workflows „Beim Empfang einer Teams-Webhookanforderung“. Gesendet wird eine Adaptive Card.
- **Mitteilungen auf dem Gerät:** nur solange Lagebild in einem Tab oder in der macOS-App geöffnet und jemand angemeldet ist. Einen Dienst im Hintergrund gibt es nicht. Welche wichtigen Meldungen schon bekannt sind, merkt sich der Browser anhand der Adressen ihrer Berichte, höchstens 300. Was älter als zwei Tage ist, meldet sich nicht mehr. Bei den übrigen Arten zählt der erste Stand nach dem Einschalten als bekannt, gemerkt werden höchstens 600 Einträge je Art. Für ausgeschaltete Arten fragt die Seite nichts ab.

## Zugang für KI-Programme (MCP)

`mcp_server.py` enthält Nachrichten, Werkzeuge und die Prüfung der Angaben, `app.py` die Zugänge und Antworten. Ein SDK ist nicht nötig.

- **Fassungen:** 2026-07-28, für ältere Programme auch 2025-11-25 und 2025-06-18 mit `initialize`. Jede Anfrage steht für sich, es gibt keine Sitzungen und keinen Datenstrom (`GET` ergibt 405).
- **Zugangsschlüssel:** `dp_` und 256 Bit Zufall, gespeichert ist nur der SHA-256-Wert in der Tabelle `tokens`. Er gilt 30, 90 oder 365 Tage und nur, solange das Konto in Lagebild aktiv ist. Bei Konten von Microsoft darf die letzte Anmeldung höchstens sieben Tage her sein (`MCP_SEEN`), denn eine Sperre in Entra zeigt sich erst dort. Ein neues Passwort des Admin-Kontos löscht dessen Zugänge.
- **Trennung:** Der Schlüssel öffnet nur `/mcp`, und `/mcp` nimmt keine Sitzung des Browsers an. Eine fremde `Origin` wird abgewiesen.
- **Felder:** Jedes Werkzeug nennt seine Felder ausdrücklich. Die Abfragen der Oberfläche tragen Treffer der Watchlist, Systeme und wichtige Namen an öffentlichen Meldungen, ein neues Feld dort geht hier nie von selbst hinaus. `test_mcp.py` prüft das mit erfundenen Namen.
- **Grenzen:** 64 KB je Anfrage, 120 Anfragen je Minute und Zugang, 20 Zugänge je Person.
- **Neues Werkzeug:** Eintrag in `catalogue` in `mcp_server.py`, Antwort in `MCP_TOOLS` in `app.py`. Liefert es Eigenes, gehört `own=True` dazu.

## macOS-App

| Teil | Aufgabe |
| --- | --- |
| `macos/DarkPulse.swift` | Fenster (WebKit), Menüs, Symbol in der Menüleiste, Mitteilungen, Sichern und Herunterladen |
| `macos/Update.swift`, `macos/signieren.swift` | Suche nach Updates, Prüfung und Austausch; Signatur im Release-Ablauf |
| `macos/icon.swift` | erzeugt `DarkPulse.icns` aus `icons/darkpulse.svg` |
| `macos/start.py` | legt Datenordner und Port fest und startet `app.py` |
| `macos/bauen.sh` | baut App und DMG für Apple-Chips und Intel, mit den Programmdateien aus `.dockerignore` |
| `macos/pruefen.sh` | prüft ein fertiges DMG: Signatur, Start, Antwort, Sicherung, Ende |

- **Server und Fenster** sind zwei Prozesse. Der Server hängt an der Standardeingabe und endet mit der App, auch wenn sie abstürzt. Endet der Server von selbst, zeigt die App den Grund und bietet einen Neustart an.
- **Python 3.15 und SQLCipher** kommen fertig aus dem Netz, beide mit fester Prüfsumme. `curl` ist das von macOS. Bei einer neuen Python-Version stehen Version, Stand und beide Prüfsummen oben in `bauen.sh`.
- **Seite und App:** Die Seite meldet Stufen, offene Hinweise, Abruf und ob das Design hell ist über `tellApp` in `app.js`. Die App nimmt das nur von ihrer eigenen Adresse an. Fremde Links öffnet sie im Browser. Mit dem Namen des Designs holt sie sich beim Server das passend gefärbte Symbol für das Dock.
- **Zugang ohne Anmeldung:** Die App erzeugt bei jedem Start des Servers einen Schlüssel und übergibt ihn in der Umgebung. Fenster und **Im Browser öffnen** rufen damit `/login/app` auf, mit Zeit, Zufallswert und HMAC. Jeder Beleg gilt eine Minute und einmal. Alle anderen Wege zur Anmeldung sind in der App gesperrt, ohne Zugang antwortet die Seite mit 401.
- **Update:** Die App lädt DMG und Signatur (Ed25519) vom Release auf GitHub. Vertraut wird allein der Signatur, der öffentliche Schlüssel steht als `UpdateKey` in der `Info.plist`. Danach prüft sie Kennung, Version (nur neuere), verlangtes macOS, die Signatur des Pakets und ob das neue Python startet. Erst dann sichert sie die Datenbank, beendet den Server und ersetzt sich in einem Schritt. Scheitert etwas, bleibt die alte Fassung.
- **Grenzen:** Proxy-Einstellungen des Systems übernimmt `curl` nicht.

## Helm-Chart

`charts/darkpulse` startet genau einen Pod mit denselben Einschränkungen wie `compose.yaml`: ohne Root-Rechte, mit schreibgeschütztem Dateisystem, ohne zusätzliche Rechte und ohne Zugang zur Kubernetes-Schnittstelle. Freigegeben sind `localhost:64411`, `127.0.0.1:64411` und der Name des Ingress. Beide Volumes tragen `helm.sh/resource-policy: keep`.

## Grenzen für Abrufe und Verbindungen

| Grenze | Wert |
| --- | --- |
| RSS-Feed, Übersichtsseite oder einzelner Hinweis, entpackt | 10 MB |
| NVD, CVE List, EPSS, Microsoft, KEV, GitHub, Have I Been Pwned, Ransomware-Quellen und TED, entpackt | 100 MB, davon höchstens 75 MB übertragen |
| Einzelne Hinweise je Quelle und Abruf | 260 Stück und zehn Minuten. Der Rest bleibt offen, wird bei der Quelle genannt und kommt beim nächsten Abruf zuerst |
| Gleichzeitige Verbindungen zum Webserver | 128, weitere erhalten sofort die Antwort 503 |
| Anfragezeile und Kopfzeilen einer Anfrage | zusammen 30 Sekunden |

## Datenschutz

| Angabe | An die KI für Zusammenfassungen | Nach außen über Kanäle |
| --- | --- | --- |
| Öffentliche Meldungen und Zählwerte | ja, wenn KI eingeschaltet | – |
| Watchlist | nur mit Freigabe | nur mit „Einzelheiten mitsenden“ |
| Risikoprofil, wichtige Namen, Organisation, Lieferanten, Maßnahmen, Tenable | nur an ein Modell im eigenen Netz und nur mit Freigabe für das Morgenbriefing | nur Titel aus Hinweisen und nur mit „Einzelheiten mitsenden“ |

- KI-Programme, die über MCP lesen, schicken das Gelesene an ihren Anbieter. Öffentliche Meldungen bekommen sie nach dem Einschalten durch einen Verwalter, Watchlist, Lieferanten, Maßnahmen und eigene Risiken (mit Systemnamen, IP-Adressen, dem Namen der Organisation, wichtigen Namen und Schlüsselwörtern) erst nach einer zweiten Freigabe und nur mit einem eigens dafür angelegten Zugang.
- „Im eigenen Netz“ heißt: private Adresse, `localhost` oder ein Name ohne öffentliche Endung. Geprüft wird beim Speichern und noch einmal unmittelbar vor dem Senden.
- Persönliche Briefings, Berichte und Tabellen enthalten Vertrauliches. Heruntergeladene Dateien sind nicht verschlüsselt.
- Zugangsdaten stehen in der verschlüsselten Datenbank. Die Oberfläche erfährt nur, ob sie gespeichert sind.

## Bekannte Grenzen

- **Historie:** Vor dem Update liegt keine vor. 90 und 365 Tage füllen sich mit der Zeit.
- **Überschriften:** Branche, Land, Angriffsart und Namen stammen aus Überschriften und Firmennamen. Was dort nicht steht, fehlt.
- **Wichtige Namen:** Lagebild sucht nicht eigens nach ihnen im Netz. Eine solche Abfrage würde verraten, wer euch wichtig ist.
- **Angreifergruppen:** Angriffstechniken (etwa nach MITRE ATT&CK) nennen die angebundenen Quellen nicht. Aliasnamen lassen sich nur von Hand zuordnen.
- **Datenpannen:** Lagebild meldet, wenn ein wichtiger Name im Katalog von Have I Been Pwned steht. Es prüft keine einzelnen Mailadressen.
- **E-Mail und Teams** sind nur mit nachgestellten Gegenstellen geprüft. Der Testknopf unter **Einstellungen → Integrationen** zeigt, ob es bei euch klappt.
- **Regulatorik:** Die Vorlagen zu DORA, NIS2 und ISO 27001 sind Arbeitshilfen und belegen keine Konformität.
