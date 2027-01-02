# Entwicklungsplan: Personalisierte Cyber Threat Intelligence

Arbeitsstand und Architekturentscheidungen für die Versionen 2.1 bis 2.6. Diese Datei wird nach jedem Schritt fortgeschrieben, damit die Arbeit jederzeit nahtlos weitergehen kann.

Die Meilensteine hießen im Auftrag 3.0 bis 3.5. Sie erscheinen als 2er-Versionen, Reihenfolge und Inhalt bleiben gleich. 2.0.0 und 2.0.1 sind schon veröffentlicht, deshalb beginnt die Zählung bei 2.1.

> Die Nummern 2.0 bis 2.6 stammen aus der früheren Zählung. Seit dem 31.12.2026 beginnt sie wieder bei 1.0, die erste Fassung danach ist 1.0.5.

| Auftrag | Version | Inhalt | Stand |
| --- | --- | --- | --- |
| 3.0 | 2.1 | Widget-System, Raster, Dashboard-Verwaltung, Katalog, Vorlagen | fertig |
| 3.1 | 2.2 | Risikoprofil, Gewichtungen, globale und eigene Bedrohungsstufe | fertig |
| 3.2 | 2.3 | Relevanzscore, Branchenradar, „Was betrifft uns wirklich?“, Benachrichtigungen | fertig |
| 3.3 | 2.4 | Threat-Actor-Profile, historische Entwicklung, erweiterte Lieferketten | fertig |
| 3.4 | 2.5 | Maßnahmen, persönliche Briefings, erweiterte Berichte | fertig |
| 3.5 | 2.6 | Performance, Bedienung, Qualitätssicherung, Dokumentation | fertig |

## Ausgangslage

- **Server:** `app.py` mit Pythons eingebautem HTTP-Server, Regeln in eigenen Modulen ohne Datenbank und Netz (`analysis.py`, `wichtig.py`, `eigene.py`, `ketten.py`). Einziges Paket ist `sqlcipher3`.
- **Oberfläche:** eine Seite mit reinem JavaScript (`app.js`), Texte auf Deutsch, Übersetzung beim Anzeigen über `englisch.js`. Die Inhaltsrichtlinie erlaubt nur eigene Skripte.
- **Daten:** verschlüsselte SQLite-Datei. Meldungen, CVEs und Vorfälle bleiben 30 Tage, `prune` löscht den Rest.
- **Bewertung:** weltweite Stufe in `analysis.threat`, eigene Betroffenheit in `analysis.exposure`, Wichtigkeit in `wichtig.rate`.
- **Zugang:** ohne Konto ist nichts zu sehen. Es gibt das lokale Admin-Konto und auf Wunsch Microsoft Entra ID mit Verwaltern und Mitgliedern.
- **Tests vor Beginn:** 285 Tests, alle bestanden (Python 3.9, 30.12.2026).

## Entscheidungen

1. **Keine neuen Pakete.** Raster, Ziehen und Größenänderung entstehen mit Pointer-Events und CSS-Grid.
2. **„Ohne Anmeldung“ heißt ohne Microsoft-Anmeldung.** Der Zugangsschutz bleibt. Im Einzelplatzbetrieb gehören die Dashboards dem Admin-Konto und liegen in der lokalen Datenbank.
3. **Dashboards sind persönlich, das Risikoprofil ist gemeinsam.** Dashboards hängen an der Kontokennung. Das Profil beschreibt die Organisation, sonst hätte jede Person eine andere Bedrohungsstufe und eine andere Historie. Ändern dürfen es Verwalter, lesen alle.
4. **Die weltweite Stufe bleibt unverändert.** `analysis.threat` wird nicht angefasst, die eigene Stufe entsteht daneben.
5. **Historie beginnt mit dem Update.** Ein Archiv hält Vorfälle und Tageswerte über die 30 Tage hinaus. Auswertungen nennen immer den Zeitraum, für den Daten vorliegen. Nachgeladen oder geschätzt wird nichts.
6. **Ein Datenabruf für alle Widgets.** Widgets lesen aus gemeinsam geladenen Antworten und fragen nicht einzeln an.
7. **Vertrauliches bleibt im eigenen Netz.** Profil, Lieferanten, Maßnahmen und Tenable-Funde gehen an keinen fremden KI-Dienst. Nur das Morgenbriefing darf, mit Freigabe, an ein Modell im eigenen Netz. Die einzige Ausnahme sind Zugänge für KI-Programme (MCP), wenn ein Verwalter eigene Daten eigens dafür freigibt. Externe Benachrichtigungen sind aus, bis ein Verwalter sie einrichtet.
8. **Migration nur ergänzend.** Neue Tabellen mit `CREATE TABLE IF NOT EXISTS`, neue Spalten mit `ALTER TABLE`. Bestehende Daten werden weder umgebaut noch gelöscht.

## Module

| Datei | Aufgabe |
| --- | --- |
| `tafeln.py` | Dashboards: Prüfung, Version der Konfiguration, Import und Export, Vorlagen, Größen der Widgets |
| `profil.py` | Risikoprofil: Felder, Stufen, Vorlagen, Standardprofil, feinere Branchen |
| `risiko.py` | Relevanz je Sachverhalt, Zusammenfassen, eigene Bedrohungsstufe |
| `regeln.py` | Benachrichtigungsregeln, Ruhezeiten, Entdoppelung, Eskalation |
| `melden.py` | Versand per E-Mail, Teams und Webhook |
| `archiv.py` | Tageswerte, Branchenradar, Vergleich von Stichtagen, Angreiferprofile |
| `empfehlungen.py`, `empfehlungen.json` | Empfehlungen von NIST und BSI, Fristen aus dem Katalog von NIST |
| `mcp_server.py` | Zugang für KI-Programme: Nachrichten nach MCP, Werkzeuge, Prüfung der Angaben |
| `massnahmen.py` | Maßnahmen: Felder, Status, Verlauf |
| `berichte.py` | Persönliche Briefings und Berichtsvorlagen |
| `raster.js` | Raster: Verschieben, Größe, Kollisionen, Tastatur, Rückgängig |
| `widgets.json` | Zentrales Widget-Register, gelesen von Server und Browser |
| `widgets.js` | Dashboards und Darstellung der Widgets |
| `macos/`, `charts/darkpulse/` | macOS-App und Helm-Chart, siehe [TECHNIK.md](TECHNIK.md#macos-app) |
| `profil.js`, `radar.js`, `hinweise.js`, `verlauf.js`, `massnahmen.js`, `empfehlungen.js` | Seiten und Widgets der jeweiligen Bereiche |
| `funktionen.py`, `funktionen.json`, `funktionen.js` | Persönliche Funktionsauswahl: Register, Prüfung, Wirkung in der Oberfläche |
| `leiste.js`, `einstellungen.js`, `aufgabe.js` | Kopf und Menü, Einstellungsseite, einzelne Maßnahme |
| `theme.js`, `style.css`, `designs.css` | Aussehen: Auswahl, Designsystem, die sechs älteren Designs |

Neue Dateien gehören zusätzlich in `.dockerignore` und, sofern sie der Browser lädt, in `STATIC` in `app.py`.

## Neue Oberfläche und persönliche Auswahl (31.12.2026)

Gemeinsamer Plan für Design, Navigation, Einstellungen, Module und Maßnahmen, damit nichts doppelt entsteht:

| Phase | Inhalt | Baut auf |
| --- | --- | --- |
| 1 | Bestand aufnehmen, Register aller Funktionen | – |
| 2 | `funktionen.py`, Tabelle `preferences`, Migration, Rechte | 1 |
| 3 | Designsystem mit Graphite, vier weiteren Designs und getrenntem App-Icon | – |
| 4 | Seitenleiste, Kopf, persönliche Navigation | 2, 3 |
| 5 | Einstellungsseite, Arbeitsprofile | 2, 4 |
| 6 | Maßnahmen: Liste, Schnellerfassung, Detailansicht, Board, Verknüpfungen | 2, 3 |
| 7 | Alle Seiten, Widgets, Suche, Dialoge und Mitteilungen anbinden | 2 bis 6 |
| 8 | Tests, Browserprüfung, Gegenprüfung, Dokumentation | alle |

Entscheidungen:

1. **Ein Register für Server und Browser**, wie bei den Widgets. Sonst liefen Regeln und Anzeige auseinander. Ein Test vergleicht beide.
2. **Gespeichert werden Abweichungen vom Profil**, nicht der ganze Stand. Neue Funktionen bekommen so ihre Vorgabe, und „angepasst“ lässt sich anzeigen.
3. **Teiländerungen statt ganzer Formulare**, bei Einstellungen und bei Maßnahmen. Was eine Ansicht ausblendet, kann sie nicht versehentlich leeren.
4. **Auswahl ist Komfort, kein Schutz.** Rechte prüft weiterhin nur der Server.
5. **Die Einstellungen kommen mit der Seite.** So stimmen Farben und Menü vom ersten Bild an.
6. **Die sechs älteren Designs bleiben**, ihre Effekte stehen in einer eigenen Datei. Aufbau und Abstände teilen sie mit den neuen.
7. **Bewusst nicht gebaut:** Schalter für KI-Bewertungen, KI-Empfehlungen und akustische Hinweise, denn diese Funktionen gibt es nicht.

## Bewertung

Formeln, Gewichte und Regeln stehen in [BEWERTUNG.md](BEWERTUNG.md), Schnittstellen und Datenschutz in [TECHNIK.md](TECHNIK.md), Widgets in [DASHBOARD.md](DASHBOARD.md).

## Prüfung je Meilenstein

1. `python -W ignore -m unittest` unter Python 3.9 und einer aktuellen Fassung
2. `node --check` für alle JavaScript-Dateien
3. Jeder neue Text hat einen Eintrag in `englisch.js` (`LanguageTest`)
4. Ansicht im Browser mit einer Kopie der Daten auf eigenem Port: Desktop, Tablet, Handy, Deutsch und Englisch
5. Diff durchsehen

Die laufende Instanz und ihre Volumes bleiben unberührt. Commits, Pushes und Deployments gibt es nur nach Freigabe.

## Fortschritt

- [x] 2.1 bis 2.6 umgesetzt, README, ROADMAP, CHANGELOG und technische Dokumentation geschrieben
- [x] Prüfung in vier Bereichen mit Gegenprüfung: 31 bestätigte Funde, alle behoben, die auf dem Server mit Regressionstests
- [x] Prüfung des ganzen Programms: 73 weitere Funde, alle nach Freigabe der offenen Entscheidungen mit Regressionstests behoben
- [x] Auslieferung auf drei Wegen: Docker, Helm-Chart und macOS-App, dazu Mitteilungen bei neuen wichtigen Meldungen
- [x] Neue Oberfläche, persönliche Auswahl und Maßnahmen, geprüft in fünf Bereichen mit Gegenprüfung: 38 bestätigte Funde, alle behoben, einer davon (Rückwechsel auf eine ältere Fassung) nur in [TECHNIK.md](TECHNIK.md) beschrieben. Vor dem Release noch einmal in vier Bereichen, darunter das Update echter Datenbanken aus 2.0.1 und 2.6.0: 16 weitere Funde, alle behoben

## Letzter Prüfstand (31.12.2026)

Mit der neuen Oberfläche geprüft:

- 638 Tests bestanden unter Python 3.9 und 3.15 (dort sind 92 übersprungen, vor allem Browser-Tests, weil im Image kein Node liegt)
- `node --check` für alle JavaScript-Dateien, einzeln und zusammengefügt
- Container mit den Einschränkungen aus `compose.yaml` gestartet und beantwortet, erster Abruf der öffentlichen Quellen in eine leere Datenbank
- Helm-Chart: `helm lint --strict` und Vorlage mit Ingress
- macOS-App auf Apple-Chip mit macOS 27: gebaut, Signatur, Start des Servers, Sicherung, Ende mit der App und nach einem Absturz
- Browser, mit einer Testkopie: alle Seiten in Graphite, Übersicht in allen neuen Designs und Eclipse, Breiten von 360 bis 1920 Pixel, Deutsch und Englisch, Profile, Kanban mit der Maus, Tastatur und Fokus, Dichte, Vollbild, Büromonitor
- WebKit, die Engine von Safari und der macOS-App: 15 Ansichten in vier Breiten ohne Skriptfehler, abgeschnittenen Text oder seitliches Scrollen
- Kontraste nach WCAG AA für alle neuen Designs mit jeder Akzentfarbe, als Test

Aus dem Stand davor, seither nicht wiederholt:

- Helm-Chart in k3s 1.37: Installation, Update mit Ingress, Deinstallation mit erhaltenen Daten, Schlüssel aus einem Secret
- macOS-App: Update auf eine neuere Version, Abwehr verfälschter und älterer Dateien, Fenster, Menüleiste, Mitteilungen, PDF, Vollbild
- GitHub: alle Prüfungen des Pull Requests, darunter das Chart in einem kind-Cluster und der Start der App auf einem Mac mit Intel-Prozessor

Nicht geprüft: die neue Oberfläche in Firefox, Bedienung im Fenster der macOS-App, echte Touch-Geräte, Vorleseprogramme, fünf der sechs älteren Designs einzeln, macOS-App auf Systemen vor macOS 26, Beglaubigung durch Apple, Anmeldung mit Microsoft im Fenster der App, Ingress mit echtem Controller, Versand an echte Mailserver und Teams, Tenable und Microsoft Entra ID mit echten Gegenstellen, eine Datenbank mit monatelanger Historie.

## Nächste Schritte

1. Version 1.0.9 veröffentlichen
2. Vor dem Update Datenbank und Schlüssel sichern
3. E-Mail und Teams mit dem Testknopf unter „Hinweise“ erproben
4. Angriffstechniken je Gruppe (MITRE ATT&CK), falls gewünscht
