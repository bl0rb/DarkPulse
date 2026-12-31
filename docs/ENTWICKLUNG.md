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
7. **Vertrauliches bleibt im eigenen Netz.** Profil, Lieferanten, Maßnahmen und Tenable-Funde gehen an keinen fremden KI-Dienst. Nur das Morgenbriefing darf, mit Freigabe, an ein Modell im eigenen Netz. Externe Benachrichtigungen sind aus, bis ein Verwalter sie einrichtet.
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
| `massnahmen.py` | Maßnahmen: Felder, Status, Verlauf |
| `berichte.py` | Persönliche Briefings und Berichtsvorlagen |
| `raster.js` | Raster: Verschieben, Größe, Kollisionen, Tastatur, Rückgängig |
| `widgets.json` | Zentrales Widget-Register, gelesen von Server und Browser |
| `widgets.js` | Dashboards und Darstellung der Widgets |
| `macos/`, `charts/darkpulse/` | macOS-App und Helm-Chart, siehe [TECHNIK.md](TECHNIK.md#macos-app) |
| `profil.js`, `radar.js`, `hinweise.js`, `verlauf.js`, `massnahmen.js` | Seiten und Widgets der jeweiligen Bereiche |

Neue Dateien gehören zusätzlich in `.dockerignore` und, sofern sie der Browser lädt, in `STATIC` in `app.py`.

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

## Letzter Prüfstand (31.12.2026)

- 539 Tests bestanden unter Python 3.9 und 3.15 (dort sind die Browser-Tests übersprungen, weil im Image kein Node liegt)
- `node --check` für alle JavaScript-Dateien
- Container mit den Einschränkungen aus `compose.yaml` gestartet und beantwortet
- Browser: alle neuen Seiten, 53 Widgets, 9 Vorlagen, Desktop, Tablet, Handy, Großbild, Deutsch und Englisch, mit einer Testkopie und erfundenen Einträgen
- Helm-Chart in k3s 1.37: Installation, Update mit Ingress, Deinstallation mit erhaltenen Daten, Schlüssel aus einem Secret
- macOS-App auf Apple-Chip mit macOS 27: Update auf eine neuere Version, Abwehr verfälschter und älterer Dateien, Start, Anmeldung, Menüleiste, Mitteilungen, PDF, Sichern, Vollbild, Beenden, Absturz von App und Server
- GitHub: alle Prüfungen bestanden, darunter das Chart in einem kind-Cluster und der Start der App auf einem Mac mit Intel-Prozessor
- Nicht geprüft: macOS-App auf Systemen vor macOS 26, Fenster und Menüs auf Intel, Beglaubigung durch Apple, Anmeldung mit Microsoft im Fenster der App, Ingress mit echtem Controller, Versand an echte Mailserver und Teams, Tenable und Microsoft Entra ID mit echten Gegenstellen, sechs Designs einzeln, Vorleseprogramme, eine Datenbank mit monatelanger Historie

## Nächste Schritte

1. Version 1.0.5 veröffentlichen, mit ihr kommt das erste Update, das die App selbst einspielen kann, ab der Version danach
2. Vor dem Update Datenbank und Schlüssel sichern
3. E-Mail und Teams mit dem Testknopf unter „Hinweise“ erproben
4. Angriffstechniken je Gruppe (MITRE ATT&CK), falls gewünscht
