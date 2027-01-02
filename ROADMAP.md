# Lagebild – Roadmap

> Die Nummern 2.0 bis 2.6 stammen aus der früheren Zählung. Seit dem 31.12.2026 beginnt sie wieder bei 1.0, die erste Fassung danach ist 1.0.5.

## Personalisierte Threat Intelligence (2.1 bis 2.6)

**Ziel** ist eine Antwort auf die Frage: Welche aktuellen Cyberbedrohungen betreffen uns tatsächlich, und was sollten wir heute dagegen unternehmen?

- [x] **2.1 Dashboards** – Raster, Widgets, Katalog, Vorlagen, Vollbild mit Wechsel
- [x] **2.2 Risikoprofil** – Gewichtungen, Vorlagen, weltweite und eigene Bedrohungsstufe
- [x] **2.3 Relevanz** – Relevanz je Meldung, wichtige Namen, „Was betrifft uns wirklich?“, Branchenradar, Hinweise
- [x] **2.4 Entwicklung** – Angreifergruppen, Verlauf, Abhängigkeiten von Lieferanten
- [x] **2.5 Handeln** – Maßnahmen, persönliche Briefings, Berichte und Exporte
- [x] **2.6 Feinschliff** – Leistung, Navigation, Prüfung, Dokumentation

Einzelheiten und Entscheidungen stehen in [docs/ENTWICKLUNG.md](docs/ENTWICKLUNG.md).

## Neue Oberfläche und persönliche Auswahl (1.0.5)

- [x] **Designsystem** mit Graphite als Vorgabe, dazu Slate, Sage, Carbon und Paper
- [x] **Seitenleiste** mit Favoriten, eigener Reihenfolge und Startseite
- [x] **Einstellungen** an einem Ort, mit Suche
- [x] **Module und Funktionen** je Person ein- und ausschaltbar, mit Arbeitsprofilen
- [x] **Maßnahmen** als Liste oder Kanban-Board, mit Schnellerfassung, Detailansicht und Verknüpfung zur Quelle

## Personalisierung (1.0.7)

- [x] **Server** mit eigenem Namen, Begrüßung, Logo und eigenen Farben
- [x] **KI-Prompts** in den Einstellungen bearbeitbar
- [x] **macOS-App** ohne Anmeldung
- [x] **Ein Icon**, das sich dem Design anpasst

## Empfehlungen (1.0.8)

- [x] **Fristen und Empfehlungen** von NIST und BSI zu Kryptografie, mit Maßnahme und Frist

## KI-Programme (1.0.9)

- [x] **Lesender Zugang** über das Model Context Protocol (MCP), mit persönlichen Schlüsseln und getrennter Freigabe für eigene Daten

### Mögliche nächste Schritte

- **Angriffstechniken** je Gruppe aus MITRE ATT&CK. Dafür braucht es eine weitere Quelle und die Prüfung ihrer Bedingungen.
- **E-Mail und Teams** mit echten Gegenstellen erproben.

## Version 2.0

**Ziel** ist ein deutschsprachiger Überblick für die tägliche IT-Sicherheitsarbeit. Was ist seit dem letzten Abruf passiert? Welche unserer Produkte könnten betroffen sein? Welche Maßnahmen haben heute Priorität?

Alle Punkte sind mit Version 2.0 umgesetzt (Stand 28.12.2026). Bedienung, Regeln und Quellenprüfung stehen in der [README](README.md).

### Sechs Schwerpunkte für Version 2.0

- [x] **Bedrohungsstufe (Threat Level)** – Eine animierte Anzeige von Grün bis Rot mit Textstufe und Begründung. Die wichtigsten Einflussfaktoren, die Gewichtung und der Datenstand sollen einsehbar sein. Bei unzureichenden Daten „Unbekannt“ anzeigen.
- [x] **Persönliche Watchlist** – Hersteller, Produkte und optional eingesetzte Versionen lokal speichern. Passende Meldungen hervorheben und zwischen möglichen Treffern und bestätigter Betroffenheit unterscheiden.
- [x] **FIRST EPSS** – Pro CVE die geschätzte Wahrscheinlichkeit einer Ausnutzung in den kommenden 30 Tagen mit Bewertungsdatum anzeigen. Filter und Sortierung ergänzen. Technische Schwere (CVSS), Prognose (EPSS) und bestätigte Ausnutzung (CISA KEV) getrennt ausweisen.
- [x] **Ransomware-Radar** – Eigene Weltkarte und Filter nach Gruppe, Branche und Land. Unbestätigte Behauptungen kennzeichnen, Quellen verlinken und mehrere Berichte zum selben Vorfall bündeln.
- [x] **Deutsches Security Briefing** – Bei jeder Aktualisierung eine kurze Zusammenfassung mit relevanten Änderungen, betroffenen Produkten, priorisierten Updates und Beobachtungspunkten erstellen. Jede Empfehlung mit einer Quelle belegen.
- [x] **Was ist neu?** – Neue und geänderte Meldungen seit dem letzten erfolgreichen Abruf je Quelle markieren. Beim ersten Abruf einen Vergleichsstand anlegen. Fehlgeschlagene Abrufe dürfen diesen Stand nicht überschreiben.

### Watchlist und Tagesübersicht

Mögliche Einträge für die Watchlist sind Microsoft 365, Windows Server, Fortinet, Sophos, VMware, Cisco, Synology und Proxmox. Die tatsächliche Auswahl richtet sich nach der eigenen Umgebung.

Die Startseite soll für die Watchlist vier Kennzahlen zeigen.

| Kennzahl | Zählweise |
| --- | --- |
| Kritische Schwachstellen | Eindeutige passende CVEs mit CVSS ab 9,0 |
| Bestätigte Ausnutzung | Passende CVEs im CISA-KEV-Katalog |
| Verfügbare Sicherheitsupdates | Passende CVEs mit dokumentiertem Herstellerupdate |
| Neue Meldungen | Seit dem letzten erfolgreichen Abruf erstmals erfasste Meldungen |

Ein Klick auf eine Kennzahl öffnet die zugrunde liegenden Treffer. Fehlende Versionsangaben bleiben sichtbar.

### Weitere Ideen

#### Visualisierung und Bedienung

- [x] **Interaktive Weltkarte erweitern** – Zoom, Länderinformationen und zeitlichen Verlauf ergänzen. Ländernennungen in Überschriften, bestätigte Vorfallsorte und Herkunftsangaben getrennt darstellen.
- [x] **Heatmap** – Veröffentlichungen je Tag und Kategorie farblich darstellen, mit exakten Zahlen beim Auswählen.
- [x] **Nachrichtenticker** – Die neuesten Meldungen mit Quelle und Uhrzeit durchlaufen lassen. Pause und reduzierte Bewegung unterstützen.
- [x] **Vollbildmodus** – Eine gut lesbare Ansicht für den Büromonitor mit prominentem Datenstand anbieten.
- [x] **Zeitregler** – Die Entwicklung innerhalb der letzten 30 Tage auf Karte und Diagrammen synchron anzeigen.

#### Auswertung und Berichte

- [x] **Hersteller-Ranking** – Hersteller nach Zahl kritischer CVEs auflisten. Die Anzahl allein erlaubt keine Aussage über die Sicherheit eines Herstellers.
- [x] **Zero-Day-Tracker** – Dokumentierte Zero-Day-Fälle mit Beleg, Veröffentlichungsdatum und verfügbarem Patch anzeigen.
- [x] **Branchenfilter** – Gesundheitswesen, Industrie, Behörden, Finanzwesen, Energie und weitere Branchen anbieten. Unbekannte Zuordnungen separat führen.
- [x] **Patch-Status** – Betroffene Versionen, verfügbare Updates und Übergangsmaßnahmen mit Herstellerhinweisen verknüpfen.
- [x] **PDF-Export** – Das tägliche Briefing als Kurzfassung für die Geschäftsführung und als technische Übersicht für die IT-Leitung exportieren.

### Zusätzliche Datenquellen prüfen

| Quelle | Geplanter Nutzen |
| --- | --- |
| BSI / CERT-Bund | Deutschsprachige Warnungen und Handlungsempfehlungen |
| FIRST EPSS | Prognosen zur Ausnutzung einzelner CVEs |
| GitHub Security Advisories | Betroffene Softwarepakete und korrigierte Versionen |
| Microsoft Security Response Center | Sicherheitsupdates für Microsoft-Produkte |
| Cisco Security Advisories | Herstellerwarnungen und Updates |
| FortiGuard | Sicherheitshinweise für Fortinet-Produkte |
| CERT-EU | Europäische Sicherheitswarnungen |
| ENISA | Branchenübergreifende Trends und Lageberichte (geprüft, nicht angebunden: kein offizieller Feed mehr) |
| Öffentliche Ransomware-Meldungen | Vorfallsberichte mit Quellen- und Bestätigungsstatus |

Vor der Anbindung je Quelle Zugriff, Nutzungsbedingungen, Aktualisierungsrhythmus und Datenqualität prüfen.

### Leitplanken

- Lokal auf dem Mac laufen und die Watchlist lokal speichern.
- Das dunkle, an Cloudflare Radar orientierte Design mit einheitlichen Bedienelementen beibehalten.
- Alle Quellen über **Alles aktualisieren** abrufen. Fortschritt, Fehler und letzten erfolgreichen Abruf je Quelle anzeigen.
- Das Zeitfenster auf höchstens 30 Tage begrenzen. Die Filter für 7, 14 und 30 Tage beibehalten.
- Artikel, Vorfälle und CVEs getrennt zählen. Unsichere Zuordnungen und fehlende Daten kenntlich machen.

### Empfohlene Reihenfolge

1. Watchlist und Vergleich mit dem letzten Abruf umsetzen.
2. EPSS ergänzen und die Regeln für die Bedrohungsstufe anhand von Beispielen prüfen.
3. Ransomware-Berichte bündeln und die Karte um belegte Vorfallsorte erweitern.
4. Das deutsche Briefing aus den geprüften Daten erzeugen und anschließend den PDF-Export ergänzen.
