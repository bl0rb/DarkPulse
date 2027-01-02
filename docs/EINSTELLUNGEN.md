# Einstellungen, Module und Arbeitsprofile

Jede Person entscheidet selbst, was sie sieht. Unter **Einstellungen → Module und Funktionen** lässt sich jedes Modul ausschalten, die Unterfunktionen klappen daneben auf. Was aus ist, verschwindet überall: Menü, Kopf, Dashboard, Suche, Dialoge, Filter und Verweise. Es fragt dann auch keine Daten mehr ab.

- **Daten bleiben.** Ausschalten blendet nur aus. Nach dem Einschalten ist alles wieder da, auch die Auswahl der Unterfunktionen und der Platz der Widgets.
- **Nur für dich.** Für andere Personen ändert sich nichts. Abrufe, Hinweisregeln, E-Mail, Teams und Webhook laufen weiter.
- **Kein Recht dazu.** Einschalten gibt nie eine Berechtigung. Was jemand darf, prüft der Server bei jedem Aufruf.
- **Mitteilungen bleiben.** Sie hängen nicht am Modul. Die Einstellungen sagen es, wenn eine Mitteilung zu einem ausgeschalteten Modul kommt.

**Modul ausschalten oder Menüpunkt ausblenden?** Ein ausgeschaltetes Modul ist weg. Ein ausgeblendeter Menüpunkt (**Einstellungen → Navigation**) bleibt über Suche und Verweise erreichbar. Wer die Adresse einer ausgeschalteten Seite öffnet, sieht einen Hinweis und kann sie dort wieder einschalten.

## Arbeitsprofile

Ein Profil ist ein Ausgangspunkt, danach lässt sich alles einzeln ändern. Vor dem Wechsel zeigt Lagebild, was sich ändert. Favoriten, Startseite, ausgeblendete Menüpunkte und Design bleiben, wie sie sind. Nur ein eigenes Profil bringt seine Navigation mit. Bis zu zwölf eigene Profile lassen sich speichern und benennen.

| Profil | Seiten im Menü | Erstes Dashboard, solange du kein eigenes hast |
| --- | --- | --- |
| **Minimal** | Übersicht, Meldungen, Watchlist | Vulnerability Management |
| **Standard** | Übersicht, Hinweise, Maßnahmen, Briefing, Meldungen, Empfehlungen, Watchlist, Risikoprofil, Auswertung | Lage auf einen Blick |
| **Security Operations** | Übersicht, Hinweise, Maßnahmen, Meldungen, Ransomware, Empfehlungen, Watchlist, Tenable, Auswertung, Verlauf | SOC Dashboard |
| **Threat Intelligence** | Übersicht, Briefing, Meldungen, Ransomware, Angreifergruppen, Branchenradar, Empfehlungen, Watchlist, Lieferketten, Auswertung, Verlauf | Lage auf einen Blick |
| **Management** | Übersicht, Briefing, Risikoprofil | Executive Dashboard |
| **Vollständig** | alle verfügbaren und erlaubten | Lage auf einen Blick |

Neue Personen beginnen mit **Standard**. Das Kanban-Board ist dort aus. Wer Lagebild schon vorher genutzt hat, behält alles, was er kannte, und sein Design. Sein Profil heißt dann „Benutzerdefiniert“.

## Alle Funktionen

### Arbeitsbereich

| Funktion | Kennung | Ohne Profil | Braucht |
| --- | --- | --- | --- |
| **Übersicht** | `dashboard` | an | – |
| **Hinweise** | `alerts` | an | – |
| – Zähler für offene Hinweise | `alerts.badge` | an | – |
| – Regeln bearbeiten | `alerts.rules` | an | nur Verwalter |
| **Maßnahmen** | `tasks` | an | – |
| – Listenansicht | `tasks.list` | an | – |
| – Kanban-Board | `tasks.kanban` | aus | – |
| – Kennzahlen | `tasks.metrics` | an | – |
| – Schnellfilter | `tasks.quickFilters` | an | – |
| – Erweiterte Filter | `tasks.filters` | an | – |
| – Detailpanel | `tasks.detailPanel` | an | – |
| – Direkte Bearbeitung | `tasks.inlineEditing` | an | Listenansicht |
| – Verantwortlichkeiten | `tasks.assignments` | an | – |
| – Prioritäten | `tasks.priorities` | an | – |
| – Fälligkeiten | `tasks.dueDates` | an | – |
| – Wiedervorlagen | `tasks.reminders` | an | – |
| – Kommentare | `tasks.comments` | an | – |
| – Änderungsverlauf | `tasks.history` | an | – |
| – Verknüpfungen | `tasks.links` | an | – |
| – Handlungsempfehlungen | `tasks.recommendations` | an | – |
| – Maßnahmen aus Hinweisen | `tasks.fromAlerts` | an | Hinweise |
| – Maßnahmen aus CVEs | `tasks.fromCves` | an | – |
| – Maßnahmen aus Meldungen | `tasks.fromNews` | an | – |
| – Maßnahmen aus Risiken | `tasks.fromRisks` | an | – |
| – Vorhandene Maßnahmen an der Quelle | `tasks.atSource` | an | – |
| **Briefing** | `briefing` | an | – |
| – Persönliche Briefings | `briefing.personal` | an | – |
| **Globale Suche** | `search` | an | – |

### Bedrohungslage

| Funktion | Kennung | Ohne Profil | Braucht |
| --- | --- | --- | --- |
| **Meldungen** | `news` | an | – |
| **CVEs und Schwachstellen** | `cves` | an | – |
| **Sicherheitswarnungen** | `advisories` | an | – |
| **Ransomware** | `ransomware` | an | – |
| **Angreifergruppen** | `threatActors` | an | – |
| **Branchenradar** | `sectorRadar` | an | – |
| **Empfehlungen** | `guidance` | an | – |
| **Weltkarte** | `worldMap` | an | – |
| **Nachrichtenticker** | `ticker` | an | – |

### Meine Umgebung

| Funktion | Kennung | Ohne Profil | Braucht |
| --- | --- | --- | --- |
| **Watchlist** | `watchlist` | an | – |
| – Herstellerverzeichnis | `watchlist.catalog` | an | – |
| **Lieferketten** | `supplyChain` | an | – |
| – Lieferantenüberwachung | `supplyChain.own` | an | – |
| – Abhängigkeiten | `supplyChain.dependencies` | an | Lieferantenüberwachung |
| – Öffentliche Vergaben | `supplyChain.awards` | an | – |
| – Liste einlesen und speichern | `supplyChain.import` | an | Lieferantenüberwachung, nur Verwalter |
| **Risikoprofil** | `riskProfile` | an | – |
| **Persönliche Relevanz** | `relevance` | an | – |
| **Tenable** | `tenable` | an | Tenable ist eingerichtet |

### Analyse

| Funktion | Kennung | Ohne Profil | Braucht |
| --- | --- | --- | --- |
| **Auswertung** | `analytics` | an | – |
| – Statistik seit 1999 | `analytics.statistics` | an | – |
| – Veröffentlichungen je Tag | `analytics.heatmap` | an | – |
| – Datenpannen | `analytics.breaches` | an | – |
| – Zero-Day-Tracker | `analytics.zeroDays` | an | – |
| **Verlauf** | `history` | an | – |
| **Berichte** | `reports` | an | Briefing oder Auswertung |
| – PDF-Export | `reports.pdf` | an | – |
| – CSV-Export | `reports.csv` | an | – |

### KI-Funktionen

| Funktion | Kennung | Ohne Profil | Braucht |
| --- | --- | --- | --- |
| **KI-Funktionen** | `ai` | an | KI ist eingerichtet |
| – KI-Zusammenfassungen | `ai.summaries` | an | – |
| – KI-Morgenbriefing | `ai.briefing` | an | Persönliche Briefings, KI-Morgenbriefing ist freigegeben |

### Darstellung

| Funktion | Kennung | Ohne Profil | Braucht |
| --- | --- | --- | --- |
| **Kennzahlen** | `metrics` | an | – |
| **Diagramme** | `charts` | an | – |
| **Trends** | `trends` | an | – |
| **Ranglisten** | `rankings` | an | – |
| **Priorisierte Updates** | `advice` | an | – |
| **Aktivität** | `activity` | an | – |

Unterfunktionen brauchen immer ihr Modul. Nicht ausschalten lassen sich das letzte Modul mit eigener Seite und die letzte Ansicht von Maßnahmen, Lieferketten (Lieferantenüberwachung oder Öffentliche Vergaben) und Auswertung. Sonst bliebe eine leere Seite. Ein Filter, der mit seiner Funktion verschwindet, wirkt auch nicht weiter. Beim Einschalten kommt mit, was die Funktion braucht, und die Rückmeldung nennt es.

**Ein Schalter statt mehrerer:** „Weltkarte“ gilt für alle Karten, „CVEs“, „Meldungen“ und „Sicherheitswarnungen“ teilen sich eine Seite. Bleibt nur eine davon an, heißt der Menüpunkt danach.

## Was wo gespeichert ist

| Angabe | Ort | Gilt |
| --- | --- | --- |
| Funktionen, Profil, eigene Profile, Navigation, Maßnahmen-Ansicht, Design, Akzent, Dichte | Datenbank, Tabelle `preferences`, je Konto | auf allen Geräten |
| Name, Begrüßung, Logo und Farben des Servers, Prompts der KI | Datenbank, Tabelle `settings` | für alle, nur Verwalter |
| Sprache, Leiste auf- oder zugeklappt, Mitteilungen auf diesem Gerät, gelesene Meldungen | Browser oder macOS-App | auf diesem Gerät |

Im Einzelplatzbetrieb gehören die Einstellungen dem Admin-Konto. Meldet sich im selben Browser jemand anderes an, löscht die Seite vorher alles Persönliche der vorigen Person aus dem Browser. Die Sprache bleibt, weil sie auch für die Anmeldeseite gilt. Wird jemand entfernt, verschwinden auch die Einstellungen.

## Für Entwickler

`funktionen.json` ist das Register: Kennung, Name, Beschreibung, Bereich, Vorgabe (`standard`), Abhängigkeiten (`braucht`, `eine`), Teile, von denen einer an bleibt (`mindestens`), Bedingung (`wenn`) und Recht (`recht`). Server und Browser lesen dieselbe Datei. `funktionen.py` prüft und speichert, `funktionen.js` blendet aus. `test_browser_and_server_agree` vergleicht beide an 60 zufälligen Fällen.

**Eine neue Funktion** braucht:

1. einen Eintrag in `funktionen.json`, auf Wunsch auch in den Profilen,
2. im HTML `data-f="kennung"` am betroffenen Teil oder im Skript `isFeatureEnabled('kennung')`, bei Widgets `braucht` in `widgets.json`,
3. die Übersetzung in `englisch.js`.

Wer kein Profil nutzt, bekommt ihre Vorgabe. Gespeichert werden nur Abweichungen vom Profil, mit einer Versionsnummer. Unbekanntes und Ungültiges bleibt beim Lesen außen vor und wird beim Speichern abgelehnt.

| Funktion in `funktionen.js` | Zweck |
| --- | --- |
| `isFeatureAvailable(k)` | eingerichtet und erlaubt |
| `isFeatureEnabled(k)` | verfügbar, gewählt, und alles läuft, was sie braucht |
| `pageEnabled(seite)`, `pageLink(…)` | Seite erreichbar, Verweis nur dann |
| `setFeatureEnabled(k, an)`, `changeSettings(teil, werte)` | sofort anwenden, dann speichern. Scheitert das, gilt wieder der letzte gesicherte Stand |
| `getFeatureSettings()`, `applyFeatureSettings(neu)` | Einstellungen lesen und anwenden |

## Designs

**Graphite** ist die Vorgabe, dazu kommen Slate, Sage, Carbon und Paper (hell). **System** folgt dem Gerät. Unter **Weitere Designs** stehen Strix, Flux, Eclipse, Signal, Prism und Klassisch. Es gibt ein Icon. Der Server färbt es passend zum Design, im Kopf, im Browser-Tab, auf der Anmeldeseite und im Dock.

Alle Farben, Abstände und Radien sind Variablen in `style.css`, ein neues Design ist dort ein Block `:root[data-theme=…]` und ein Eintrag in `THEMES` (`theme.js`), `THEMES` (`funktionen.py`), `ICON` (`marke.py`) und `SWATCH` (`einstellungen.js`). `test_contrast` rechnet die Kontraste nach WCAG AA nach. Die Effekte der sechs älteren Designs stehen getrennt in `designs.css`.

## Personalisierung des Servers

Unter **Einstellungen → Personalisierung** legen Verwalter fest, wie der Server für alle aussieht. In der macOS-App gibt es das nicht.

- **Name** (bis 40 Zeichen) ersetzt „DarkPulse“ im Kopf, im Browser-Tab, auf der Anmeldeseite und in Mitteilungen. PDF-Berichte behalten ihren Titel.
- **Text** (bis 200 Zeichen) steht auf der Anmeldeseite.
- **Logo** als PNG, JPEG, WebP oder SVG bis 300 KB ersetzt das Icon. Name, Text, Logo und Farben sind ohne Anmeldung sichtbar, denn sie stehen auf der Anmeldeseite.
- **Farben:** Hintergrund, Flächen, Text und Akzent. Alle übrigen berechnet `marke.py` und hält dabei die Kontraste nach WCAG AA ein. Eine unlesbare Auswahl lehnt der Server ab. Die Farben gelten auf der Anmeldeseite und als Vorgabe für alle, die kein Design gewählt haben, als „Firmenfarben“ unter **Erscheinungsbild**.
