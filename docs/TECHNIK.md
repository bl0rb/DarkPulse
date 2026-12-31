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

Zurück auf 2.0.1 geht es mit derselben Datenbank: Die ältere Fassung ignoriert die neuen Tabellen und Spalten.

**Wachstum:** Tageswerte, Archiv und beendete Risiken löscht Lagebild nach der eingestellten Aufbewahrung (Vorgabe 13 Monate, unter **Risikoprofil**). Hinweise bleiben 90 Tage, vom Risikoprofil die letzten 50 Fassungen. Maßnahmen bleiben, bis ein Verwalter sie löscht.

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
| `GET /verlauf?tage=90&a=…&b=…` | Tageswerte, Risiken und Vergleich zweier Tage |
| `POST /archiv/dauer` (V) | Aufbewahrung |
| `GET /akteure`, `/akteure?id=…`, `POST /akteure/merken` | Angreifergruppen, beobachten und Schreibweisen zusammenlegen |
| `GET /abhaengigkeiten` | Abhängigkeit von Lieferanten |
| `GET /hinweise`, `POST /hinweise/erledigt` | Hinweise und Regeln lesen, bestätigen |
| `POST /regeln/speichern`, `/regeln/loeschen`, `/regeln/probe` (V) | Regeln, Probelauf ohne Versand |
| `POST /melden`, `/melden/test` (V) | Kanäle einrichten und testen |
| `GET /massnahmen`, `POST /massnahmen/speichern`, `/massnahmen/kommentar`, `/massnahmen/loeschen` (V) | Maßnahmen |
| `GET /briefings?art=…` | Persönliche Briefings |
| `GET /bericht.pdf`, `/bericht.json` | Berichte: `art`, `tage`, `teile`, `lang=en` |
| `GET /tabelle.csv?art=…` | `massnahmen`, `risiken`, `lieferanten` oder `verlauf` |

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
- **Browser:** nur solange Lagebild in einem Tab geöffnet ist. Einen Dienst im Hintergrund gibt es nicht.

## Grenzen für Abrufe und Verbindungen

| Grenze | Wert |
| --- | --- |
| RSS-Feed oder einzelner Hinweis, entpackt | 10 MB |
| NVD, CVE List, EPSS, Microsoft, KEV, GitHub, Have I Been Pwned, Ransomware-Quellen und TED, entpackt | 100 MB, davon höchstens 75 MB übertragen |
| Einzelne Hinweise je Quelle und Abruf | 260 Stück und zehn Minuten. Der Rest bleibt offen, wird bei der Quelle genannt und kommt beim nächsten Abruf zuerst |
| Gleichzeitige Verbindungen zum Webserver | 128, weitere erhalten sofort die Antwort 503 |
| Anfragezeile und Kopfzeilen einer Anfrage | zusammen 30 Sekunden |

## Datenschutz

| Angabe | An die KI | Nach außen über Kanäle |
| --- | --- | --- |
| Öffentliche Meldungen und Zählwerte | ja, wenn KI eingeschaltet | – |
| Watchlist | nur mit Freigabe | nur mit „Einzelheiten mitsenden“ |
| Risikoprofil, wichtige Namen, Organisation, Lieferanten, Maßnahmen, Tenable | nur an ein Modell im eigenen Netz und nur mit Freigabe für das Morgenbriefing | nur Titel aus Hinweisen und nur mit „Einzelheiten mitsenden“ |

- „Im eigenen Netz“ heißt: private Adresse, `localhost` oder ein Name ohne öffentliche Endung. Geprüft wird beim Speichern und noch einmal unmittelbar vor dem Senden.
- Persönliche Briefings, Berichte und Tabellen enthalten Vertrauliches. Heruntergeladene Dateien sind nicht verschlüsselt.
- Zugangsdaten stehen in der verschlüsselten Datenbank. Die Oberfläche erfährt nur, ob sie gespeichert sind.

## Bekannte Grenzen

- **Historie:** Vor dem Update liegt keine vor. 90 und 365 Tage füllen sich mit der Zeit.
- **Überschriften:** Branche, Land, Angriffsart und Namen stammen aus Überschriften und Firmennamen. Was dort nicht steht, fehlt.
- **Wichtige Namen:** Lagebild sucht nicht eigens nach ihnen im Netz. Eine solche Abfrage würde verraten, wer euch wichtig ist.
- **Angreifergruppen:** Angriffstechniken (etwa nach MITRE ATT&CK) nennen die angebundenen Quellen nicht. Aliasnamen lassen sich nur von Hand zuordnen.
- **Datenpannen:** Lagebild meldet, wenn ein wichtiger Name im Katalog von Have I Been Pwned steht. Es prüft keine einzelnen Mailadressen.
- **E-Mail und Teams** sind nur mit nachgestellten Gegenstellen geprüft. Der Testknopf unter **Hinweise** zeigt, ob es bei euch klappt.
- **Regulatorik:** Die Vorlagen zu DORA, NIS2 und ISO 27001 sind Arbeitshilfen und belegen keine Konformität.
