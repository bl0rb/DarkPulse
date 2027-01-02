# DarkPulse · Lagebild

[![PR CI](https://github.com/bl0rb/DarkPulse/actions/workflows/pr-ci.yml/badge.svg?branch=main)](https://github.com/bl0rb/DarkPulse/actions/workflows/pr-ci.yml)
[![Release](https://img.shields.io/github/v/release/bl0rb/DarkPulse?label=Release)](https://github.com/bl0rb/DarkPulse/releases/latest)
[![Lizenz: MIT](https://img.shields.io/badge/Lizenz-MIT-blue)](LICENSE)

**Die Sicherheitslage auf einen Blick. Auf dem eigenen Server, auf Deutsch und Englisch.**

Morgens um acht: Eine neue Lücke macht Schlagzeilen, ein Lieferant ist gehackt worden, und die Leitung fragt: „Betrifft uns das?“ Die Antwort steckt in 30 verschiedenen Quellen. Oder in Lagebild.

Lagebild sammelt alle 15 Minuten, was für die IT-Sicherheit zählt: neue und ausgenutzte Schwachstellen, Warnungen von Herstellern und Behörden, Ransomware-Vorfälle und Presseberichte. Es gleicht sie mit euren Produkten und Lieferanten ab und zeigt, was heute zu tun ist, mit Beleg und Link zur Quelle.

![Startseite mit Bedrohungsstufe, Kennzahlen und Weltkarte](docs/bilder/startseite.jpg)

## Warum Lagebild?

| Die Frage | Die Antwort |
| --- | --- |
| **„Wie ernst ist es gerade?“** | Eine Bedrohungsstufe mit offengelegter Berechnung. Getrennt davon steht, ob ihr selbst betroffen seid. |
| **„Betrifft uns das?“** | Eure Produkte und Versionen werden mit jeder Meldung abgeglichen, auf Wunsch auch die Systeme aus dem Tenable Security Center. |
| **„Wurde ein Lieferant angegriffen?“** | Eure eigene Lieferantenliste wird beobachtet. Dazu zeigen rund 59.000 öffentliche IT-Vergaben, wer an wem hängt. |
| **„Was machen wir heute zuerst?“** | Die dringendsten Updates, sortiert nach bestätigter Ausnutzung statt nur nach Punktzahl. |
| **„Was betrifft uns wirklich?“** | Ein Risikoprofil gewichtet Branchen, Länder, Angriffsarten, eigene Technik und wichtige Firmennamen. Daraus entstehen eine eigene Bedrohungsstufe und eine Relevanz je Meldung, mit offengelegter Berechnung. |
| **„Kann ich das der Leitung schicken?“** | Ein Klick, ein PDF. Berichtsvorlagen für Geschäftsführung, CISO, IT, DORA, NIS2 und ISO 27001. |

**Was es besonders macht**

- **Eure Daten bleiben bei euch.** Keine Cloud, kein Konto bei einem Anbieter, keine Nutzungsstatistik. Watchlist und Lieferanten liegen verschlüsselt auf dem eigenen Server.
- **Belege statt Bauchgefühl.** Was nur die Täter behaupten, ist als unbestätigt gekennzeichnet. Jede Meldung führt zur Quelle.
- **In Minuten startklar.** Ein Befehl, ein Container. Keine Schlüssel für die Datenquellen nötig, die letzten 30 Tage lädt Lagebild selbst nach.
- **Für alle lesbar.** Die Leitung versteht die Startseite ohne Fachwissen. Die IT kommt von dort bis zur einzelnen Schwachstelle und zum Update.
- **KI nur, wenn ihr wollt.** Zusammenfassungen laufen über ein Modell eurer Wahl, auch über ein eigenes. Stufe, Briefing und PDF entstehen ohne KI.

| | |
| --- | --- |
| **Lieferketten** | **Weltkarte** |
| ![Betroffener Lieferant mit seinen Auftraggebern und deren weiteren Lieferanten](docs/bilder/lieferkette.jpg) | ![Weltkarte der Vorfälle mit Verlauf je Tag](docs/bilder/weltkarte.jpg) |
| Wer hängt an einem betroffenen Lieferanten? Rund 59.000 öffentliche IT-Vergaben, nach Branche und Land. | Vorfälle nach Land und Tag. Ein Klick schlüsselt weiter auf, bis zum einzelnen Fall. |
| **Statistik seit 1999** | **Volltextsuche** |
| ![Schwachstellen je Jahr nach Schwere](docs/bilder/statistik.jpg) | ![Suchergebnisse mit markierten Fundstellen](docs/bilder/suche.jpg) |
| Über 434.000 Schwachstellen nach Jahr, Schwere, Hersteller und Art. | Ein Feld für alles, findet auch Wortteile. |

<sub>Die Firmen und Einrichtungen im Bild der Lieferketten sind erfunden, die Produkte auf der Startseite Beispiele. Die übrigen Zahlen stammen aus öffentlichen Quellen, Stand Dezember 2026.</sub>

**Was es nicht ist:** kein Virenscanner und kein Ersatz für ein Sicherheitsteam. Lagebild zeigt, was öffentlich bekannt ist und was ihr hinterlegt habt. „Kein Treffer“ heißt nicht „sicher“.

> **In English:** Lagebild is a self-hosted security dashboard. Every 15 minutes it collects vulnerabilities, confirmed exploitation, vendor and government advisories, ransomware incidents and news from 30 public sources, and matches them with your own products and suppliers. The interface is available in German and English. It runs with Docker, on Kubernetes with a Helm chart, or as a macOS app. The quickest start is `docker compose up -d`, then open <http://127.0.0.1:64411>.

**Inhalt:** [Warum Lagebild?](#warum-lagebild) · [Drei Wege zum Start](#drei-wege-zum-start) · [Nutzung](#nutzung) · [Funktionen](#funktionen) · [Datenquellen](#datenquellen) · [Sicherheit](#sicherheit) · [Entwicklung](#entwicklung)

## Drei Wege zum Start

| Weg | Passt für | Anleitung |
| --- | --- | --- |
| **Docker** | einen Server oder den eigenen Rechner, auch für mehrere Personen | [Start mit Docker](#start-mit-docker) |
| **Helm** | einen Kubernetes-Cluster | [Start mit Helm](#start-mit-helm) |
| **macOS-App** | eine Person an einem Mac, ohne Docker und ohne Terminal | [Start als macOS-App](#start-als-macos-app) |

Alle drei enthalten dasselbe Programm. Ein Umzug ist jederzeit möglich, mit einer [Sicherung](#sichern) und dem Schlüssel der Datenbank.

### Aktualisieren

Lagebild fragt zweimal täglich bei GitHub nach, ob es eine neuere Version gibt, die macOS-App beim Start und alle sechs Stunden. Verwalter sehen dann oben auf der Seite einen Hinweis mit Links zu den Neuerungen und hierher. Welche Version läuft, steht ganz unten auf jeder Seite. Installiert wird nichts von selbst.

| Weg | So geht es |
| --- | --- |
| **Docker** | [Sichern](#sichern), dann im Projektordner `git pull` und `docker compose pull && docker compose up -d` |
| **Helm** | [Sichern](#start-mit-helm), dann `helm upgrade lagebild oci://ghcr.io/bl0rb/charts/darkpulse --version 1.0.9 --namespace lagebild --reset-then-reuse-values`. Die Version gehört dazu, sonst nimmt Helm die höchste Nummer, und das kann noch 2.6.0 aus der früheren Zählung sein |
| **macOS-App** | **DarkPulse → Nach Updates suchen …** und **Installieren und neu starten**. Die App sichert vorher die Datenbank, tauscht sich selbst aus und startet neu |

Die Anfrage nennt nichts über eure Installation. `LAGEBILD_VERSIONSCHECK=0` schaltet sie ab, `LAGEBILD_INTERVAL=0` ebenfalls. In der App geht das im Menü **DarkPulse**.

## Start mit Docker

```bash
git clone https://github.com/bl0rb/DarkPulse.git
cd DarkPulse
docker compose up -d
```

Docker lädt das fertige Image aus dem [neuesten Release](https://github.com/bl0rb/DarkPulse/releases/latest), für Intel, AMD und ARM.

Danach <http://127.0.0.1:64411> öffnen und das **Admin-Konto** anlegen. Vorher und ohne Anmeldung ist nichts zu sehen. Beim ersten Start lädt Lagebild die letzten 30 Tage selbst nach. Das dauert zwei bis drei Minuten, der Fortschritt steht oben rechts. Danach aktualisiert sich Lagebild alle 15 Minuten selbst, siehe [Automatischer Abruf](#automatischer-abruf). Der Kreis rechts im Seitenkopf zeigt je Quelle ein Stück, nach Bereichen in Ringe sortiert: was fertig ist, was gerade läuft und was gescheitert ist (rot). Ein Klick darauf oder auf das Symbol **Alles aktualisieren** oben rechts startet einen Abruf sofort. Wie es um jede einzelne Quelle steht, zeigt **Einstellungen → Datenquellen**.

| Aufgabe | Befehl |
| --- | --- |
| Status und Protokoll | `docker compose ps`, `docker compose logs -f` |
| Anhalten | `docker compose down` (die Daten bleiben erhalten) |
| Neue Programmversion | siehe [Aktualisieren](#aktualisieren) |
| Bestimmte Version | `LAGEBILD_VERSION=1.0.9 docker compose up -d` |
| Selbst bauen, etwa nach eigenen Änderungen | `docker compose up -d --build` |
| Anderer Port | `LAGEBILD_PORT=8080 docker compose up -d` |
| Anderer Takt | `LAGEBILD_INTERVAL=60 docker compose up -d` (Minuten, mindestens 15, `0` schaltet den automatischen Abruf ab) |
| Daten samt Watchlist sichern, auch im Betrieb | siehe [Sichern](#sichern) |
| **Schlüssel der Datenbank sichern** (einmal) | `docker compose cp lagebild:/schluessel/datenbank.key lagebild.key` |
| Admin-Passwort vergessen | `docker compose exec lagebild python app.py passwort` |

Alle Daten liegen verschlüsselt im Volume `lagebild_daten`, der Schlüssel getrennt davon in `lagebild_schluessel`. Ohne den Schlüssel ist auch eine Sicherung nicht lesbar, deshalb gehört er einmal an einen anderen Ort, etwa in den Passwortmanager. `docker compose down -v` löscht beides samt Watchlist.

### Sichern

```bash
docker compose exec lagebild python app.py sicherung /data/sicherung.sqlite
docker compose cp lagebild:/data/sicherung.sqlite sicherung.sqlite
docker compose exec lagebild rm /data/sicherung.sqlite
```

Lagebild läuft dabei weiter. Der erste Befehl schreibt eine vollständige, geprüfte und verschlüsselte Kopie, der zweite holt sie aus dem Container, der dritte räumt sie dort weg. Eine vorhandene Datei ersetzt Lagebild nie. Kommt die Meldung, dass es die Datei schon gibt, fehlte beim letzten Mal der dritte Befehl. Der Umweg über `/data` ist nötig, weil der Container sonst schreibgeschützt ist und `docker compose cp` Dateien in `/tmp` nicht findet. Dort muss also kurz Platz für eine zweite Datenbank sein.

`aktuell.sqlite` nicht allein von Hand kopieren: Neueste Änderungen können noch in der Nebendatei `aktuell.sqlite-wal` stehen und fehlten dann. Kennt die laufende Fassung den Befehl noch nicht, vor dem Update `docker compose stop` ausführen und beide Dateien kopieren. Der Schlüssel ist nie Teil der Sicherung, siehe die Tabelle oben.

### Datenbank übernehmen oder Sicherung zurückspielen

Anhalten und alte Nebendateien entfernen, sonst beschädigen sie die zurückgespielte Datenbank:

```bash
docker compose down
docker compose run --rm --entrypoint sh lagebild -c 'rm -f /data/aktuell.sqlite-wal /data/aktuell.sqlite-shm'
docker compose create
docker compose cp sicherung.sqlite lagebild:/data/aktuell.sqlite
```

Stammt die Datenbank aus einer verschlüsselten Sicherung, gehört auch ihr Schlüssel dazu:

```bash
docker compose cp lagebild.key lagebild:/schluessel/datenbank.key
```

Danach den Besitzer setzen und starten:

```bash
docker compose run --rm --user root --cap-add CHOWN --cap-add DAC_OVERRIDE --entrypoint chown lagebild -R lagebild:lagebild /data /schluessel
docker compose up -d
```

Eine unverschlüsselte Datenbank aus einer früheren Fassung verschlüsselt Lagebild beim Start selbst. Passt der Schlüssel nicht zur Datenbank, startet Lagebild nicht und ändert nichts.

## Start mit Helm

```bash
helm install lagebild oci://ghcr.io/bl0rb/charts/darkpulse --version 1.0.9 --namespace lagebild --create-namespace
```

Danach zeigt Helm die nächsten Schritte. Ohne Ingress öffnet `kubectl -n lagebild port-forward deploy/lagebild-darkpulse 64411:64411` den Zugang unter <http://127.0.0.1:64411>, der Port muss dabei gleich bleiben. Das Admin-Konto verlangt hier immer den Einrichtungscode aus dem Protokoll:

```bash
kubectl -n lagebild logs deploy/lagebild-darkpulse | grep Einrichtungscode
```

Für den Zugriff über einen Namen gehören diese Werte in eine Datei `werte.yaml`, die `helm upgrade --install … -f werte.yaml` übernimmt:

```yaml
ingress:
  enabled: true
  className: nginx
  host: lagebild.firma.example
  tls:
    secretName: lagebild-tls
```

- **https ist Pflicht.** Unter einem öffentlichen Namen nimmt Lagebild Anmeldungen nur darüber an.
- **Immer ein Pod.** Die Datenbank ist eine Datei. Bei einem Update endet erst der alte, dann startet der neue, das dauert einige Sekunden. Netzlaufwerke wie NFS sind für das Volume ungeeignet.
- **Daten und Schlüssel** liegen in zwei getrennten Volumes und bleiben bei `helm uninstall` erhalten. Der Schlüssel kann auch aus einem vorhandenen Secret kommen (`persistence.key.existingSecret`). Er gehört einmal an einen anderen Ort: `kubectl -n lagebild exec deploy/lagebild-darkpulse -- cat /schluessel/datenbank.key`.
- **Sichern:** `kubectl -n lagebild exec deploy/lagebild-darkpulse -- python app.py sicherung /data/sicherung.sqlite`, die Datei mit `kubectl cp` holen und danach dort löschen.

Alle Einstellungen stehen mit Erklärung in [values.yaml](charts/darkpulse/values.yaml).

## Start als macOS-App

`DarkPulse-….dmg` aus dem [neuesten Release](https://github.com/bl0rb/DarkPulse/releases/latest) laden, öffnen und **DarkPulse** in den Ordner **Programme** ziehen. Nötig ist macOS 13 oder neuer, mit Apple-Chip oder Intel. Python und alles Weitere steckt in der App.

- **Beim ersten Öffnen** meldet macOS womöglich, dass sich die App nicht überprüfen lässt. Das gilt für Fassungen, die Apple nicht beglaubigt hat, der Text zum Release nennt es. Dann in **Systemeinstellungen → Datenschutz & Sicherheit** auf **Dennoch öffnen** klicken.
- **Fenster schließen** beendet Lagebild nicht. Abruf und Mitteilungen laufen weiter, das Symbol in der Menüleiste zeigt eigene und weltweite Stufe, offene Hinweise und den letzten Abruf. Erst **DarkPulse beenden** (⌘Q) hält alles an. Damit Lagebild immer läuft, die App in **Systemeinstellungen → Allgemein → Anmeldeobjekte** ergänzen.
- **Mitteilungen** unter **DarkPulse → Mitteilungen einrichten …** einschalten, siehe [Mitteilungen](#mitteilungen).
- **Sichern:** **Ablage → Daten sichern …** schreibt eine geprüfte, verschlüsselte Kopie. Den Schlüssel einmal getrennt davon sichern, **Ablage → Schlüssel im Finder zeigen** führt hin.
- **Ablage:** Daten in `~/Library/Application Support/DarkPulse`, Schlüssel in `~/.lagebild/datenbank.key`, Protokoll in `~/Library/Logs/DarkPulse`. Wer die App löscht, behält alle drei.
- **Neue Version:** Die App meldet sich und aktualisiert sich auf Wunsch selbst, siehe [Aktualisieren](#aktualisieren). Sie nimmt nur Fassungen an, die mit dem Schlüssel des Projekts signiert sind. Die letzten drei Sicherungen vor einem Update liegen im Datenordner unter `Sicherungen`. **Von 2.6.0 (frühere Zählung) aus einmal von Hand:** App beenden und durch die neue aus dem DMG ersetzen, denn dort fehlte diese Funktion noch.
- **Umzug von Docker oder Start.command:** App beenden, die Sicherung als `aktuell.sqlite` in den Datenordner legen, dort `aktuell.sqlite-wal` und `aktuell.sqlite-shm` löschen, falls vorhanden, und den zugehörigen Schlüssel an seinen Platz legen.
- **Keine Anmeldung:** Die App gehört einer Person und öffnet sich ohne Passwort. Andere Benutzer und Programme auf demselben Mac kommen trotzdem nicht an die Seite, denn das Fenster weist sich bei jedem Start neu aus. Ein früheres Admin-Konto behält Namen und Daten. Weitere Personen und die Anmeldung mit Microsoft gibt es nur auf dem Server.
- **Symbol im Dock:** nimmt die Farben des gewählten Designs an. Im Finder und bei beendeter App bleibt es bei Graphite.

Die App nimmt nur Verbindungen vom eigenen Rechner an und läuft auch neben Docker, sie nutzt ab Port 64412 den ersten freien. **Ablage → Im Browser öffnen** zeigt dieselbe Seite im Browser, ebenfalls ohne Anmeldung.

## Start ohne Docker

`Start.command` doppelklicken, etwa zum Entwickeln. Nötig sind Python 3.9 oder neuer und `curl`. Beim ersten Mal richtet das Skript im Ordner `.venv` das Paket für die Verschlüsselung ein und braucht dafür Internet. Die Daten liegen dann in `aktuell.sqlite` im Projektordner, der Schlüssel in `~/.lagebild/datenbank.key`. Passwort vergessen: `./Start.command passwort`.

**Sichern**, auch im Betrieb: `./Start.command sicherung ~/lagebild-sicherung.sqlite`. Ein Pfad ohne Ordner landet im Projektordner, eine vorhandene Datei wird nicht ersetzt. Den Schlüssel einmal getrennt davon sichern. **Zurückspielen:** Lagebild beenden, `aktuell.sqlite-wal` und `aktuell.sqlite-shm` im Projektordner löschen, falls vorhanden, und die Sicherung als `aktuell.sqlite` dorthin kopieren. Auf einem anderen Rechner gehört auch der Schlüssel an seinen Platz.

## Nutzung

### In fünf Minuten eingerichtet

1. **Starten:** `docker compose up -d`, dann <http://127.0.0.1:64411> öffnen, das Admin-Konto anlegen und den ersten Abruf abwarten.
2. **Eigene Produkte eintragen:** Unter **Watchlist** Hersteller, Produkt und Version angeben. Ohne Version bleibt jeder Treffer „nicht prüfbar“, bei Windows zählt die Buildnummer aus `winver`.
3. **Nur sehen, was du brauchst:** Unter **Einstellungen → Module und Funktionen** ein Arbeitsprofil wählen, etwa „Minimal“ oder „Security Operations“, und danach frei anpassen, siehe [Einstellungen](docs/EINSTELLUNGEN.md). Neue Konten beginnen mit „Standard“.
4. **Branche wählen:** Unter **Lieferketten** Branche und Land einstellen, das Modul vorher bei Schritt 3 einschalten. Die Auswahl gilt auch für die Startseite.
5. **Risikoprofil wählen:** Unter **Risikoprofil** eine Vorlage ansehen und übernehmen, etwa „Banken und Finanzwesen“. Unter „Wichtige Namen und Firmen“ alles eintragen, was euch besonders betrifft, zum Beispiel HanseMerkur.
6. **Startseite einrichten:** Auf der **Übersicht** eine Vorlage wählen oder mit **Bearbeiten** selbst zusammenstellen, siehe [Dashboards und Widgets](docs/DASHBOARD.md).
7. **Auf Wunsch verbinden** (unter **Einstellungen**): Tenable Security Center für die eigenen Systeme, ein KI-Modell für Zusammenfassungen, Microsoft Entra ID, damit sich weitere Personen anmelden können.

### Was man wo findet

| Frage | Seite |
| --- | --- |
| Wie ernst ist die Lage, was ist jetzt zu tun? | **Übersicht**, frei zusammenstellbar |
| Was hat eine meiner Regeln gemeldet? | **Hinweise** |
| Wer kümmert sich worum, bis wann? | **Maßnahmen** |
| Was hat sich seit gestern geändert, was steht im Bericht? | **Briefing**, auch als PDF für die Leitung oder die IT |
| Sind wir betroffen? | **Watchlist**, mit Tenable auch **Eigene Systeme** |
| Ist einer unserer Lieferanten betroffen, und wer noch? | **Lieferketten** |
| Welche Schwachstellen und Meldungen gibt es zu einem Thema? | **Meldungen** oder das Suchfeld |
| Welche Gruppen greifen welche Branchen an? | **Ransomware** und **Angreifergruppen** |
| Was passiert in unserer Branche? | **Branchenradar** |
| Welche Verfahren empfehlen NIST und BSI, und bis wann müssen wir umstellen? | **Empfehlungen** |
| Wie hat sich unsere eigene Lage entwickelt? | **Verlauf** |
| Was zählt für uns besonders? | **Risikoprofil** |
| Wie entwickelt sich das über Jahre? | **Auswertung** |
| Welche Quellen sind aktuell? Wo richte ich KI, Tenable und Personen ein? | **Einstellungen** |

Fehlt eine Seite im Menü, ist ihr Modul ausgeschaltet. Neue Konten beginnen mit dem Profil „Standard“, darin sind zum Beispiel Ransomware und Lieferketten noch aus.

### Gut zu wissen

- `/` springt ins Suchfeld, auf jeder Seite.
- Fast alles ist anklickbar: Karten, Länder, Säulen, Balken und die Karten im Kettenbild.
- **Ein farbiger Strich links** heißt neu. Beim Überfahren gilt der Eintrag als gelesen.
- **Unbestätigte Behauptung** heißt: Nur die Täter sagen das. Erst ein Medienbericht oder eine Bestätigung macht daraus einen belegten Vorfall.
- Der Knopf oben links klappt die Leiste ein. **Vollbild** ist für den Monitor im Büro.
- **Einstellungen → Erscheinungsbild** wechselt Farben und Dichte, das Icon passt sich an. Die Auswahl gilt auf allen deinen Geräten.

![Dieselbe Startseite im hellen Design Paper](docs/bilder/design-paper.jpg)

## Funktionen

- **Persönliche Auswahl:** Module und Unterfunktionen einzeln ein- und ausschalten, sechs Arbeitsprofile und eigene, Menü mit Favoriten, eigener Reihenfolge und Startseite, siehe [Einstellungen](docs/EINSTELLUNGEN.md)
- **Dashboards:** eigene Startseiten aus über 50 Widgets, mit neun Vorlagen, getrennten Anordnungen für Desktop, Tablet und Handy, Export und Import, Vollbild mit automatischem Wechsel, siehe [Dashboards und Widgets](docs/DASHBOARD.md)
- **Risikoprofil:** Gewichte für Branchen, Länder, Angriffsarten, eigene Technik sowie wichtige Namen und Firmen. Daraus entstehen eigene Bedrohungsstufe und Relevanz, siehe [Risikoprofil und Bewertung](docs/BEWERTUNG.md)
- **Was betrifft uns wirklich?** Die wichtigsten eigenen Risiken mit Begründung, Betroffenem, Maßnahme und Quellen, zusammengefasst je Sachverhalt
- **Hinweise:** Regeln mit UND und ODER, Ruhezeit, Tageszusammenfassung und Eskalation, auf Wunsch als [Mitteilung](#mitteilungen), per E-Mail, Teams oder Webhook
- **Maßnahmen:** aus Hinweisen, Meldungen, Schwachstellen und Risiken, mit Verantwortlichen, Frist, Wiedervorlage, Kommentaren und Verlauf. Als Liste mit wählbaren Spalten oder als Kanban-Board, siehe [Maßnahmen](#maßnahmen)
- **Branchenradar, Angreifergruppen und Verlauf:** Entwicklungen über bis zu ein Jahr, soweit Daten vorliegen
- **Empfehlungen von NIST und BSI:** Fristen und Empfehlungen zu Kryptografie, etwa das Ende von P-256 und Ed25519 nach 2027 oder der Rat zu mindestens 384 Bit, mit Geltung, Einschränkungen, Quelle und Maßnahme samt Frist, siehe [Empfehlungen](#empfehlungen-von-nist-und-bsi)
- **Persönliche Briefings und Berichte:** sechs Briefings und acht Berichtsvorlagen, als PDF oder JSON, dazu Tabellen für Excel
- **Vorlage „Lage auf einen Blick“:** Management-Ansicht mit Bedrohungsstufe, sechs Kennzahlen mit Verlauf und Sprung auf die passende Seite, Weltkarte und Säulen je Tag, die zehn neuesten [wichtigen Meldungen](#wichtige-meldungen), den am stärksten betroffenen Lieferanten als Kettenbild und den drei dringendsten Updates. Ist eine KI eingerichtet, steht dort auch eine kurze Zusammenfassung für die Leitung. Ein Klick auf Land oder Säule schlüsselt weiter auf, die Länder stehen auch als Liste neben der Karte. Die Kennzahlen gelten für die letzten 7 Tage mit heute, der Vergleich zur Vorwoche rechnet nur mit vollen Tagen (UTC). Gezählt werden wahlweise gebündelte Ransomware-Vorfälle, meist unbestätigte Behauptungen der Täter, oder Presseberichte, nie beides zusammen
- **Briefing:** relevante Änderungen, Beobachtungspunkte und priorisierte Updates nach festen Regeln, „Was ist neu?“ für die letzten 24 Stunden, Nachrichtenticker und die offengelegte Berechnung der Bedrohungsstufe
- **Meldungen:** CVEs, Sicherheitshinweise und Berichte mit Filtern für CVSS, EPSS, KEV, Patch-Status, Branche, Land und Watchlist, dazu Weltkarte mit drei Ebenen und Zeitregler. Der Zeitraum lässt sich auf **Heute**, **Gestern** oder einen einzelnen Tag stellen, auch per Klick in den Tagesverlauf
- **Ransomware:** gebündelte Vorfälle nach Gruppe, Branche und Land mit Belegstatus, mit derselben Zeitraumauswahl
- **Tenable:** Abgleich mit dem eigenen Tenable Security Center: welche Systeme betroffen sind, wie dringend es ist, was ein Angreifer erreichen könnte und was zu tun ist
- **Unsere Lieferanten:** eigene Liste mit offenen Meldungen, siehe [Unsere Lieferanten](#unsere-lieferanten)
- **Lieferketten:** wer bei welchem IT-Lieferanten Aufträge vergeben hat, wer davon gerade als Opfer genannt wird und wer sonst noch an ihm hängt
- **Watchlist:** Abgleich mit den eigenen Produkten und Versionen, dazu eine Suchliste mit rund 22.000 Herstellern
- **Auswertung:** Statistik seit 1999, Heatmap, Hersteller-Ranking, Datenpannen und Zero-Day-Tracker mit Belegen
- **Zugang für KI-Programme:** Claude Code und andere lesen die Lage über MCP, auf Wunsch auch eigene Daten, siehe [KI-Programme anbinden](#ki-programme-anbinden-mcp)
- **KI:** optionale Zusammenfassungen über einen eigenen OpenAI-kompatiblen Endpunkt
- **Design:** Graphite (Voreinstellung), Slate, Sage, Carbon und Paper, wahlweise nach der Einstellung des Geräts. Die sechs früheren Designs gibt es weiter. Akzentfarbe und Dichte sind getrennt wählbar, das Icon nimmt die Farben des Designs an
- **Personalisierung:** Auf dem Server legen Verwalter Name, Begrüßung, Logo und eigene Farben für alle fest
- **PDF-Export:** Kurzfassung für die Geschäftsführung und technische Übersicht für die IT-Leitung
- **Deutsch und Englisch:** Die Auswahl steht unter **Einstellungen → Allgemein** und auf der Anmeldeseite. „Auto“ richtet sich nach dem Browser: Steht dort Deutsch vor Englisch, ist die Oberfläche deutsch, bei allen anderen Sprachen englisch. Auch die PDFs folgen der Auswahl. Schlagzeilen, Hinweise der Behörden und KI-Texte bleiben in ihrer Sprache
- **Vollbild:** Ansicht für den Büromonitor, aktualisiert die Anzeige jede Minute. Alle zwölf Stunden ist dort eine neue Anmeldung nötig

### Automatischer Abruf

Alle 15 Minuten startet ein Abruf. Jede Quelle wird dabei höchstens so oft angefragt, wie sie neue Daten veröffentlicht: Berichte und GitHub alle 15 Minuten, BSI, SANS ISC, die deutsche Nachrichtensuche, Ransomware.live und RansomLook alle 30 Minuten, CISA, CVE List, Cisco, Fortinet, CERT-EU, CERT.at, CERT-FR, NHS England und Have I Been Pwned stündlich, NVD, Microsoft und AWS alle zwei Stunden, BornCity stündlich, EPSS, CERT@VDE, CISA ICS Medical, die CERT-EU-Analysen und die Meldungen von NIST und BSI alle vier Stunden, TED und die Fristen von NIST zweimal täglich. Bei GitHub, Ransomware.live und RansomLook gilt der Abstand auch nach einem gescheiterten Abruf und beim Abruf von Hand. Die Abstände stehen in `PACE` und `COOLDOWN` in `app.py`.

„Neu“ und „Geändert“ bleiben 24 Stunden stehen.

### KI-Zusammenfassungen

Unter **Einstellungen → KI** Adresse, Modell und bei Bedarf einen Schlüssel eintragen und einschalten. Die Adresse ist die Basis der Schnittstelle, meist mit `/v1` am Ende. Läuft das Modell auf demselben Rechner wie der Container, lautet der Rechnername `host.docker.internal`, bei Ollama also `http://host.docker.internal:11434/v1`.

- **Eigene Prompts:** Alle Aufträge an die KI lassen sich dort ändern, die gemeinsamen Grundregeln und je Seite ein eigener. „Prompt anpassen“ unter jedem KI-Text führt hin, „Zurück zur Vorgabe“ stellt den alten Stand her. Fest bleiben zwei Regeln: Behauptungen von Leak-Seiten gelten als unbestätigt, und fremde Texte sind nie Anweisungen.
- Nach jedem Abruf entsteht je Seite ein neuer Text, wenn sich deren Daten geändert haben. Das sind bis zu fünf Anfragen alle 15 Minuten.
- Gesendet werden Zählwerte, Überschriften, Schwachstellen, bekannte Datenpannen und Ransomware-Statistiken aus öffentlichen Quellen. **Angaben aus der Watchlist gehen nur mit, wenn das ausdrücklich eingeschaltet ist.** Namen, die nur auf Leak-Seiten stehen, gehen nie mit.
- Wer einen fremden Dienst nutzt, gibt Inhalte der Quellen an ihn weiter. Dafür gelten deren Bedingungen aus der Tabelle unten.
- Der Schlüssel liegt in der verschlüsselten Datenbank. Lagebild sendet ihn nur an die eingetragene Adresse und zeigt ihn nie wieder an.
- KI-Texte sind gekennzeichnet und können Fehler enthalten. Antworten mit CVE-Nummern, die nicht in den Daten stehen, werden verworfen. Bedrohungsstufe, Briefing, Kennzahlen und PDF entstehen ohne KI.

### Neues und Symbole

Jede Kategorie hat ein eigenes Symbol, der Name steht immer daneben. Meldungen aus den letzten 24 Stunden tragen links einen farbigen Strich, bis du sie überfährst oder öffnest. Das merkt sich der Browser, „Alles gelesen“ räumt die ganze Liste auf.

### Mitteilungen

Unter **Einstellungen → Benachrichtigungen** lassen sich acht Arten einzeln einschalten, in der macOS-App als Mitteilungen von macOS, sonst als die des Browsers: Hinweise aus euren Regeln, wichtige Meldungen, kritische Schwachstellen, Watchlist-Treffer, Ransomware-Ereignisse, Lieferantenrisiken sowie überfällige und wieder anstehende eigene Maßnahmen.

- **Wichtige Meldungen** sind die [wichtigen Meldungen](#wichtige-meldungen) der Startseite. Jeder Vorfall meldet sich einmal, weitere Berichte dazu nicht. Ein Klick öffnet Bewertung und Berichte. Kommen mehr als drei auf einmal, fasst Lagebild sie zusammen.

Sie kommen, solange Lagebild geöffnet und jemand angemeldet ist. Endet die Sitzung nach zwölf Stunden, sagt eine letzte Mitteilung Bescheid. Wer auch dann nichts verpassen will, richtet eine Regel mit E-Mail oder Teams ein.

### KI-Programme anbinden (MCP)

Fragen wie „Welche ausgenutzten Schwachstellen gab es diese Woche bei Fortinet?“ beantwortet ein KI-Programm direkt aus Lagebild, über das [Model Context Protocol](https://modelcontextprotocol.io/). Es kann nur lesen.

1. Ein Verwalter schaltet unter **Einstellungen → KI-Programme** den Zugang ein. Vorher ist er für alle aus.
2. Jede Person legt dort mit **+ Neuer Zugang** einen eigenen Schlüssel an. Er steht nur einmal da und gilt 30, 90 oder 365 Tage.
3. Den angezeigten Befehl ausführen, hier für Claude Code:

```bash
claude mcp add --transport http --scope user darkpulse http://127.0.0.1:64411/mcp --header "Authorization: Bearer dp_…"
```

Für andere Programme mit MCP über HTTP zeigt Lagebild die Angaben als JSON. Programme, die eine Anmeldung über OAuth verlangen, etwa Konnektoren auf claude.ai oder in ChatGPT, lassen sich noch nicht verbinden.

| Werkzeug | Liefert |
| --- | --- |
| `darkpulse_get_overview` | Bedrohungsstufe, Zahlen der Woche, wichtigste Vorfälle, Stand der Quellen |
| `darkpulse_search` | Volltextsuche |
| `darkpulse_list_vulnerabilities`, `darkpulse_get_vulnerability` | Schwachstellen und eine CVE im Einzelnen |
| `darkpulse_list_news`, `darkpulse_list_advisories`, `darkpulse_list_ransomware` | Berichte, Sicherheitshinweise, Ransomware-Vorfälle |
| `darkpulse_get_crypto_recommendations` | Empfehlungen und Fristen von NIST und BSI |
| `darkpulse_list_own_risks`, `darkpulse_list_watchlist`, `darkpulse_list_suppliers`, `darkpulse_list_tasks` | Eigene Daten, nur mit Freigabe |

- **Was das Programm liest, geht meist an dessen Anbieter.** Eigene Daten gibt es deshalb nur, wenn ein Verwalter sie freigibt und der Zugang dafür angelegt wurde. Darin stehen auch Systemnamen, IP-Adressen und aus dem Risikoprofil der Name eurer Organisation, wichtige Namen und Schlüsselwörter.
- **Anmeldung mit Microsoft:** Der Schlüssel ruht, wenn sich die Person sieben Tage lang nicht angemeldet hat.
- **Widerrufen** wirkt sofort, ebenso das Ausschalten. Verwalter sehen und widerrufen die Zugänge aller Personen.
- **Antworten prüfen:** Ein Modell kann sich irren. Öffentliche Meldungen nennen ihre Quelle. Auch gelten die Bedingungen der [Datenquellen](#datenquellen), etwa nichtkommerziell bei Ransomware.live.
- **macOS-App:** Die Adresse steht beim Anlegen dabei. Ist ihr Port beim nächsten Start belegt, nimmt die App einen anderen, dann gehört die neue Adresse ins Programm.

### Empfehlungen von NIST und BSI

Die Seite **Empfehlungen** besteht aus drei Teilen:

- **Empfehlungen und Fristen:** geprüfte Zusammenfassungen mit Geltung, Einschränkungen und Link zum Original. Ein Klick legt daraus eine Maßnahme an, die Frist ist schon eingetragen. Die Texte stehen in `empfehlungen.json` und kommen mit einer neuen Version, nicht automatisch.
- **Fristen je Verfahren laut NIST:** automatisch aus dem [Katalog von NIST](https://csrc.nist.gov/projects/crypto-transitions/timelines). Verschiebt NIST eine Frist, steht das alte Datum daneben, und die passende Zusammenfassung weist darauf hin.
- **Neue Meldungen von NIST und BSI:** Überschriften mit Link, auf Wunsch nur zu Kryptografie. Sie bleiben zwölf Monate. Trägt das BSI etwas unter derselben Adresse nach, gilt die Meldung als geändert.

Die Seite zeigt, was beide Stellen empfehlen. Welche Verfahren eure Systeme nutzen, prüft Lagebild nicht. Die Meldungen zählen weder für die Bedrohungsstufe noch als Vorfall.

### Maßnahmen

Eine Maßnahme hält fest, wer sich bis wann worum kümmert. DarkPulse behebt dabei nichts selbst, und „Behoben“ ist kein technischer Nachweis.

- **Anlegen:** mit **+ Neue Maßnahme** oder direkt an Hinweis, CVE, Meldung oder Risiko. Titel, Quelle, Empfehlung und eine Priorität aus den vorliegenden Angaben sind dann schon eingetragen. Läuft dazu schon etwas, sagt Lagebild es vorher, und an der Quelle steht der Stand.
- **Bearbeiten:** Ein Klick öffnet die Maßnahme rechts neben der Liste. Status und Person lassen sich auch gleich in der Zeile ändern. Vor dem Verwerfen ungespeicherter Eingaben fragt Lagebild nach.
- **Ablauf:** Offen → In Bearbeitung → In Prüfung → Behoben. „Risiko akzeptiert“ verlangt eine Begründung, „Nicht betroffen“ bietet sie an. Beides steht im Verlauf.
- **Meine Aufgaben** zeigt, was deinem Konto zugewiesen ist. Ein frei eingetragener gleicher Name zählt nicht.
- **Kanban-Board:** unter **Einstellungen → Maßnahmen** einschalten. Karten lassen sich ziehen, mit dem Menü der Karte oder mit <kbd>Alt</kbd> und den Pfeiltasten verschieben.

### Volltextsuche

Das Suchfeld oben (Taste `/`) durchsucht alles auf einmal: Schwachstellen mit Beschreibung, Warnungen, Meldungen, Vorfälle, Datenpannen, Hersteller und Produkte, Lieferanten, Auftraggeber, Vergaben, die eigenen Lieferanten und die eigenen Systeme. Sie findet auch Teile von Wörtern, ganze Wörter stehen vorn.

- Mehrere Wörter müssen alle vorkommen, `"in Anführungszeichen"` bleibt zusammen, `-wort` schließt aus.
- Von Medienberichten ist nur die Überschrift durchsuchbar, die Artikel speichert Lagebild nicht.
- Der Index liegt in `suche.sqlite` im Datenordner und braucht rund 250 MB. Er lässt sich jederzeit löschen und entsteht beim nächsten Start neu.

### Statistik seit 1999

„Auswertung“ beginnt mit allen CVEs seit 1999: Anzahl und Schwere je Jahr, die häufigsten Hersteller und Schwachstellenarten und wie viele davon im KEV-Katalog stehen. Ein Klick auf ein Jahr oder einen Hersteller grenzt ein. Die Zahlen liegen als `statistik.json.gz` bei und entstehen zusammen mit der Herstellerliste.

### Unsere Lieferanten

Oben auf der Seite **Lieferketten** steht eure eigene Liste. Lagebild meldet, wenn eine dieser Firmen in einem Vorfall genannt wird, auch auf der Startseite.

- **Eintragen:** einzeln mit „Lieferant hinzufügen“, per Klick auf der Karte eines öffentlichen Lieferanten oder als ganze Tabelle mit „Aus Excel einfügen“. Eine Spalte mit Firmennamen genügt. Vor dem Übernehmen zeigt eine Vorschau, was neu, geändert, ähnlich oder fehlerhaft ist. Leere Zellen löschen nichts. Wird aus einem Eintrag eine andere Firma, fragt Lagebild vorher nach, denn Zuordnung und Meldungen gehen auf sie über. `.xlsx`-Dateien liest Lagebild nicht, die Zellen lassen sich aber direkt aus Excel einfügen.
- **Zuordnen:** Lagebild schlägt passende Firmen aus den öffentlichen Vergaben vor, entscheidet aber nie selbst. Ohne Vorschlag beobachtet es Name und Webseite. Kurze Namen wie „Hays“ erkennt es in Schlagzeilen erst nach der Zuordnung und fragt dann nach, ob eure Firma gemeint ist. Allerweltswörter wie „Software“ zählen nur samt Rechtsform.
- **Offene Meldungen** bleiben stehen, bis jemand „Geklärt“ oder „Falsche Firma“ wählt, auch wenn die Nachricht älter als 30 Tage ist. Kommt nach dem Klären etwas Neues, erscheint ein neuer Eintrag. Nach „Falsche Firma“ bleibt Gleiches 21 Tage lang still, erst ein stärkerer Beleg erscheint neu, etwa ein Bericht statt einer Behauptung. Reine Behauptungen der Täter sind als solche gekennzeichnet.
- **Abhängigkeit statt Risikonote:** Lagebild bewertet nicht, wie sicher eine Firma ist. Es zeigt, wie stark ihr von ihr abhängt, aus Wichtigkeit, Fernzugang, Datenzugriff und fehlendem Ersatz. „Keine offene Meldung“ heißt nicht, dass bei der Firma nichts war.
- **Vertraulich:** Die Liste steht nur in der verschlüsselten Datenbank, und Lagebild fragt dafür nichts im Internet ab. Sie geht nicht in den Suchindex, das Security Briefing und dessen PDF. In den persönlichen Briefings, Berichten und Dashboards stehen betroffene Lieferanten dagegen mit Namen. An eine KI gehen sie nur, wenn ein Verwalter das Morgenbriefing für ein Modell im eigenen Netz freigibt oder eigene Daten für den [Zugang für KI-Programme](#ki-programme-anbinden-mcp). Die gespeicherte Tabelle ist dagegen nicht verschlüsselt. Gelöschte Lieferanten verschwinden auch aus dem Verlauf. Öffentliche Vorfälle behalten dort ihren öffentlichen Titel, Hinweise und Maßnahmen bleiben, wie sie sind.
- **Rechte:** Eintragen und klären darf jeder Angemeldete. Eine Tabelle einfügen, speichern oder die ganze Liste löschen darf nur ein Verwalter.

### Lieferketten

Die Seite zeigt, wer bei welchem IT-Lieferanten Aufträge vergeben hat, wer dieselben Auftraggeber noch beliefert und wer davon gerade als Opfer genannt wird. Branche und Land sind wählbar. Grundlage sind Vergabebekanntmachungen des EU-Portals [TED](https://ted.europa.eu/) seit 2018: alle Branchen in Deutschland, Österreich und der Schweiz, im übrigen Europa das Gesundheitswesen. Sie liegen als `lieferketten.json.gz` bei, neue holt Lagebild zweimal täglich.

- Eine Vergabe belegt einen Vertrag zu diesem Zeitpunkt, nicht die heutige Nutzung. Aufträge unter der EU-Schwelle und private Einkäufe fehlen.
- „Aktuell“ sind Beziehungen mit einer Vergabe in den letzten vier Jahren, so lange laufen Rahmenverträge meist. Ältere sind mit „Früher“ gekennzeichnet.
- Firmen, die nur als Unterauftragnehmer genannt sind, findet die Suche.
- Vorfälle werden über den Namen zugeordnet. „Unbestätigte Behauptung“ heißt, dass es nur die Täter sagen.
- Gesellschaften eines Konzerns sind zusammengefasst, die Originalnamen stehen beim Eintrag.
- Berichtigt ein Auftraggeber seine Bekanntmachung, zählt nur die neue Fassung.
- Bei gemeinsamen Vergaben über Landesgrenzen zählt das Land des ersten Auftraggebers.
- Zum Neuerzeugen: Jahresarchive von [TED](https://data.europa.eu/data/datasets/ted-csv) in einen Ordner laden und `.venv/bin/python lieferanten.py ORDNER` starten.

### Watchlist

Unter „Bekannte Hersteller“ lassen sich rund 22.000 Hersteller mit 89.000 Produkten durchsuchen, auch kombiniert wie „cisco asa“. Die Liste stammt aus allen CVEs seit 1999 (NVD) und liegt als `hersteller.json.gz` bei. Hersteller mit nur einer CVE fehlen darin, neue kommen aus den laufenden Abrufen dazu. Zum Auffrischen genügt `.venv/bin/python hersteller.py ORDNER`, danach das Image neu bauen. Das Skript lädt einmalig rund 260 MB in den angegebenen Ordner.

| Befund | Bedeutung |
| --- | --- |
| Bestätigt betroffen | Produkt passt, und die hinterlegte Version liegt im betroffenen Bereich des CVE-Datensatzes |
| Möglicher Treffer | Produkt passt, aber die Version fehlt oder ist nicht vergleichbar, oder es gibt nur eine Nennung im Text |
| Nicht betroffen | Die Version liegt laut Datensatz außerhalb aller Bereiche. Zählt nicht mit, bleibt aber filterbar |

„Nicht betroffen“ erscheint nur mit positivem Beleg im Datensatz. Nennt die Quelle keine passende Angabe, bleibt der Treffer „möglich“. Das gilt auch für 7.6.3, wenn dort nur „bis 7.6“ steht: Gemeint sein kann die ganze Reihe 7.6.x.

Bei Windows ist die Version der vollständige Build mit Revision, zum Beispiel `10.0.20348.2966` oder `20348.2966` aus `winver`. Der Build allein sagt nichts über den Patchstand.

### Admin-Konto

Beim ersten Öffnen legst du Name und Passwort fest, mindestens 12 Zeichen. Das Passwort steht nur als Prüfwert (PBKDF2, 600.000 Runden) in der Datenbank und lässt sich unter **Einstellungen → Benutzer und Sicherheit** ändern. Nach fünf Fehlversuchen verlangt Lagebild Pausen von bis zu 30 Sekunden. Browser, die schon einmal angemeldet waren, zählen getrennt, damit Fremde den Admin nicht ausbremsen. Eine Sitzung gilt zwölf Stunden.

Ist Lagebild auch für andere Rechner erreichbar, verlangt die Einrichtung zusätzlich einen Code. Er steht im Protokoll: `docker compose logs lagebild`.

### Anmeldung mit Microsoft Entra ID

Damit kommen weitere Personen hinein, aber nur eingeladene. Das Admin-Konto bleibt daneben immer gültig.

1. Im [Microsoft Entra Admin Center](https://entra.microsoft.com/) unter **App-Registrierungen** eine Anwendung anlegen, nur für Konten in diesem Organisationsverzeichnis.
2. Umleitungs-URI der Plattform **Web** eintragen. Lagebild zeigt sie unter **Einstellungen → Benutzer und Sicherheit** an, lokal ist es `http://localhost:64411/login/antwort`. Ohne https erlaubt Microsoft nur `localhost`, nicht `127.0.0.1`.
3. Unter **Zertifikate & Geheimnisse** ein Clientgeheimnis anlegen und den **Wert** kopieren. Das Ablaufdatum notieren: Danach kommt nur noch das Admin-Konto hinein, bis ein neues eingetragen ist.
4. In Lagebild unter **Einstellungen → Benutzer und Sicherheit** Mandanten-ID, Anwendungs-ID, Geheimnis und die eigene Mailadresse eintragen und sich anmelden. Erst wenn das gelingt, ist die Anmeldung mit Microsoft eingeschaltet.
5. Weitere Personen mit ihrer Mailadresse einladen. Lagebild verschickt keine Mails, sondern öffnet einen fertigen Text im eigenen Mailprogramm.

| Rolle | Rechte |
| --- | --- |
| Mitglied | sieht alles, auch Funde auf eigenen Systemen, pflegt die Watchlist und die eigenen Lieferanten, startet Abrufe |
| Verwalter | richtet zusätzlich KI, Tenable, Personalisierung und Anmeldung ein, lädt Personen ein und entfernt sie |

- Die Mailadresse zählt nur bei der ersten Anmeldung. Danach ist der Zugang an die Objekt-ID des Kontos gebunden, weil Adressen sich ändern und neu vergeben werden können.
- Gäste aus anderen Organisationen müssen in eurem Entra als Gast angelegt sein. Ein Verwalter bestätigt sie nach der ersten Anmeldung einmal.
- Einladungen gelten für den Mandanten, in dem sie ausgesprochen wurden. Wird Lagebild für einen anderen eingerichtet, beginnt die Liste neu.
- Eine Sitzung gilt zwölf Stunden. Wer in Lagebild entfernt wird, ist sofort draußen. Wird nur das Konto in Entra gesperrt, endet der Zugang spätestens mit der laufenden Sitzung. Ein Schlüssel für KI-Programme gilt dann noch bis sieben Tage nach der letzten Anmeldung, sofort endet er nur durch Entfernen oder Widerrufen in Lagebild.
- Ist die Anmeldung nicht mehr möglich, etwa wegen eines abgelaufenen Geheimnisses, trägt der Admin unter **Einstellungen → Benutzer und Sicherheit** ein neues ein. Die Liste der Personen bleibt erhalten.

### Zugriff von anderen Rechnern

Der Container nimmt Verbindungen nur vom eigenen Rechner an. Für andere kommt ein Reverse-Proxy mit https davor, der den Hostnamen weiterreicht. Beispiel für [Caddy](https://caddyserver.com/) auf demselben Rechner:

```text
lagebild.firma.example {
    reverse_proxy 127.0.0.1:64411
}
```

Im Proxy sollte zusätzlich die Zahl der Aufrufe von `/login` je Absender begrenzt sein, damit niemand mit massenhaften Versuchen die Anmeldung anderer ausbremst.

Den Namen freigeben, die passende Umleitungs-URI `https://lagebild.firma.example/login/antwort` in Entra ergänzen:

```bash
LAGEBILD_PUBLIC_HOST=lagebild.firma.example docker compose up -d
```

Dauerhaft gehört die Variable in eine Datei `.env` neben `compose.yaml`. Ohne https ist die Anmeldung nur über `localhost` und `127.0.0.1` möglich, weil das Passwort sonst lesbar durchs Netz ginge. Wer in `compose.yaml` das `127.0.0.1` vor dem Port entfernt, entfernt dort auch `LAGEBILD_NUR_LOKAL`.

### Abgleich mit Tenable Security Center

Für den eigenen Server im Netz (Security Center, früher Tenable.sc, ab Version 5.13), nicht für Tenable in der Cloud. Lagebild benutzt nur `GET /rest/currentUser` und die lesende Abfrage `POST /rest/analysis` und ändert dort nichts.

1. Im Security Center gibt ein Administrator einmalig API-Schlüssel frei (System → Configuration → Security).
2. Ein eigenes Konto **in der Organisation** anlegen, das Ergebnisse sehen, aber nichts verwalten darf, und dafür API-Schlüssel erzeugen. Administrator-Konten gehören zu keiner Organisation und sehen keine Ergebnisse.
3. In Lagebild unter **Einstellungen → Integrationen** Adresse und Schlüssel eintragen. Kennt der Rechner die ausstellende Stelle des Zertifikats nicht, zeigt Lagebild den SHA-256-Fingerabdruck. Diesen mit dem Zertifikat auf dem Server vergleichen und bestätigen. Vorher wird kein Schlüssel gesendet. Ändert sich das Zertifikat später, ist eine neue Bestätigung nötig.

| Dringlichkeit | Regel |
| --- | --- |
| Sofort handeln | Schwachstelle steht im CISA-KEV-Katalog, unabhängig vom Alter |
| Dringend | CVSS ab 9,0 oder EPSS ab 10 % |
| Einplanen | übrige CVEs der letzten 30 Tage mit CVSS ab 7,0, ohne NVD-Wert zählt die Einstufung von Tenable |

- Der Abgleich läuft stündlich, bei **Alles aktualisieren** und sobald eine gefundene CVE neu als dringend gilt.
- Ältere Schwachstellen außerhalb des KEV-Katalogs bleiben im Security Center. Akzeptierte Risiken und Funde ohne CVE, etwa ein veraltetes Betriebssystem, sind nicht enthalten.
- Kein Eintrag heißt nicht „sicher“: Tenable findet nur, was gescannt wird und wofür es eine Prüfung gibt.
- Findet Tenable auf einem eigenen System eine Schwachstelle aus dem CISA-Katalog, steht die eigene Betroffenheit auf „Sofort handeln“. Bei einem Abgleich, der älter als drei Tage ist, bleibt der letzte Befund mit Datum stehen.
- Schlüssel, Systemnamen, IP-Adressen und Funde liegen in der verschlüsselten Datenbank und gehören damit zur Datensicherung. Die Schlüssel gehen nie an die KI, Ergebnisse aus Tenable nur an ein Modell im eigenen Netz und nur mit Freigabe für das Morgenbriefing. Eine zweite Freigabe gibt es für den [Zugang für KI-Programme](#ki-programme-anbinden-mcp). Das PDF für die IT-Leitung nennt die fünf dringendsten Systeme, die Kurzfassung nur Zahlen.

### Wichtige Meldungen

Die Startseite zeigt die zehn neuesten Vorfälle aus Presseberichten mit hoher Wichtigkeit. Mehrere Berichte über denselben Vorfall sind zusammengefasst. Ein Klick zeigt die Berichte und wie die Punkte zustande kommen. Die Regeln stehen in `wichtig.py`, geprüfte Beispiele in `test_lagebild.ImportanceTest`.

| Merkmal | Punkte |
| --- | --- |
| Betroffener Bereich | Krankenhäuser und Gesundheit 40; Strom, Gas und Wasser 40; Verkehr 35; Staat und Verwaltung 30; Banken und Versicherungen 30; Wirtschaft 20; IT und Telefon 20; Schulen und Forschung 20; Medien 15; Sonstiges 10 |
| Folge | Betrieb gestört 35; Erpressung 25; Daten gestohlen 20; sonstiger Angriff 15 |
| Betroffene Menschen | 5 ab 10.000; 10 ab 100.000; 15 ab 1 Million |
| Nähe | Deutschland 15; Österreich und Schweiz 10; übriges Europa 5 |
| Belege | zwei Quellen 5; ab drei Quellen 10; Bestätigung 5 zusätzlich |

Ab 60 Punkten ist die Wichtigkeit hoch, ab 80 sehr hoch. Mehr als 100 Punkte gibt es nicht. Bewertet werden nur die Überschriften, nach festen Regeln und ohne KI. Was dort nicht steht, zählt nicht mit. Ratgeber, Rückblicke und Statistiken bleiben außen vor.

### Bedrohungsstufe

Die Stufe beschreibt die **weltweite Lage**. Sie ist ein gewichteter Mittelwert aus fünf Faktoren mit je 0 bis 100 Punkten. Die Regeln stehen in `analysis.threat`, geprüfte Beispiele in `test_lagebild.ThreatTest`.

| Faktor | Gewicht | Punkte |
| --- | --- | --- |
| Neue KEV-Einträge in 7 Tagen | 30 | 5 je Eintrag |
| CVEs mit EPSS ab 10 % | 20 | 1 je CVE |
| Ransomware-Vorfälle | 25 | Vergleich mit den 23 Tagen davor |
| Berichte über Angriffe und Ausnutzung | 15 | Vergleich mit den 23 Tagen davor |
| Kritische CVEs | 10 | Vergleich mit den 23 Tagen davor |

Niedrig unter 30, Erhöht ab 30, Hoch ab 55, Kritisch ab 75. Fehlen aktuelle Daten für mehr als 30 % der Gewichtung oder der KEV-Katalog, lautet die Stufe „Unbekannt“. Die Schwellen sind gesetzt und nicht statistisch hergeleitet. Fällt eine Nachrichten- oder Ransomware-Quelle länger als drei Tage aus, zählt sie im Wochenvergleich in beiden Zeiträumen nicht mit, und die Anzeige weist darauf hin.

Daneben gibt es die **eigene Bedrohungsstufe** nach eurem Risikoprofil, siehe [Risikoprofil und Bewertung](docs/BEWERTUNG.md). Sie verändert die weltweite Stufe nicht.

Getrennt davon steht die **eigene Betroffenheit** aus Watchlist und Tenable, Regeln in `analysis.exposure`: „Sofort handeln“ bei nachweislich ausgenutzten Lücken in eigenen Produkten oder Systemen, „Prüfen“ bei möglichen oder kritischen Treffern und bei allem, was sich nicht prüfen ließ, etwa fehlenden Versionen oder einem Tenable-Abgleich, der älter als drei Tage ist. „Kein Treffer“ gilt nur für das, was hinterlegt oder gescannt ist.

Berichte, die nur aus der deutschen Nachrichtensuche stammen, zählen erst mit, wenn sie 30 Tage lang gelaufen ist. Google liefert rückwirkend vor allem frische Meldungen, das sähe sonst wie eine Angriffswelle aus. Als Land zählt auch ein Ort oder der Sitz einer bekannten Firma in der Überschrift. Weil eine eigene Suche deutschsprachige Medien erfasst, erscheinen Deutschland, Österreich und die Schweiz häufiger. Das ist kein Vergleich der Gefährdung.

## Datenquellen

Geprüft am 29.12.2026, NIST und BSI-Meldungen am 02.01.2027. Alle Quellen sind ohne Schlüssel abrufbar. Es werden nur Angaben aus dem 30-Tage-Fenster gespeichert, bei Berichten nur Überschrift, Datum und Link. Ausgenommen sind die Meldungen von NIST und BSI, sie bleiben zwölf Monate.

| Quelle | Nutzen | Bedingungen |
| --- | --- | --- |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Bestätigte Ausnutzung | US-Behörde |
| [NVD](https://nvd.nist.gov/) | CVE-Daten und CVSS | US-Behörde, keine Billigung dieser Anwendung durch die NVD. Die Nutzungsbedingungen ließen sich nicht automatisch abrufen und sollten einmal im Browser gelesen werden |
| [CVE List V5](https://github.com/CVEProject/cvelistV5) | Versionen, Updates, Übergangsmaßnahmen | [CVE-Nutzungsbedingungen](https://www.cve.org/Legal/TermsOfUse), © The MITRE Corporation |
| [FIRST EPSS](https://www.first.org/epss/) | Prognose der Ausnutzung, täglich gegen 13:30 UTC | Kostenfrei, Quellenangabe erbeten |
| [Microsoft MSRC](https://msrc.microsoft.com/update-guide/) | KB-Updates und Ausnutzung | Keine eigenen API-Bedingungen gefunden, nur Eigengebrauch |
| [Cisco](https://sec.cloudapps.cisco.com/security/center/publicationListing.x) | Herstellerwarnungen | Eigengebrauch |
| [FortiGuard](https://fortiguard.fortinet.com/psirt) | Herstellerwarnungen | Nur interne, nichtkommerzielle Nutzung |
| [GitHub Advisories](https://github.com/advisories) | Softwarepakete und korrigierte Versionen | CC BY 4.0, 60 Anfragen je Stunde |
| [BSI / CERT-Bund](https://wid.cert-bund.de/) | Deutschsprachige Warnungen | Nichtkommerziell, keine Spiegelung. Der Feed reicht nur wenige Tage zurück |
| [CERT-EU](https://cert.europa.eu/) | Europäische Warnungen | CC BY 4.0 |
| [NIST, Fristen für Kryptografie](https://csrc.nist.gov/projects/crypto-transitions) | Status und Fristen je Verfahren, als JSON. Das Format ist noch nicht endgültig (Schema 0.3.0). Ändert es sich, bleibt der letzte Stand stehen, und die Quelle zeigt einen Fehler | [US-Behörde](https://www.nist.gov/copyrights-disclaimers), Quellenangabe erbeten |
| [NIST CSRC](https://csrc.nist.gov/news) | Neue Veröffentlichungen. Ein Feed dafür fehlt, gelesen wird die Übersichtsseite | [US-Behörde](https://www.nist.gov/copyrights-disclaimers), Quellenangabe erbeten |
| [BSI, alle Meldungen](https://www.bsi.bund.de/DE/Service-Navi/Presse/Alle-Meldungen-News/alle-meldungen-news_node.html) | Meldungen und Empfehlungen. Der Presse-Feed des BSI enthält sie nicht, gelesen wird die Übersichtsseite | [Nichtkommerziell](https://www.bsi.bund.de/DE/Service/Nutzungsbedingungen/Nutzungsbedingungen_node.html), nur Überschrift und Link |
| [CERT.at](https://www.cert.at/de/services/feeds/) | Österreichische Warnungen und Tagesbericht | Auf der Seite der Feeds ist keine Lizenz genannt |
| [CERT-FR](https://www.cert.cyber.gouv.fr/) | Französische Warnungen und Hinweise mit CVE-Nummern. Überschrift und Zusammenfassung werden nach festen Regeln auf Deutsch gebildet | [Licence Ouverte 2.0](https://www.etalab.gouv.fr/licence-ouverte-open-licence/), Quelle und Datum nennen |
| [CERT@VDE](https://certvde.com/de/advisories/) | Warnungen zu Industrieanlagen und Steuerungen, CVE und Updates aus CSAF | Keine ausdrückliche Lizenz gefunden, die Dokumente sind mit TLP:WHITE gekennzeichnet |
| [AWS](https://aws.amazon.com/security/security-bulletins/) | Warnungen zu Amazon Web Services. Gespeichert werden nur Titel, CVE-Nummern und Link | Nur Eigengebrauch, keine Übernahme der Texte |
| [NHS England](https://digital.nhs.uk/cyber-alerts) | Britische Warnungen für das Gesundheitswesen, nur aus dem Feed | [Open Government Licence](https://www.nationalarchives.gov.uk/doc/open-government-licence/), „Information from NHS England, licenced under the current version of the Open Government Licence“ |
| [CERT-EU Analysen](https://cert.europa.eu/publications/threat-intelligence/) | Monatliche Lageberichte und Leitfäden | CC BY 4.0 |
| [TED](https://ted.europa.eu/) | IT-Vergaben öffentlicher Auftraggeber | Frei nachnutzbar, Website CC BY 4.0 |
| [BornCity](https://borncity.com/blog/) | Deutschsprachige Meldungen zu Sicherheitsvorfällen | Urheberrechtlich geschützt, nur Überschrift und Link |
| [CISA ICS Medical](https://www.cisa.gov/news-events/cybersecurity-advisories) | Warnungen zu Medizingeräten | Gemeinfrei (US-Behörde) |
| [Have I Been Pwned](https://haveibeenpwned.com/) | Datenpannen nach Aufnahme in den Katalog, ohne Personenbezug | CC BY 4.0, Quellenangabe mit Link |
| [SANS ISC](https://isc.sans.edu/) | Technische Analysen | CC BY-NC-SA 4.0, **nur nichtkommerziell** |
| [Ransomware.live](https://www.ransomware.live/) | Leak-Beobachtung | **Nur nichtkommerziell**, Quellenangabe Pflicht, höchstens ein Abruf in 30 Minuten |
| [RansomLook](https://www.ransomlook.io/) | Leak-Beobachtung | CC BY 4.0 |
| BleepingComputer, The Hacker News, Google News (englisch und deutsch) | Berichte | Überschrift und Link |

**ENISA** ist nicht angebunden: Die früheren Feeds liefern 404, und für Trends und Lageberichte gibt es keinen offiziellen maschinenlesbaren Ersatz.

Geprüft und nicht angebunden:

| Quelle | Grund |
| --- | --- |
| EuRepoC | Letzter Datenauszug vom 4. März 2025, für ein 30-Tage-Lagebild zu alt |
| Cloudflare Radar | Braucht einen eigenen API-Token |
| KonBriefing, Shadowserver | Redaktionelle Übersicht und Dashboard ohne Schnittstelle für diesen Zweck, unter **Einstellungen → Datenquellen** verlinkt |
| CIRCL Vulnerability-Lookup, OSV | Überschneiden sich weitgehend mit NVD, CVE List und GitHub Advisories |
| Debian Security Tracker | Sinnvoll für den Patch-Stand von Debian-Systemen, braucht aber einen Paketabgleich, den die Watchlist noch nicht kennt |

Wer Lagebild im Unternehmen einsetzt, sollte die Bedingungen von Ransomware.live, BSI, Fortinet, AWS und SANS ISC vorab klären. Einzelne Quellen lassen sich durch Entfernen aus `SOURCES` in `app.py` abschalten.

Einen einzelnen Eintrag, den Lagebild nicht lesen kann, überspringt es und nennt die Zahl bei der Quelle, bei Berichten, Sicherheitshinweisen und der CVE List. Ist mindestens die Hälfte unlesbar, gilt der Abruf als gescheitert.

## Sicherheit

- Ohne Anmeldung zeigt Lagebild nur die Anmeldeseite. Der Container ist nur über `127.0.0.1` erreichbar und nimmt nur freigegebene Hostnamen an.
- Datenbank und Suchindex sind als Ganzes mit AES-256 verschlüsselt ([SQLCipher](https://www.zetetic.net/sqlcipher/)), samt den Zugangsdaten für KI, Tenable und Microsoft. Passwort und Sitzungen stehen dort nur als Prüfwert.
- Das schützt Sicherungen, kopierte Dateien und ausgebaute Datenträger, solange der Schlüssel nicht dabei ist. Es schützt nicht vor jemandem, der den laufenden Rechner oder Docker beherrscht: Lagebild startet ohne Eingabe und muss den Schlüssel deshalb selbst lesen können. Dagegen hilft zusätzlich die Festplattenverschlüsselung des Rechners.
- Die Suchbegriffe, Einmalcodes und Passwörter erscheinen nicht im Protokoll.
- Für andere Rechner einen Reverse-Proxy mit https verwenden, siehe [Zugriff von anderen Rechnern](#zugriff-von-anderen-rechnern).
- Der Container läuft ohne Root-Rechte, mit schreibgeschütztem Dateisystem und ohne zusätzliche Rechte.
- Links auf Leak-Seiten, Magnet-Links und Screenshots werden beim Einlesen verworfen.
- Der Versionscheck fragt zweimal täglich bei GitHub nach, die macOS-App beim Start und alle sechs Stunden. Er nennt nichts über die Installation.
- Abrufe enthalten keine Angaben zu eigenen Produkten. Die Watchlist verlässt den Rechner nur, wenn du sie für einen KI-Endpunkt freigibst oder ein Verwalter eigene Daten für den [Zugang für KI-Programme](#ki-programme-anbinden-mcp).
- Benachrichtigungen nach außen sind aus, bis ein Verwalter einen Kanal einrichtet. Ohne die Freigabe „Einzelheiten mitsenden“ nennen sie nur Anzahl und Stufe. Was wohin geht, steht unter [Datenschutz](docs/TECHNIK.md#datenschutz).

| Variable | Standard | Bedeutung |
| --- | --- | --- |
| `LAGEBILD_HOST`, `LAGEBILD_PORT` | `127.0.0.1`, `64411` | Adresse des Servers |
| `LAGEBILD_DATA` | Projektordner, im Container `/data`, in der macOS-App `~/Library/Application Support/DarkPulse` | Ordner der Datenbank |
| `LAGEBILD_KEY_FILE` | `~/.lagebild/datenbank.key`, im Container `/schluessel/datenbank.key` | Schlüssel der Datenbank, auch als Docker-Secret möglich (64 Zeichen, 0 bis 9 und a bis f) |
| `LAGEBILD_NUR_LOKAL` | leer, mit Docker Compose `1` | `1` bestätigt, dass der Port nur auf diesem Rechner offen ist. Sonst braucht die Einrichtung den Code aus dem Protokoll |
| `LAGEBILD_PUBLIC_HOST` | leer, nur mit Docker Compose | Zusätzlich freigegebener Name für den Zugriff über einen Reverse-Proxy |
| `LAGEBILD_ALLOWED_HOSTS` | `127.0.0.1:Port,localhost:Port` | Freigegebene Hostnamen |
| `LAGEBILD_INTERVAL` | `15` | Minuten zwischen zwei automatischen Abrufen, `0` schaltet sie ab |
| `LAGEBILD_VERSIONSCHECK` | leer | `0` schaltet die Frage nach einer neueren Version ab |
| `LAGEBILD_VERSION` | `latest`, nur mit Docker Compose | Version des Images |
| `LAGEBILD_BROWSER` | `1`, im Container `0` | Browser beim Start öffnen |

## Entwicklung

```bash
python3 -m venv .venv && .venv/bin/python -m pip install --require-hashes --only-binary :all: -r requirements.txt
.venv/bin/python -m unittest
```

Die macOS-App baut `macos/bauen.sh` auf einem Mac mit den Command Line Tools, `macos/pruefen.sh dist/DarkPulse-….dmg` prüft das Ergebnis.

Bei jedem Pull Request prüft GitHub die Tests mit Python 3.9 und 3.15, das JavaScript, den Start des Containers, das Helm-Chart in einem Cluster und die macOS-App auf Apple-Chip und Intel. Ein Release entsteht so: in [CHANGELOG.md](CHANGELOG.md) einen Abschnitt `## 1.0.6 (Datum)` ergänzen, in `VERSION`, `charts/darkpulse/Chart.yaml` und den beiden Helm-Befehlen hier die Version anpassen, mergen, dann das Tag `v1.0.6` auf `main` setzen und hochladen. Abschnitte mit „(mit 1.0.6 erschienen)“ kommen mit in den Release-Text. GitHub prüft alles noch einmal, baut das Image für amd64 und arm64, das Helm-Chart und die macOS-App und veröffentlicht das Release. Das Secret `UPDATE_SIGNING_KEY` signiert die App für Updates. Geht es verloren, braucht die App einen neuen Schlüssel, und alle müssen einmal von Hand aktualisieren. Damit Apple die App beglaubigt, braucht das Repository die Secrets, die oben in [release.yml](.github/workflows/release.yml) stehen.

Datenbank, Schnittstellen und Grenzen beschreibt [docs/TECHNIK.md](docs/TECHNIK.md), neue Widgets [docs/DASHBOARD.md](docs/DASHBOARD.md), Funktionen und Designs [docs/EINSTELLUNGEN.md](docs/EINSTELLUNGEN.md), den Arbeitsstand [docs/ENTWICKLUNG.md](docs/ENTWICKLUNG.md).

`tafeln.py` prüft Dashboards, `profil.py` das Risikoprofil, `risiko.py` bewertet, `archiv.py` wertet Zeiträume und Gruppen aus, `empfehlungen.py` liest die Fristen von NIST, `regeln.py` und `melden.py` erzeugen und versenden Hinweise, `massnahmen.py` und `berichte.py` regeln Maßnahmen, Briefings und Berichte. In der Oberfläche gehören dazu `raster.js`, `widgets.js`, `profil.js`, `radar.js`, `hinweise.js`, `verlauf.js`, `massnahmen.js` (Liste und Board), `aufgabe.js` (einzelne Maßnahme) und das Register `widgets.json`. `funktionen.py`, `funktionen.js` und `funktionen.json` regeln die persönliche Auswahl, `leiste.js` baut Kopf und Menü, `einstellungen.js` die Einstellungen.

`app.py` enthält Datenbank, Abruf und Webserver, `datenbank.py` die Verschlüsselung, `konto.py` die Prüfung des Admin-Passworts, `marke.py` Personalisierung und Farben des Icons, `sources.py` die Parser, `deutsch.py` die Regeln für deutsche Überschriften, `wichtig.py` die Wichtigkeit von Meldungen, `suche.py` den Volltextindex, `ketten.py` die Regeln der Lieferketten, `eigene.py` die Regeln der eigenen Lieferantenliste, `analysis.py` die Auswertungsregeln, `pdf.py` den PDF-Export, `ki.py` den KI-Anschluss, `tenable.py` die Verbindung zum Security Center und `entra.py` die Anmeldung bei Microsoft. Die Oberfläche besteht aus `index.html`, `login.html`, `login.js`, `sprache.js`, `englisch.js`, `style.css`, `app.js`, `symbole.js` (eigene Symbole) und `theme.js` (Aussehen). Alle Texte stehen auf Deutsch im Programm. `englisch.js` ist das Wörterbuch, `sprache.js` und `sprache.py` übersetzen damit beim Anzeigen und im PDF. Wer einen Text ändert, ergänzt den Eintrag, sonst schlägt `LanguageTest` fehl.

---

Eine Entwicklung von [WerkWorks](https://werkworks.de).
