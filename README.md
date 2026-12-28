# DarkPulse · Lagebild

Deutschsprachiger Überblick für die tägliche IT-Sicherheitsarbeit, lokal betrieben, auf Wunsch mit Anmeldung über Microsoft Entra ID. Lagebild sammelt CVEs, bestätigte Ausnutzung, Herstellerhinweise, Ransomware-Meldungen und Presseberichte der letzten 30 Tage und gleicht sie mit den eigenen Produkten ab.

## Start mit Docker

```bash
docker compose up -d --build
```

Danach <http://127.0.0.1:64411> öffnen. Beim ersten Start lädt Lagebild die letzten 30 Tage selbst nach. Das dauert zwei bis drei Minuten, der Fortschritt steht oben rechts. Danach aktualisiert sich Lagebild alle 15 Minuten selbst, siehe [Automatischer Abruf](#automatischer-abruf). **Alles aktualisieren** startet einen Abruf sofort.

| Aufgabe | Befehl |
| --- | --- |
| Status und Protokoll | `docker compose ps`, `docker compose logs -f` |
| Anhalten | `docker compose down` (die Daten bleiben erhalten) |
| Neue Programmversion | `docker compose up -d --build` |
| Anderer Port | `LAGEBILD_PORT=8080 docker compose up -d` |
| Anderer Takt | `LAGEBILD_INTERVAL=60 docker compose up -d` (Minuten, mindestens 15, `0` schaltet den automatischen Abruf ab) |
| Daten samt Watchlist sichern | `docker compose cp lagebild:/data/aktuell.sqlite sicherung.sqlite` (vorher `docker compose stop`) |

Alle Daten liegen im Volume `lagebild_daten`. `docker compose down -v` löscht es samt Watchlist.

### Vorhandene Datenbank übernehmen

```bash
docker compose create --build
docker compose cp aktuell.sqlite lagebild:/data/aktuell.sqlite
docker compose run --rm --user root --cap-add CHOWN --entrypoint chown lagebild lagebild:lagebild /data/aktuell.sqlite
docker compose up -d
```

## Start ohne Docker

`Start.command` doppelklicken oder `python3 app.py` ausführen. Nötig sind Python 3.9 oder neuer und `curl`, weitere Pakete nicht. Die Daten liegen dann in `aktuell.sqlite` im Projektordner.

## Funktionen

- **Übersicht:** Einstieg mit Weltkarte und Säulen der Angriffe je Tag. Ein Klick auf Land oder Säule schlüsselt weiter auf: Gruppen, Branchen, Länder, einzelne Vorfälle, von dort in Radar oder Meldungen. Gezählt werden wahlweise gebündelte Ransomware-Vorfälle, meist unbestätigte Behauptungen der Täter, oder Presseberichte, nie beides zusammen. Darunter Bedrohungsstufe mit offengelegter Berechnung, vier Kennzahlen zur Watchlist, Nachrichtenticker, Security Briefing und „Was ist neu?“ für die letzten 24 Stunden
- **Meldungen:** CVEs, Sicherheitshinweise und Berichte mit Filtern für CVSS, EPSS, KEV, Patch-Status, Branche, Land und Watchlist, dazu Weltkarte mit drei Ebenen und Zeitregler. Der Zeitraum lässt sich auf **Heute**, **Gestern** oder einen einzelnen Tag stellen, auch per Klick in den Tagesverlauf
- **Ransomware:** gebündelte Vorfälle nach Gruppe, Branche und Land mit Belegstatus, mit derselben Zeitraumauswahl
- **Tenable:** Abgleich mit dem eigenen Tenable Security Center: welche Systeme betroffen sind, wie dringend es ist, was ein Angreifer erreichen könnte und was zu tun ist
- **Auswertung:** Heatmap, Hersteller-Ranking, Datenpannen und Zero-Day-Tracker mit Belegen
- **KI:** optionale Zusammenfassungen über einen eigenen OpenAI-kompatiblen Endpunkt
- **Design:** Icon, Farben und Formen in sechs Varianten: Flux, Eclipse, Strix (Voreinstellung), Signal, Prism und Klassisch. Die Auswahl gilt je Browser
- **PDF-Export:** Kurzfassung für die Geschäftsführung und technische Übersicht für die IT-Leitung
- **Vollbild:** Ansicht für den Büromonitor, aktualisiert die Anzeige jede Minute. Mit eingeschalteter Anmeldung ist dort alle zwölf Stunden eine neue Anmeldung nötig

### Automatischer Abruf

Alle 15 Minuten startet ein Abruf. Jede Quelle wird dabei höchstens so oft angefragt, wie sie neue Daten veröffentlicht: Berichte und GitHub alle 15 Minuten, BSI, SANS ISC, Ransomware.live und RansomLook alle 30 Minuten, CISA, CVE List, Cisco, Fortinet, CERT-EU, CERT.at und Have I Been Pwned stündlich, NVD und Microsoft alle zwei Stunden, EPSS und die CERT-EU-Analysen alle vier Stunden. Die Abstände stehen in `PACE` und `COOLDOWN` in `app.py`.

„Neu“ und „Geändert“ bleiben 24 Stunden stehen.

### KI-Zusammenfassungen

Auf der Seite **KI** Adresse, Modell und bei Bedarf einen Schlüssel eintragen und einschalten. Die Adresse ist die Basis der Schnittstelle, meist mit `/v1` am Ende. Läuft das Modell auf demselben Rechner wie der Container, lautet der Rechnername `host.docker.internal`, bei Ollama also `http://host.docker.internal:11434/v1`.

- Nach jedem Abruf entsteht je Seite ein neuer Text, wenn sich deren Daten geändert haben. Das sind bis zu fünf Anfragen alle 15 Minuten.
- Gesendet werden Zählwerte, Überschriften, Schwachstellen, bekannte Datenpannen und Ransomware-Statistiken aus öffentlichen Quellen. **Angaben aus der Watchlist gehen nur mit, wenn das ausdrücklich eingeschaltet ist.** Namen, die nur auf Leak-Seiten stehen, gehen nie mit.
- Wer einen fremden Dienst nutzt, gibt Inhalte der Quellen an ihn weiter. Dafür gelten deren Bedingungen aus der Tabelle unten.
- Der Schlüssel liegt unverschlüsselt in `ki.json` neben der Datenbank, lesbar nur für den Besitzer. Lagebild sendet ihn nur an die eingetragene Adresse. Er gehört nicht zur Datensicherung mit `aktuell.sqlite`.
- KI-Texte sind gekennzeichnet und können Fehler enthalten. Antworten mit CVE-Nummern, die nicht in den Daten stehen, werden verworfen. Bedrohungsstufe, Briefing, Kennzahlen und PDF entstehen ohne KI.

### Watchlist

| Befund | Bedeutung |
| --- | --- |
| Bestätigt betroffen | Produkt passt, und die hinterlegte Version liegt im betroffenen Bereich des CVE-Datensatzes |
| Möglicher Treffer | Produkt passt, aber die Version fehlt oder ist nicht vergleichbar, oder es gibt nur eine Nennung im Text |
| Nicht betroffen | Die Version liegt laut Datensatz außerhalb aller Bereiche. Zählt nicht mit, bleibt aber filterbar |

„Nicht betroffen“ erscheint nur mit positivem Beleg im Datensatz. Nennt die Quelle keine passende Angabe, bleibt der Treffer „möglich“.

Bei Windows ist die Version der vollständige Build mit Revision, zum Beispiel `10.0.20348.2966` oder `20348.2966` aus `winver`. Der Build allein sagt nichts über den Patchstand.

### Anmeldung mit Microsoft Entra ID

Ohne Einrichtung gibt es keine Anmeldung: Wer die Adresse erreicht, sieht und ändert alles. Mit Anmeldung kommen nur eingeladene Personen hinein.

1. Im [Microsoft Entra Admin Center](https://entra.microsoft.com/) unter **App-Registrierungen** eine Anwendung anlegen, nur für Konten in diesem Organisationsverzeichnis.
2. Umleitungs-URI der Plattform **Web** eintragen. Lagebild zeigt sie unter **Zugang** an, lokal ist es `http://localhost:64411/login/antwort`. Ohne https erlaubt Microsoft nur `localhost`, nicht `127.0.0.1`.
3. Unter **Zertifikate & Geheimnisse** ein Clientgeheimnis anlegen und den **Wert** kopieren. Das Ablaufdatum notieren: Danach kommt niemand mehr hinein, bis ein neues eingetragen ist.
4. In Lagebild unter **Zugang** Mandanten-ID, Anwendungs-ID, Geheimnis und die eigene Mailadresse eintragen und sich anmelden. Erst wenn das gelingt, ist die Anmeldung eingeschaltet.
5. Weitere Personen mit ihrer Mailadresse einladen. Lagebild verschickt keine Mails, sondern öffnet einen fertigen Text im eigenen Mailprogramm.

| Rolle | Rechte |
| --- | --- |
| Mitglied | sieht alles, auch Funde auf eigenen Systemen, pflegt die Watchlist, startet Abrufe |
| Verwalter | richtet zusätzlich KI, Tenable und Anmeldung ein, lädt Personen ein und entfernt sie |

- Die Mailadresse zählt nur bei der ersten Anmeldung. Danach ist der Zugang an die Objekt-ID des Kontos gebunden, weil Adressen sich ändern und neu vergeben werden können.
- Gäste aus anderen Organisationen müssen in eurem Entra als Gast angelegt sein. Ein Verwalter bestätigt sie nach der ersten Anmeldung einmal.
- Einladungen gelten für den Mandanten, in dem sie ausgesprochen wurden. Wird Lagebild für einen anderen eingerichtet, beginnt die Liste neu.
- Eine Sitzung gilt zwölf Stunden. Wer in Lagebild entfernt wird, ist sofort draußen. Wird nur das Konto in Entra gesperrt, endet der Zugang spätestens mit der laufenden Sitzung.
- Ist die Anmeldung nicht mehr möglich, etwa wegen eines abgelaufenen Geheimnisses, schaltet dieser Befehl sie auf dem Rechner mit dem Container ab. Danach ist Lagebild bis zur erneuten Einrichtung offen, die Liste der Personen bleibt erhalten:

```bash
docker compose exec lagebild rm /data/login.json
```

### Zugriff von anderen Rechnern

Der Container nimmt Verbindungen nur vom eigenen Rechner an. Für andere kommt ein Reverse-Proxy mit https davor, der den Hostnamen weiterreicht. Beispiel für [Caddy](https://caddyserver.com/) auf demselben Rechner:

```text
lagebild.firma.example {
    reverse_proxy 127.0.0.1:64411
}
```

Im Proxy sollte zusätzlich die Zahl der Aufrufe von `/login` je Absender begrenzt sein, damit niemand mit massenhaften Versuchen die Anmeldung anderer ausbremst.

Den Namen freigeben, die passende Umleitungs-URI `https://lagebild.firma.example/login/antwort` in Entra ergänzen und die Anmeldung **vorher** lokal einrichten, sonst steht Lagebild offen im Netz:

```bash
LAGEBILD_PUBLIC_HOST=lagebild.firma.example docker compose up -d
```

Dauerhaft gehört die Variable in eine Datei `.env` neben `compose.yaml`.

### Abgleich mit Tenable Security Center

Für den eigenen Server im Netz (Security Center, früher Tenable.sc, ab Version 5.13), nicht für Tenable in der Cloud. Lagebild benutzt nur `GET /rest/currentUser` und die lesende Abfrage `POST /rest/analysis` und ändert dort nichts.

1. Im Security Center gibt ein Administrator einmalig API-Schlüssel frei (System → Configuration → Security).
2. Ein eigenes Konto **in der Organisation** anlegen, das Ergebnisse sehen, aber nichts verwalten darf, und dafür API-Schlüssel erzeugen. Administrator-Konten gehören zu keiner Organisation und sehen keine Ergebnisse.
3. In Lagebild unter **Tenable** Adresse und Schlüssel eintragen. Kennt der Rechner die ausstellende Stelle des Zertifikats nicht, zeigt Lagebild den SHA-256-Fingerabdruck. Diesen mit dem Zertifikat auf dem Server vergleichen und bestätigen. Vorher wird kein Schlüssel gesendet. Ändert sich das Zertifikat später, ist eine neue Bestätigung nötig.

| Dringlichkeit | Regel |
| --- | --- |
| Sofort handeln | Schwachstelle steht im CISA-KEV-Katalog, unabhängig vom Alter |
| Dringend | CVSS ab 9,0 oder EPSS ab 10 % |
| Einplanen | übrige CVEs der letzten 30 Tage mit CVSS ab 7,0, ohne NVD-Wert zählt die Einstufung von Tenable |

- Der Abgleich läuft stündlich, bei **Alles aktualisieren** und sobald eine gefundene CVE neu als dringend gilt.
- Ältere Schwachstellen außerhalb des KEV-Katalogs bleiben im Security Center. Akzeptierte Risiken und Funde ohne CVE, etwa ein veraltetes Betriebssystem, sind nicht enthalten.
- Kein Eintrag heißt nicht „sicher“: Tenable findet nur, was gescannt wird und wofür es eine Prüfung gibt.
- Findet Tenable auf einem eigenen System eine Schwachstelle, die CISA in den letzten 30 Tagen in den Katalog aufgenommen hat, hebt das die Bedrohungsstufe auf mindestens Hoch.
- Schlüssel liegen in `tenable.json`, Systemnamen, IP-Adressen und Funde in der Datenbank, beides unverschlüsselt. Damit gehören sie auch zur Datensicherung mit `aktuell.sqlite`. An die KI gehen sie nie. Das PDF für die IT-Leitung nennt die fünf dringendsten Systeme, die Kurzfassung nur Zahlen.

### Bedrohungsstufe

Die Stufe ist ein gewichteter Mittelwert aus sechs Faktoren mit je 0 bis 100 Punkten. Die Regeln stehen in `analysis.threat`, geprüfte Beispiele in `test_lagebild.ThreatTest`.

| Faktor | Gewicht | Punkte |
| --- | --- | --- |
| Neue KEV-Einträge in 7 Tagen | 30 | 5 je Eintrag |
| CVEs mit EPSS ab 10 % | 20 | 1 je CVE |
| Ransomware-Vorfälle | 25 | Vergleich mit den 23 Tagen davor |
| Berichte über Angriffe und Ausnutzung | 15 | Vergleich mit den 23 Tagen davor |
| Kritische CVEs | 10 | Vergleich mit den 23 Tagen davor |
| Eigene Watchlist, falls gefüllt | 40 | 100, wenn ein eingesetztes Produkt nachweislich ausgenutzt wird |

Niedrig unter 30, Erhöht ab 30, Hoch ab 55, Kritisch ab 75. Fehlen aktuelle Daten für mehr als 30 % der Gewichtung oder der KEV-Katalog, lautet die Stufe „Unbekannt“. Ein nachweislich betroffenes und ausgenutztes Produkt hebt sie auf mindestens Hoch, ebenso ein entsprechender Fund von Tenable. Die Schwellen sind gesetzt und nicht statistisch hergeleitet.

## Datenquellen

Geprüft am 28.12.2026. Alle Quellen sind ohne Schlüssel abrufbar. Es werden nur Angaben aus dem 30-Tage-Fenster gespeichert, bei Berichten nur Überschrift, Datum und Link.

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
| [CERT.at](https://www.cert.at/de/services/feeds/) | Österreichische Warnungen und Tagesbericht | Auf der Seite der Feeds ist keine Lizenz genannt |
| [CERT-EU Analysen](https://cert.europa.eu/publications/threat-intelligence/) | Monatliche Lageberichte und Leitfäden | CC BY 4.0 |
| [Have I Been Pwned](https://haveibeenpwned.com/) | Datenpannen nach Aufnahme in den Katalog, ohne Personenbezug | CC BY 4.0, Quellenangabe mit Link |
| [SANS ISC](https://isc.sans.edu/) | Technische Analysen | CC BY-NC-SA 4.0, **nur nichtkommerziell** |
| [Ransomware.live](https://www.ransomware.live/) | Leak-Beobachtung | **Nur nichtkommerziell**, Quellenangabe Pflicht, höchstens ein Abruf in 30 Minuten |
| [RansomLook](https://www.ransomlook.io/) | Leak-Beobachtung | CC BY 4.0 |
| BleepingComputer, The Hacker News, Google News | Berichte | Überschrift und Link |

**ENISA** ist nicht angebunden: Die früheren Feeds liefern 404, und für Trends und Lageberichte gibt es keinen offiziellen maschinenlesbaren Ersatz.

Geprüft und nicht angebunden:

| Quelle | Grund |
| --- | --- |
| EuRepoC | Letzter Datenauszug vom 4. März 2025, für ein 30-Tage-Lagebild zu alt |
| Cloudflare Radar | Braucht einen eigenen API-Token |
| KonBriefing, Shadowserver | Redaktionelle Übersicht und Dashboard ohne Schnittstelle für diesen Zweck, unter „Quellen“ verlinkt |
| CIRCL Vulnerability-Lookup, OSV | Überschneiden sich weitgehend mit NVD, CVE List und GitHub Advisories |
| Debian Security Tracker | Sinnvoll für den Patch-Stand von Debian-Systemen, braucht aber einen Paketabgleich, den die Watchlist noch nicht kennt |

Wer Lagebild im Unternehmen einsetzt, sollte die Bedingungen von Ransomware.live, BSI, Fortinet und SANS ISC vorab klären. Einzelne Quellen lassen sich durch Entfernen aus `SOURCES` in `app.py` abschalten.

## Sicherheit

- Ohne eingerichtete Anmeldung ist Lagebild für jeden offen, der die Adresse erreicht. Der Container ist deshalb nur über `127.0.0.1` erreichbar und nimmt nur freigegebene Hostnamen an.
- Mit Anmeldung liegen das Geheimnis in `login.json` und die Sitzungen nur als Prüfsumme in der Datenbank. Ist `login.json` beschädigt, bleibt der Zugang gesperrt.
- Für andere Rechner einen Reverse-Proxy mit https verwenden, siehe [Zugriff von anderen Rechnern](#zugriff-von-anderen-rechnern).
- Der Container läuft ohne Root-Rechte, mit schreibgeschütztem Dateisystem und ohne zusätzliche Rechte.
- Links auf Leak-Seiten, Magnet-Links und Screenshots werden beim Einlesen verworfen.
- Abrufe enthalten keine Angaben zu eigenen Produkten. Die Watchlist verlässt den Rechner nur, wenn du sie für einen KI-Endpunkt freigibst.

| Variable | Standard | Bedeutung |
| --- | --- | --- |
| `LAGEBILD_HOST`, `LAGEBILD_PORT` | `127.0.0.1`, `64411` | Adresse des Servers |
| `LAGEBILD_DATA` | Projektordner, im Container `/data` | Ordner der Datenbank |
| `LAGEBILD_PUBLIC_HOST` | leer, nur mit Docker Compose | Zusätzlich freigegebener Name für den Zugriff über einen Reverse-Proxy |
| `LAGEBILD_ALLOWED_HOSTS` | `127.0.0.1:Port,localhost:Port` | Freigegebene Hostnamen |
| `LAGEBILD_INTERVAL` | `15` | Minuten zwischen zwei automatischen Abrufen, `0` schaltet sie ab |
| `LAGEBILD_BROWSER` | `1`, im Container `0` | Browser beim Start öffnen |

## Entwicklung

```bash
python3 -m unittest
```

`app.py` enthält Datenbank, Abruf und Webserver, `sources.py` die Parser, `analysis.py` die Auswertungsregeln, `pdf.py` den PDF-Export, `ki.py` den KI-Anschluss, `tenable.py` die Verbindung zum Security Center und `entra.py` die Anmeldung bei Microsoft. Die Oberfläche besteht aus `index.html`, `login.html`, `style.css`, `app.js` und `theme.js`. Ein weiteres Design braucht einen Eintrag in `THEMES`, einen Block `[data-theme=…]` in `style.css` und ein SVG in `icons/`, das auch in `STATIC` in `app.py` steht.
