# Änderungen

## 1.0.9 (02.01.2027)

**Vor dem Update** Datenbank und Schlüssel sichern, siehe [README](README.md#sichern). Die Daten bleiben erhalten.

**Zurückwechseln** auf 1.0.8 geht. Zugänge für KI-Programme ruhen dann und gelten nach dem nächsten Update weiter. Wer sie nicht behalten will, widerruft sie vorher.

- **Zugang für KI-Programme (MCP):** Claude Code und andere Programme lesen die Lage direkt aus Lagebild, mit zwölf Werkzeugen und immer nur lesend. Der Zugang ist aus, bis ein Verwalter ihn unter **Einstellungen → KI-Programme** einschaltet, siehe [README](README.md#ki-programme-anbinden-mcp).
- **Persönliche Schlüssel:** Jede Person legt eigene Zugänge an, gültig 30, 90 oder 365 Tage und jederzeit widerrufbar. Bei Konten von Microsoft ruht ein Zugang, wenn die letzte Anmeldung länger als sieben Tage her ist.
- **Eigene Daten nur mit zweiter Freigabe:** Watchlist, Lieferanten, Maßnahmen und eigene Risiken liest ein KI-Programm erst, wenn ein Verwalter das erlaubt und der Zugang dafür angelegt wurde. Was es liest, geht meist an dessen Anbieter.
- **Noch nicht möglich:** Konnektoren auf claude.ai oder in ChatGPT, sie verlangen eine Anmeldung über OAuth.
- **Korrigiert:** In der englischen Oberfläche blieben einige Angaben mit einem Datum im September deutsch.

## 1.0.8 (02.01.2027)

**Vor dem Update** Datenbank und Schlüssel sichern, siehe [README](README.md#sichern). Die Daten bleiben erhalten.

**Zurückwechseln** auf 1.0.7 geht. Wer das neue Widget „Fristen von NIST und BSI“ auf ein Dashboard gelegt hat, entfernt es vorher, denn die ältere Fassung kennt es nicht.

- **Empfehlungen von NIST und BSI:** Eine neue Seite und ein Widget zeigen Fristen und Empfehlungen zu Kryptografie, etwa das Ende von P-256 und Ed25519 nach 2027 und den Rat des BSI zu mindestens 384 Bit. Jede Empfehlung nennt Geltung, Einschränkungen und Quelle. Eine Maßnahme ist einen Klick entfernt, bei festem Datum mit Frist.
- **Fristen direkt von NIST:** Der Stand je Verfahren kommt zweimal täglich aus dem Katalog von NIST. Ändert NIST etwas, stehen das frühere Datum und ein Hinweis dabei.
- **Neue Meldungen beider Stellen** erscheinen automatisch als Überschrift mit Link und bleiben zwölf Monate. Damit sind es 30 Quellen.
- **Modul abschaltbar:** In den Profilen „Minimal“ und „Management“ ist es aus, sonst an.

## 1.0.7 (01.01.2027)

**Vor dem Update** Datenbank und Schlüssel sichern, siehe [README](README.md#sichern). Die Daten bleiben erhalten. Die Nummer 1.0.6 ist nicht erschienen.

**Zurückwechseln** auf 1.0.5 geht. Die macOS-App verlangt dann wieder ein Passwort. Wer sie erst mit 1.0.7 eingerichtet hat, kennt keines und setzt es mit `start.py passwort`, wie im README zu 1.0.5 beschrieben.

- **macOS-App ohne Anmeldung:** Sie öffnet sich direkt. Andere Benutzer und Programme auf demselben Mac kommen trotzdem nicht an die Seite, denn das Fenster weist sich bei jedem Start neu aus. Das bisherige Admin-Konto behält Namen und Daten. Die Anmeldung mit Microsoft und weitere Personen gibt es nur noch auf dem Server. Wer sie in der App genutzt hat, sieht dort jetzt Einstellungen und Dashboards des Admin-Kontos.
- **Personalisierung des Servers:** Verwalter legen unter **Einstellungen → Personalisierung** Name, Begrüßung, Logo und eigene Farben für alle fest, auch für die Anmeldeseite. Alle übrigen Farben entstehen daraus und bleiben gut lesbar, siehe [Einstellungen](docs/EINSTELLUNGEN.md#personalisierung-des-servers).
- **KI-Prompts bearbeiten:** Die Grundregeln und der Auftrag je Seite stehen unter **Einstellungen → KI** und lassen sich anpassen, mit einem Weg zurück zur Vorgabe. „Prompt anpassen“ unter jedem KI-Text führt direkt hin.
- **Neues Icon:** Es gibt nur noch eines. Es nimmt die Farben des gewählten Designs an, im Kopf, im Browser-Tab, auf der Anmeldeseite und im Dock. Die eigene Auswahl des App-Icons entfällt.
- **Kreis der Quellen:** Rechts im Seitenkopf steht wieder der große Kreis mit einem Stück je Quelle, jetzt in allen Designs. Er zeigt Fortschritt und Zahl der Quellen, gescheiterte stechen rot heraus, ein Klick startet den Abruf.
- **Icons für alle Kategorien:** Jede Branche, Angriffsart, Region und Schwachstellenart hat jetzt ein Icon.

## 1.0.5 (31.12.2026)

**Neue Zählung:** Die Nummern beginnen wieder bei 1.0. Diese Fassung ist neuer als 2.0.0, 2.0.1 und 2.6.0 und enthält alles aus ihnen: eigene Dashboards, Risikoprofil und eigene Bedrohungsstufe, Branchenradar, Hinweise nach Regeln, Maßnahmen, Berichte, Helm-Chart, macOS-App und Mitteilungen. Die früheren Einträge stehen im [Changelog](CHANGELOG.md).

**Vor dem Update** Datenbank und Schlüssel sichern, siehe [README](README.md#sichern). Die Daten bleiben erhalten. Von 2.0.1 oder älter aus lädt der erste Abruf die NVD-Daten der letzten 30 Tage einmal neu.

**Zurückwechseln:** Ältere Fassungen öffnen die Datenbank, verlieren aber beim Speichern einer Maßnahme deren neue Angaben, siehe [Technik](docs/TECHNIK.md). Dafür ist die Sicherung da.

**Neue Oberfläche:** Menü links statt oben, ein ruhigeres Design und alle Einstellungen an einem Ort. Wer Lagebild schon nutzt, behält alle Funktionen, Dashboards und das selbst gewählte Design. Wer nie eines gewählt hat, sieht jetzt Graphite.

- **Module und Funktionen:** Jede Person schaltet ab, was sie nicht braucht, bis hinunter zu einzelnen Teilen wie Kommentaren oder Wiedervorlagen. Daten bleiben erhalten. Sechs Arbeitsprofile von „Minimal“ bis „Vollständig“ geben einen Ausgangspunkt, eigene lassen sich speichern. Neue Konten beginnen mit „Standard“, siehe [Einstellungen](docs/EINSTELLUNGEN.md).
- **Seitenleiste:** einklappbar, mit Favoriten, eigener Reihenfolge, ausblendbaren Menüpunkten und wählbarer Startseite. Auf dem Handy öffnet sie sich über der Seite.
- **Einstellungen:** Sprache, Design, Navigation, Maßnahmen, Benachrichtigungen, Datenquellen, Tenable, Kanäle, KI und Zugang auf einer Seite mit Suche. Alte Adressen wie `#ki` oder `#zugang` führen dorthin.
- **Designs:** Graphite, Slate, Sage, Carbon und das helle Paper, wahlweise nach der Einstellung des Geräts. Dazu Akzentfarbe, Dichte und ein eigenes App-Icon, unabhängig vom Farbschema. Die sechs früheren Designs stehen unter „Weitere Designs“. Die Auswahl gilt jetzt je Konto statt je Browser.
- **Maßnahmen:** Tabelle mit wählbaren Spalten, Schnellfilter wie „Meine Aufgaben“, Schnellerfassung, Detailansicht neben der Liste und auf Wunsch ein Kanban-Board. Maßnahmen entstehen jetzt auch aus Hinweisen, übernehmen Empfehlung und Quelle und warnen vor Doppeltem. An Meldung, CVE, Hinweis und Risiko steht, was dazu schon läuft.
- **Zuweisen an Konten:** Verantwortliche lassen sich aus den Konten wählen. Frei eingetragene Namen bleiben möglich.
- **Mitteilungen** in acht statt zwei Arten, etwa für kritische Schwachstellen, eigene Lieferanten und überfällige Maßnahmen.
- **Versionscheck:** Lagebild fragt zweimal täglich nach, ob es eine neuere Version gibt, und zeigt Verwaltern einen Hinweis. Welche Version läuft, steht jetzt unten auf jeder Seite. Abschalten lässt sich das mit `LAGEBILD_VERSIONSCHECK=0`.
- **Update aus der macOS-App:** **Nach Updates suchen …** lädt die neue Fassung, prüft ihre Signatur, sichert die Datenbank und startet neu. Wer noch 2.6.0 nutzt, ersetzt die App einmal von Hand, siehe [Aktualisieren](README.md#aktualisieren).
- **macOS-App:** „Daten sichern …“ konnte manchmal ohne Meldung hängen bleiben, ohne eine Datei anzulegen. Das ist behoben.
- **Länderflaggen** vor den Ländernamen in Listen, Karten und Meldungen, in Auswahlfeldern dahinter. Windows zeigt in Chrome und Edge statt der Flagge den Ländercode, etwa „DE“.
- **Katalog der Widgets:** Eine Skizze zeigt, wie jedes Widget aussieht, statt einer orangenen Fläche. Ein Klick neben das Fenster schließt ihn.

## 2.6.0 (frühere Zählung, 31.12.2026)

Enthält auch die Versionen 2.1.0 bis 2.5.0, die nicht einzeln erschienen sind: eigene Dashboards, Risikoprofil und eigene Bedrohungsstufe, Branchenradar, Hinweise nach Regeln, Angreifergruppen, Maßnahmen und Berichte.

**Vor dem Update** Datenbank und Schlüssel sichern, siehe [README](README.md#sichern). Der erste Abruf danach lädt die NVD-Daten der letzten 30 Tage einmal neu. Es gibt mehr mögliche Treffer als bisher, und die eigene Bedrohungsstufe kann sich gegenüber Vorabständen einmal verschieben.

- **Drei Wege zum Start:** neben Docker jetzt auch ein [Helm-Chart](README.md#start-mit-helm) für Kubernetes und eine [macOS-App](README.md#start-als-macos-app) mit eigenem Fenster und Symbol in der Menüleiste, für Apple-Chips und Intel.
- **Mitteilungen** bei neuen wichtigen Meldungen, auch ohne eigene Regel, in der macOS-App und im Browser. Läuft die Anmeldung ab, sagt eine letzte Mitteilung Bescheid.
- **Schneller bei Änderungen:** Nach dem Speichern des Risikoprofils wird nur neu berechnet, was davon abhängt. Während eines Abrufs gilt der letzte fertige Stand.
- **Übersichtliche Navigation:** vier Menüpunkte und drei Menüs statt einer langen Zeile.
- **Sichern im Betrieb:** `python app.py sicherung ZIEL` schreibt eine vollständige, geprüfte und verschlüsselte Kopie der Datenbank, siehe [README](README.md#sichern).
- **Störung im Vollbild:** Kommen keine neuen Daten an, steht oben der letzte Datenstand mit dem Grund.
- **Länderliste** auf der Startseite immer neben der Weltkarte, auch mit der Tastatur bedienbar.
- **Neue Dokumentation** zu [Dashboards](docs/DASHBOARD.md), [Bewertung](docs/BEWERTUNG.md) und [Technik](docs/TECHNIK.md).

Nach einer Prüfung des ganzen Programms behoben:

- **Quellen:** Ein beschädigtes Zeichen in einer Meldung legt keine Quelle mehr lahm. Schwachstellen, die zuerst über die CVE List kamen, erhalten ihre NVD-Bewertung. Dafür lädt der erste Abruf nach dem Update die NVD-Daten der letzten 30 Tage einmal neu. Wartezeiten der Anbieter gelten auch nach einem gescheiterten Abruf. Ein unlesbarer Eintrag hält die übrigen nicht mehr auf, hängende Einzelhinweise blockieren höchstens zehn Minuten, und eine nachgehende Uhr löscht nichts Neues.
- **Watchlist:** Versionen wie „8.0 U3“ gelten als nicht prüfbar statt als „Kein Treffer“. Wer eine Version ergänzt, behält Kritikalität und Art. Nennt die NVD nur eine Vorabversion oder ein Update, ist die fertige Version ein möglicher, kein bestätigter Treffer. „Bis 7.6“ schließt 7.6.3 nicht mehr aus, auch das ist jetzt ein möglicher Treffer.
- **Lieferanten:** „Mueller“ und „Müller“ gelten als derselbe Name. Tabellen enthalten alle Lieferanten. „keiner“ unter Ersatz zählt nicht mehr als Ersatz. Zugeordnete Firmen mit kurzem Namen erscheinen als Frage, wenn eine Schlagzeile sie nennt. Nach „Falsche Firma“ öffnet ein stärkerer Beleg einen neuen Fall. Gelöschte Lieferanten verschwinden auch aus dem Verlauf, und das Formular fragt nach, bevor ein Eintrag zu einer anderen Firma wird.
- **Eigene Bedrohungsstufe:** Ein Vorfall zählt nur einmal, auch wenn ihn Berichte verschieden nennen. Veraltete oder leere Daten aus Tenable stehen als Lücke da und beenden kein Risiko mehr als „behoben“. Der Verlauf vergleicht alle Risiken, und das Archiv verliert nach 30 Tagen keine Angaben mehr. Bestätigte Treffer ohne CVSS-Wert zählen mit. Mehrere Sicherheitshinweise zu einem wichtigen Namen sind ein Risiko, ohne Mindestwert. „Nicht betroffen“ geht einem wichtigen Namen vor. Was nur Tenable kannte und nicht mehr meldet, heißt „Nicht mehr gemeldet“. Fehlen Daten von zu vielen Tagen, gibt es keinen Vergleich. Die Punkte gelten ab jetzt nach Fassung 2, ältere Tage sind gekennzeichnet.
- **Mitteilungen im Browser:** Auch der allererste Hinweis meldet sich, mehrere Tabs melden nicht doppelt, und nach einer zurückgespielten Sicherung bleibt nichts stumm.
- **Automatischer Abruf:** `LAGEBILD_INTERVAL=0` schaltet auch den ersten Abruf bei leerer Datenbank ab.
- **Hinweise:** Die Ruhezeit gilt auch für neue Versuche. Für bestätigte Hinweise und auf ausgeschalteten Kanälen entfällt, was noch wartet. Lehnt der Mailserver einzelne Empfänger ab, steht das beim Hinweis.
- **Oberfläche:** Ein Rechtsklick auf den Griff eines Widgets blockiert das Dashboard nicht mehr. Angefangene Eingaben überstehen eine Aktualisierung. Der Vergleich zur Vorwoche zählt nur volle Tage.
- **Sicherheit:** Unter dem öffentlichen Namen nimmt der Server Änderungen nur über https an. Mitglieder sehen auch im PDF keine Fehlertexte von Tenable. Verschleiert geschriebene Rechnernamen gelten nicht mehr als eigenes Netz. Der Webserver begrenzt Verbindungen und Wartezeit.

## 2.5.0 (frühere Zählung, mit 2.6.0 erschienen)

- **Maßnahmen** aus Meldungen, Schwachstellen und Risiken, mit Verantwortlichen, Frist, Wiedervorlage, Kommentaren und Verlauf. Ein akzeptiertes Risiko braucht eine Begründung.
- **Sechs persönliche Briefings** aus den eigenen Daten, nach festen Regeln und ohne KI. Zusammenfassen darf sie nur ein Modell im eigenen Netz.
- **Berichtsvorlagen** für Geschäftsführung, CISO, IT-Leitung, Informationssicherheit, DORA, NIS2, ISO 27001 und die eigene Branche, als PDF und JSON, dazu Tabellen für Excel.

## 2.4.0 (frühere Zählung, mit 2.6.0 erschienen)

- **Angreifergruppen:** Profil je Gruppe mit Aktivität, Branchen, Ländern, Belegstatus und eigener Relevanz. Gruppen lassen sich beobachten.
- **Verlauf:** eigene und weltweite Stufe je Tag, Dauer offener Risiken, Vergleich zweier Stichtage. „Behoben“ steht nur dort, wo die Daten es belegen.
- **Abhängigkeiten:** wie stark ihr an einem Lieferanten hängt, Konzerne mit mehreren Lieferanten und auslaufende Verträge.

## 2.3.0 (frühere Zählung, mit 2.6.0 erschienen)

- **Persönliche Relevanz** von 0 bis 100 an jeder Schwachstelle, Meldung und jedem Vorfall, mit Begründung, Filter und Sortierung. CVSS und EPSS bleiben getrennt sichtbar.
- **Wichtige Namen und Firmen:** frei eintragen, was euch besonders betrifft. Treffer steigen nach oben und tragen den Namen als Markierung.
- **„Was betrifft uns wirklich?“** fasst die wichtigsten eigenen Risiken mit Maßnahme und Quellen zusammen.
- **Branchenradar** für 7 bis 365 Tage, soweit Daten vorliegen.
- **Hinweise** nach eigenen Regeln mit UND und ODER, Ruhezeit und Eskalation, auf Wunsch per Browser, E-Mail, Teams oder Webhook.

## 2.2.0 (frühere Zählung, mit 2.6.0 erschienen)

- **Risikoprofil** mit Gewichten für Branchen, Länder, Angriffsarten und eigene Technik, dazu zehn Vorlagen, die sich vor dem Übernehmen ansehen lassen.
- **Eigene Bedrohungsstufe** neben der weltweiten, mit offengelegter Berechnung, Veränderung und Datenlücken.

## 2.1.0 (frühere Zählung, mit 2.6.0 erschienen)

- **Eigene Dashboards:** Widgets verschieben, vergrößern und einstellen, mit Maus, Finger oder Tastatur. Die bisherige Startseite ist die Standardvorlage.
- **Neun Vorlagen** von Executive bis Wallboard, Export und Import, Vollbild mit automatischem Wechsel.

## 2.0.1 (frühere Zählung, 30.12.2026)

- **Wichtige Meldungen auf der Startseite:** die zehn neuesten Vorfälle mit hoher Wichtigkeit, bewertet nach betroffenem Bereich (etwa Krankenhäuser, Verkehr, Wirtschaft), Folge, Zahl der Betroffenen, Nähe und Belegen.
- **Lesbare Texte auf jeder Bildschirmgröße:** Wörter in Dialogen, Tabellen und Karten reißen nicht mehr auseinander, auf dem Handy ragt nichts mehr über den Rand.
- Python 3.15 im Container.

## 2.0.0 (frühere Zählung, 30.12.2026)

Die erste veröffentlichte Version. Lagebild sammelt alle 15 Minuten Schwachstellen, Warnungen, Ransomware-Vorfälle und Presseberichte aus 27 öffentlichen Quellen, gleicht sie mit den eigenen Produkten und Lieferanten ab und zeigt, was heute zu tun ist.

### Auf einen Blick

- **Startseite für die Leitung:** Bedrohungsstufe mit offengelegter Berechnung, Kennzahlen, Weltkarte und die dringendsten Updates. Die eigene Betroffenheit steht getrennt von der weltweiten Lage.
- **Watchlist:** Abgleich mit eigenen Produkten und Versionen, Vorschläge aus rund 22.000 Herstellern.
- **Unsere Lieferanten:** eigene Liste, auch aus Excel eingefügt. Lagebild meldet, wenn eine der Firmen in einem Vorfall genannt wird.
- **Lieferketten:** rund 59.000 öffentliche IT-Vergaben zeigen, wer an einem betroffenen Lieferanten hängt.
- **Ransomware:** gebündelte Vorfälle nach Gruppe, Branche und Land. Behauptungen der Täter sind als unbestätigt gekennzeichnet.
- **Tenable Security Center:** zeigt, welche eigenen Systeme betroffen sind und was zuerst zu tun ist.
- **Volltextsuche** über alles und **Statistik** mit Schwachstellen seit 1999.
- **PDF** für Geschäftsführung und IT-Leitung.
- **KI-Zusammenfassungen**, nur auf Wunsch und mit einem Modell eigener Wahl.
- **Deutsch und Englisch**, sechs Designs, Vollbild für den Büromonitor.

### Neue Quellen

CERT-FR, CERT@VDE, AWS und NHS England liefern Sicherheitshinweise. Eine eigene Suche erfasst deutschsprachige Nachrichten.

### Sicherheit

- Anmeldung mit Admin-Konto, auf Wunsch zusätzlich mit Microsoft Entra ID für eingeladene Personen.
- Datenbank und Suchindex sind verschlüsselt, der Schlüssel liegt getrennt. **Den Schlüssel bitte einmal sichern**, ohne ihn ist auch eine Sicherung nicht lesbar.
- Der Container läuft ohne Root-Rechte und mit schreibgeschütztem Dateisystem.

### Gut zu wissen

- Mehrere Quellen erlauben nur den nichtkommerziellen Gebrauch oder den Eigengebrauch. Vor dem Einsatz im Unternehmen bitte die [Bedingungen der Datenquellen](https://github.com/bl0rb/DarkPulse#datenquellen) prüfen.
- Die Anmeldung mit Microsoft und der Abgleich mit Tenable sind bisher nur mit nachgestellten Gegenstellen getestet.
