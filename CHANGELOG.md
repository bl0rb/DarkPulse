# Änderungen

## 2.6.0 (noch nicht veröffentlicht)

- **Schneller bei Änderungen:** Nach dem Speichern des Risikoprofils wird nur neu berechnet, was davon abhängt. Während eines Abrufs gilt der letzte fertige Stand.
- **Übersichtliche Navigation:** vier Menüpunkte und drei Menüs statt einer langen Zeile.
- **Neue Dokumentation** zu [Dashboards](docs/DASHBOARD.md), [Bewertung](docs/BEWERTUNG.md) und [Technik](docs/TECHNIK.md).

## 2.5.0 (noch nicht veröffentlicht)

- **Maßnahmen** aus Meldungen, Schwachstellen und Risiken, mit Verantwortlichen, Frist, Wiedervorlage, Kommentaren und Verlauf. Ein akzeptiertes Risiko braucht eine Begründung.
- **Sechs persönliche Briefings** aus den eigenen Daten, nach festen Regeln und ohne KI. Zusammenfassen darf sie nur ein Modell im eigenen Netz.
- **Berichtsvorlagen** für Geschäftsführung, CISO, IT-Leitung, Informationssicherheit, DORA, NIS2, ISO 27001 und die eigene Branche, als PDF und JSON, dazu Tabellen für Excel.

## 2.4.0 (noch nicht veröffentlicht)

- **Angreifergruppen:** Profil je Gruppe mit Aktivität, Branchen, Ländern, Belegstatus und eigener Relevanz. Gruppen lassen sich beobachten.
- **Verlauf:** eigene und weltweite Stufe je Tag, Dauer offener Risiken, Vergleich zweier Stichtage. „Behoben“ steht nur dort, wo die Daten es belegen.
- **Abhängigkeiten:** wie stark ihr an einem Lieferanten hängt, Konzerne mit mehreren Lieferanten und auslaufende Verträge.

## 2.3.0 (noch nicht veröffentlicht)

- **Persönliche Relevanz** von 0 bis 100 an jeder Schwachstelle, Meldung und jedem Vorfall, mit Begründung, Filter und Sortierung. CVSS und EPSS bleiben getrennt sichtbar.
- **Wichtige Namen und Firmen:** frei eintragen, was euch besonders betrifft. Treffer steigen nach oben und tragen den Namen als Markierung.
- **„Was betrifft uns wirklich?“** fasst die wichtigsten eigenen Risiken mit Maßnahme und Quellen zusammen.
- **Branchenradar** für 7 bis 365 Tage, soweit Daten vorliegen.
- **Hinweise** nach eigenen Regeln mit UND und ODER, Ruhezeit und Eskalation, auf Wunsch per Browser, E-Mail, Teams oder Webhook.

## 2.2.0 (noch nicht veröffentlicht)

- **Risikoprofil** mit Gewichten für Branchen, Länder, Angriffsarten und eigene Technik, dazu zehn Vorlagen, die sich vor dem Übernehmen ansehen lassen.
- **Eigene Bedrohungsstufe** neben der weltweiten, mit offengelegter Berechnung, Veränderung und Datenlücken.

## 2.1.0 (noch nicht veröffentlicht)

- **Eigene Dashboards:** Widgets verschieben, vergrößern und einstellen, mit Maus, Finger oder Tastatur. Die bisherige Startseite ist die Standardvorlage.
- **Neun Vorlagen** von Executive bis Wallboard, Export und Import, Vollbild mit automatischem Wechsel.

## 2.0.1 (30.12.2026)

- **Wichtige Meldungen auf der Startseite:** die zehn neuesten Vorfälle mit hoher Wichtigkeit, bewertet nach betroffenem Bereich (etwa Krankenhäuser, Verkehr, Wirtschaft), Folge, Zahl der Betroffenen, Nähe und Belegen.
- **Lesbare Texte auf jeder Bildschirmgröße:** Wörter in Dialogen, Tabellen und Karten reißen nicht mehr auseinander, auf dem Handy ragt nichts mehr über den Rand.
- Python 3.15 im Container.

## 2.0.0 (30.12.2026)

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
