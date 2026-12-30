# Änderungen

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
