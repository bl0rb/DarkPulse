# Dashboards und Widgets

## Bedienung

Die **Übersicht** zeigt euer gewähltes Dashboard. Ohne eigene Änderungen ist das die Vorlage deines [Arbeitsprofils](EINSTELLUNGEN.md#arbeitsprofile), im Profil „Standard“ also „Lage auf einen Blick“. Gespeichert wird automatisch, sobald du etwas änderst.

| Aufgabe | So geht es |
| --- | --- |
| Umstellen | **Bearbeiten**, dann das Symbol links in der Kopfzeile ziehen |
| Größe ändern | Im Bearbeitungsmodus an der Ecke rechts unten ziehen |
| Mit der Tastatur | Symbol in der Kopfzeile ansteuern: Pfeiltasten verschieben, mit Umschalttaste ändern sie die Größe |
| Widget hinzufügen | **Bearbeiten**, **+ Widget**. Der Katalog lässt sich durchsuchen und nach Kategorie filtern |
| Einstellen, duplizieren, minimieren, entfernen | Menü ⋯ in der Kopfzeile |
| Groß ansehen | ⤢ in der Kopfzeile, zurück mit Escape |
| Rückgängig | **↶ Rückgängig** oder Strg/⌘ + Z, bis zu 50 Schritte |
| Weitere Dashboards | **Vorlagen** oder Menü ⋯ neben „Dashboard im Vollbild“: umbenennen, kopieren, löschen, als Standard festlegen, sperren |
| Export und Import | Dasselbe Menü. Die JSON-Datei enthält nur Anordnung, Einstellungen, Notizen und Verweise, keine Zugangsdaten und keine Meldungen |
| Büromonitor | **Dashboard im Vollbild**. Unter „Automatischer Wechsel“ legst du fest, welche Dashboards sich in welchem Abstand abwechseln. Kommen keine neuen Daten an, steht oben der letzte Datenstand mit dem Grund. Sobald wieder Daten eintreffen, verschwindet der Hinweis |

Für Desktop (12 Spalten), Tablet (6) und Handy (2) gibt es getrennte Anordnungen. Fehlt eine, entsteht sie aus der großen. Überschneidungen löst Lagebild selbst auf und schließt Lücken nach oben.

**Ausgeschaltete Funktionen:** Ihre Widgets nehmen keinen Platz ein und laden keine Daten, die Nachbarn wachsen in die Lücke. Gespeichert bleiben sie samt Platz und Einstellungen. Beim Bearbeiten steht oben, wie viele gerade ausgeblendet sind, der Katalog zeigt nur, was eingeschaltet ist.

Dashboards gehören zur Person, bis zu 30 je Konto mit je 60 Widgets. Im Einzelplatzbetrieb gehören sie dem Admin-Konto. Wird jemand entfernt, verschwinden auch dessen Dashboards.

## Ein neues Widget

1. **Eintrag in `widgets.json`**: Name, Gruppe, Symbol, `bild` (Skizze im Katalog, eine Art aus `SKETCHES` in `widgets.js`), Beschreibung, `klein` (Mindestgröße), `vorgabe` (Standardgröße), `daten`, `felder` mit Vorgabewerten und `braucht` (Kennungen aus `funktionen.json`, ohne die das Widget nicht erscheint). Server und Browser lesen dieselbe Datei.
2. **Darstellung in `VIEWS`** (`widgets.js` oder die Datei der passenden Seite). Sie bekommt `{o, d, tiny, after}`: Einstellungen, Übersichtsdaten, „wenig Platz“ und eine Funktion für alles, was erst nach dem Einfügen geht, etwa Diagramme. Zurück kommen Elemente oder ein Versprechen darauf.
3. **Daten über `shared(pfad, parameter)`** holen. Gleiche Abfragen laufen je Datenstand nur einmal, egal wie viele Widgets sie brauchen.
4. **Übersetzung** in `englisch.js`, sonst schlägt `LanguageTest` fehl.

Lade-, Fehler- und Wiederholungsanzeige kommen vom Rahmen. Ein Fehler bleibt in seinem Widget. Einen Leerzustand liefert `none('…')`.

Ein Feld, das es noch nicht gibt, braucht eine Prüfung in `tafeln.option` und eine Beschriftung in `FIELD`. Mit `"einmalig": true` darf ein Widget je Dashboard nur einmal vorkommen.

## Format

`tafeln.check` prüft jede Konfiguration beim Speichern und Importieren und lehnt Unbekanntes ab. `version` steht für das Format. Ändert es sich, übersetzt `tafeln.check` die alte Fassung, bevor sie geprüft wird.

`raster.js` und `tafeln.py` ordnen nach derselben Regel an. `SameRulesTest` vergleicht beide an 300 zufälligen Fällen.
