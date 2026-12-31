# Risikoprofil und Bewertung

Alle Punkte und Schwellen sind gesetzt und nicht statistisch hergeleitet. Der Wert ordnet nach Dringlichkeit, er ist **keine Eintrittswahrscheinlichkeit**. Die Regeln stehen in `risiko.py` und `profil.py`, geprüfte Beispiele in `test_risiko.py`.

Die **weltweite Bedrohungsstufe** (`analysis.threat`) und die Wichtigkeit von Meldungen (`wichtig.py`) hängen nicht am Risikoprofil.

## Risikoprofil

Ein Profil gilt für die ganze Organisation. Ändern dürfen es Verwalter, lesen alle. Jede gespeicherte Fassung bekommt eine Kennung, damit ein Sprung im Verlauf erklärbar bleibt.

| Stufe | Gewicht |
| --- | --- |
| Sehr hoch | 100 |
| Hoch | 75 |
| Mittel | 50 |
| Gering | 25 |
| Sehr gering | 10 |
| Ignorieren | 0 |

Wahlweise gilt jede ganze Zahl von 0 bis 100.

- **Branchen:** 28 feste und bis zu 20 eigene. Feinere Branchen wie Banken oder Versicherungen erkennt Lagebild an Wörtern in Überschrift oder Firmenname. Steht dort nur „Finanzunternehmen“, zählt das höchste Gewicht der Familie. „Ignorieren“ nimmt Vorfälle aus der Bewertung, außer ein eigener Lieferant oder ein wichtiger Name ist betroffen.
- **Länder:** Ein einzelnes Land schlägt Gruppen und Regionen. Bei Regionen gilt die engste: DACH, EU, Europa, weltweit. Gezählt wird das Land der betroffenen Organisation. Die zugeschriebene Herkunft der Täter ist ein eigenes Feld.
- **Wichtige Namen und Firmen:** freie Liste mit Gewicht und weiteren Schreibweisen, etwa „Google Mail“ mit „Gmail“. Groß- und Kleinschreibung, Leerzeichen und ein angehängtes s spielen keine Rolle, Teile anderer Wörter treffen nie. Bei Namen unter sechs Zeichen gilt das s nur an einem einzelnen, groß geschriebenen Wort und nicht in erkennbar englischen Texten, dort ist es die Mehrzahl: „Ciscos“ und „SAPs“ treffen, „Teams“ trifft den Namen „Team“ nicht. Namen mit drei Zeichen müssen dafür als Abkürzung dastehen, sonst träfe „Buns“ den Namen „Bun“. Durchsucht werden Schwachstellen, Sicherheitshinweise, Vorfälle, Presseberichte und Datenpannen, aber nur, was Lagebild ohnehin abruft.
- **Technologien:** Kritikalität je Eintrag der Watchlist. Ohne Angabe gilt „hoch“.
- **Organisation:** Eigene Namen, Schlüsselwörter, Ausschlussbegriffe, kritische Systeme und Dienstleister fließen in die Bewertung ein. Standorte, Prozesse und Rahmenbedingungen stehen nur in Berichten.

Das Standardprofil rechnet die bisherigen festen Punkte aus `wichtig.py` auf 0 bis 100 um. „Auf Standard zurücksetzen“ zeigt vorher alle Unterschiede.

## Relevanz einer Schwachstelle

| Merkmal | Höchstens | Regel |
| --- | --- | --- |
| Eigene Betroffenheit | 50 | Fund durch Tenable 100 %, bestätigter Treffer 90 %, wichtiger Name 70 %, möglicher Treffer 45 %, Schlüsselwort 30 %, jeweils mal Kritikalität (Faktor 0,5 bis 1) |
| Ausnutzung | 30 | CISA KEV 100 %, dokumentierter Hinweis 85 %, sonst EPSS mal 90 % |
| Technische Schwere | 12 | CVSS geteilt durch 10. Fehlt der Wert, zählt die Hälfte |
| Aktualität | 8 | bis 7 Tage voll, bis 14 Tage 60 %, bis 30 Tage 25 % |

Gilt die eingesetzte Version laut Datensatz als nicht betroffen und findet Tenable nichts, ist die Relevanz 0. Das geht auch einem wichtigen Namen vor, wenn er genau dieses Produkt oder dessen Hersteller meint, und gilt dann ebenso für Sicherheitshinweise, die nur solche Lücken nennen. Der Name zählt weiter, wenn der Datensatz noch ein anderes Produkt nennt, das er meinen kann, oder wenn er mit dem eingesetzten Produkt nichts zu tun hat. Auch ein eigenes Schlüsselwort zählt weiter.

**Eigenes Risiko:** Ein Fund durch Tenable genügt. Ein Treffer in der Watchlist oder ein wichtiger Name zählt erst, wenn mindestens eines dazukommt: CVSS ab 7, EPSS ab 10 %, ein Eintrag im KEV-Katalog oder ein dokumentierter Hinweis auf Ausnutzung. Fehlt der CVSS-Wert noch, genügt ein bestätigter Treffer, ein nur möglicher nicht.

## Relevanz eines Vorfalls oder Berichts

| Merkmal | Höchstens | Regel |
| --- | --- | --- |
| Eigene Betroffenheit | 30 | Eigene Organisation 100 %, Schlüsselwort 50 %. Wichtiger Name 100 %, Lieferant gemeldet 100 %, behauptet 60 %, ungeklärt 40 %, diese jeweils mal Kritikalität (Faktor 0,5 bis 1, ohne Angabe 0,875) |
| Branche | 25 | Gewicht der Branche |
| Angriffsart | 20 | Höchstes Gewicht der erkannten Arten |
| Region | 15 | Gewicht des betroffenen Landes oder der zugeschriebenen Herkunft, je nachdem, was mehr zählt |
| Aktualität | 10 | wie oben |

- **Belege:** Reine Behauptungen der Täter zählen 70 %, Medienberichte 90 %, Bestätigungen 100 %. Die Aktualität bleibt davon unberührt.
- **Unbekanntes:** Fehlt Branche oder Land, zählen 40 % der Punkte. Die Lücke steht bei der Meldung.
- **Mindestwerte:** Wird die eigene Organisation genannt, sind es mindestens 90 Punkte, bei einem wichtigen Namen 85 mal Gewicht, jeweils mal Beleg. Für Sicherheitshinweise von Herstellern und Behörden gilt der Mindestwert für wichtige Namen nicht, denn sie melden eine Lücke und keinen Vorfall.

Sehr hoch ab 80, hoch ab 60, mittel ab 35.

## Eigene Bedrohungsstufe

- **Eigene Risiken, höchstens 70 Punkte:** 80 % das schwerste Risiko, 20 % der Schnitt der fünf schwersten.
- **Umfeld, höchstens 30 Punkte:** Schnitt der fünf relevantesten Vorfälle ohne eigene Betroffenheit.

Niedrig unter 30, Erhöht ab 30, Hoch ab 55, Kritisch ab 75, wie bei der weltweiten Stufe. Viele kleine Meldungen ergeben deshalb nie zusammen eine hohe Stufe.

**Keine Doppelzählung:** Alle Lücken eines Produkts sind ein Risiko, denn behoben werden sie mit demselben Update. Berichte und Behauptungen zum selben Vorfall sind gebündelt. Mehrere Sicherheitshinweise zum selben wichtigen Namen sind ein Risiko, es zählt der stärkste, und alle stehen als Quelle dabei. Regeln melden trotzdem jeden neuen Hinweis. KEV, Zero-Day-Hinweis und EPSS sind eine Gruppe, darin zählt nur das stärkste Merkmal.

**Lieferanten:** Ein offener Fall bleibt ein eigenes Risiko, bis ihn jemand klärt, auch wenn die Meldung älter als 30 Tage ist oder der Fall von Hand eingetragen wurde.

**Datenabdeckung:** CISA KEV 20, NVD 15, EPSS 5, Ransomware-Quellen 15, Berichte 10, eigene Produkte oder Tenable 25, prüfbare Versionen 10. Unter 70 % lautet die Stufe „Unbekannt“. Ohne eigene Produkte und ohne Tenable gibt es also keine eigene Stufe. Tenable zählt nur, solange der letzte erfolgreiche Abgleich höchstens drei Tage alt ist und CVEs enthält.

## Verlauf

Je Tag bleibt der letzte Stand, samt Fassung der Formel (`risiko.FORMULA`) und Kennung des Profils. Ändert sich eines davon, ist das im Diagramm und bei jedem Vergleich gekennzeichnet. Wer Punkte oder Regeln ändert, erhöht `FORMULA`. Ältere Einträge behalten ihren Grund. Vor Fassung 2 stand auch „Behoben“, was Tenable nicht mehr meldete.

| Ende eines Risikos | Bedeutung |
| --- | --- |
| Behoben | Die Schwachstelle ist noch bekannt, und die hinterlegte Version gilt jetzt als nicht betroffen |
| Nicht mehr gemeldet | Nur Tenable kannte die Schwachstelle, und in der vollständigen Liste fehlt sie jetzt. Sie kann behoben oder dort als Risiko akzeptiert sein |
| Geklärt | Der Fall beim Lieferanten wurde als geklärt markiert |
| Produkt entfernt | Der Eintrag steht nicht mehr in der Watchlist |
| Neu bewertet | Andere Werte der Quellen, ein geändertes Risikoprofil oder eine eigene Entscheidung wie „falsche Firma“, kein Beleg für eine Behebung |
| Nicht mehr im Datenbestand | Älter als 30 Tage, sagt nichts über eine Behebung |

Fehlen Daten für eine Einstufung, endet kein Risiko. Liefert Tenable keine CVEs oder nur einen Teil der Liste, bleiben auch die Risiken offen, die darin fehlen.

## Branchenradar

Ausgewertet wird das Archiv der Vorfälle. Es beginnt mit dem ersten Abruf dieser Version und reicht dann 30 Tage zurück. Verglichen wird nur mit einem vollständigen, gleich langen Zeitraum davor. War Lagebild ausgeschaltet, fehlen Tage: Jeder Tag mit Tageswert deckt auch die 29 Tage davor ab, der laufende Tag und alles vor dem ersten Tageswert gelten nicht als Lücke. Fehlt in einem der beiden Zeiträume mehr als jeder zehnte Tag, gibt es weder Vergleich noch Einordnung. Die Einordnung („Wie üblich“, „Erhöht“ ab dem 1,3-Fachen, „Stark erhöht“ ab dem Doppelten) braucht zwei Wochen Vergleich und fünf Vorfälle.

Einzelne Belege verschwinden nach 30 Tagen, der Archiveintrag bleibt. Solange alle früheren Belege noch gespeichert sind, ersetzt eine neue Angabe die alte. Danach bleibt der stärkste Beleg mit seinem Verweis stehen, und Länder, Gruppen und Angriffsarten ergänzen sich. Eine fehlende oder unbekannte Angabe ersetzt nie eine bekannte.

## Abhängigkeit von Lieferanten

Wichtigkeit bis 40, Fernzugang bis 20, Zugriff auf vertrauliche Daten 20, kein Ersatz 20 Punkte. Steht unter Ersatz „keiner“ oder „nein“, gilt das als kein Ersatz. Fehlt eine Angabe, zählt ein mittlerer Wert, und die Lücke steht dabei.
