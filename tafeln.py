"""Regeln für die Dashboards: Prüfung, Anordnung im Raster und Vorlagen. Ohne Datenbank und Netz.

Das Widget-Register steht in widgets.json, Server und Browser lesen dieselbe Datei. Ein neues Widget braucht dort einen Eintrag und in widgets.js seine Darstellung.
"""
import json
import re
from pathlib import Path

import analysis
import berichte
import profil

VERSION = 1
REGISTER = json.loads(Path(__file__).with_name('widgets.json').read_text(encoding='utf-8'))
WIDGETS = REGISTER['widgets']
# Je Bildschirmgröße ein eigenes Raster: Name -> Spalten.
GRIDS = {'gross': 12, 'mittel': 6, 'klein': 2}
MOST, TILES, TALL, DEEP = 30, 60, 40, 2000  # Dashboards je Person, Widgets je Dashboard, größte Höhe eines Widgets, unterste Zeile
PAGES = ('uebersicht', 'briefing', 'meldungen', 'ransomware', 'auswertung', 'lieferketten', 'watchlist', 'risikoprofil', 'radar', 'empfehlungen', 'hinweise', 'massnahmen', 'gruppen', 'verlauf', 'tenable', 'einstellungen', 'ki', 'quellen', 'zugang')
INTERVALS = (15, 30, 60, 120, 300, 600)  # Sekunden je Dashboard beim automatischen Wechsel

CHOICES = {'tage': ('7', '14', '30'), 'thema': ('', '!Analyse', 'Angriff', 'Datenabfluss', 'Ransomware', 'Ausnutzung', 'Kampagne', 'Analyse'), 'branche': ('', *analysis.SECTORS),
           'radar': ('', *profil.BRANCH_NAMES), 'spanne': ('7', '30', '90', '365'), 'beleg': ('', 'behauptet', 'belegt', 'berichtet', 'bestaetigt'), 'teil': ('uebersicht', 'meldungen', 'ransomware', 'auswertung', 'watchlist'), 'briefing': tuple(berichte.BRIEFINGS)}


def text(value, limit, name, lines=False):
    if not isinstance(value, str) or len(value) > limit:
        raise ValueError('„{}“ ist ungültig oder zu lang, möglich sind {} Zeichen'.format(name, limit))
    if re.search(r'[\x00-\x08\x0b-\x1f\x7f]' if lines else r'[\x00-\x1f\x7f]', value.replace('\r\n', '\n') if lines else value):
        raise ValueError('„{}“ enthält unerlaubte Zeichen'.format(name))
    return value.replace('\r\n', '\n').strip() if lines else ' '.join(value.split())


def whole(value, low, high):
    """Nur echte ganze Zahlen. In Python gilt sonst auch True als 1."""
    if type(value) is not int or not low <= value <= high:
        raise ValueError('Das Dashboard enthält eine ungültige Zahl')
    return value


def shortcut(entry):
    if not isinstance(entry, dict) or set(entry) != {'name', 'url'}:
        raise ValueError('Ein Schnellzugriff ist unvollständig')
    name, url = text(entry['name'], 60, 'Name'), text(entry['url'], 500, 'Adresse')
    if not name:
        raise ValueError('Ein Schnellzugriff braucht einen Namen')
    if not (url[:1] == '#' and url[1:] in PAGES or re.fullmatch(r'https://[^\s/@\\"<>]+(?:/[^\s\\"<>]*)?', url)):
        raise ValueError('Schnellzugriffe führen auf eine Seite von Lagebild oder auf eine https-Adresse')
    return dict(name=name, url=url)


def option(field, value):
    if field in CHOICES:
        if value not in CHOICES[field] or not isinstance(value, str):
            raise ValueError('Eine Einstellung hat einen unbekannten Wert')
        return value
    if field == 'anzahl':
        return whole(value, 1, 30)  # So viele Zeilen liefert eine Abfrage.
    if field == 'eigene':
        if type(value) is not bool:
            raise ValueError('Eine Einstellung hat einen unbekannten Wert')
        return value
    if field == 'land':
        if not isinstance(value, str) or not re.fullmatch('(?:[A-Z]{3})?', value):
            raise ValueError('Das Land ist unbekannt')
        return value
    if field == 'links':
        if not isinstance(value, list) or len(value) > 12:
            raise ValueError('Möglich sind höchstens 12 Schnellzugriffe')
        return [shortcut(e) for e in value]
    return text(value, 4000, 'Notiz', True) if field == 'text' else text(value, 100, 'Stichwort')


def smallest(kind, grid):
    """Mindestgröße. In schmalen Rastern höchstens die ganze Breite."""
    w, h = WIDGETS[kind]['klein']
    return min(w, GRIDS[grid]), h


def place(kind, spot, grid):
    if not isinstance(spot, dict) or set(spot) != {'x', 'y', 'w', 'h'}:
        raise ValueError('Die Anordnung eines Widgets ist unvollständig')
    columns, (least, low) = GRIDS[grid], smallest(kind, grid)
    w, h = max(least, whole(spot['w'], 1, columns)), max(low, whole(spot['h'], 1, TALL))
    return dict(x=min(whole(spot['x'], 0, columns-1), columns-w), y=whole(spot['y'], 0, DEEP), w=w, h=h)


def hits(a, b):
    return a['x'] < b['x']+b['w'] and b['x'] < a['x']+a['w'] and a['y'] < b['y']+b['h'] and b['y'] < a['y']+a['h']


def arrange(spots):
    """Überschneidungen auflösen und Lücken nach oben schließen. Dieselbe Regel gilt in raster.js. Reihenfolge: von oben nach unten, dann von links."""
    done = []
    for spot in sorted(spots, key=lambda s: (s['y'], s['x'])):
        spot['y'] = min(spot['y'], max((d['y']+d['h'] for d in done), default=0))
        while any(hits(spot, d) for d in done):
            spot['y'] += 1
        while spot['y'] and not any(hits(dict(spot, y=spot['y']-1), d) for d in done):
            spot['y'] -= 1
        done.append(spot)


def flow(widgets, grid):
    """Anordnung für kleinere Bildschirme aus der großen ableiten: gleiche Reihenfolge, Breite im Verhältnis."""
    columns, x, y, row, last = GRIDS[grid], 0, 0, 0, None
    for w in sorted(widgets, key=lambda w: (w['platz']['gross']['y'], w['platz']['gross']['x'])):
        big, (least, _) = w['platz']['gross'], smallest(w['art'], grid)
        width = columns if grid == 'klein' else max(least, min(columns, -(-big['w']*columns//GRIDS['gross'])))
        if x+width > columns:
            last['w'] = columns-last['x']  # Das letzte Widget einer Zeile füllt sie auf.
            x, y, row = 0, y+row, 0
        last = w['platz'][grid] = dict(x=x, y=y, w=width, h=big['h'])
        x, row = x+width, max(row, big['h'])
    if last:
        last['w'] = columns-last['x']


def check(data):
    """Eine Konfiguration prüfen und vereinheitlichen, gleich ob gespeichert oder importiert. Unbekanntes wird abgelehnt, nicht übernommen."""
    if not isinstance(data, dict) or set(data)-{'version', 'gesperrt', 'widgets'}:
        raise ValueError('Das ist keine Dashboard-Konfiguration')
    if data.get('version') != VERSION or type(data['version']) is not int:
        raise ValueError('Diese Fassung der Dashboard-Konfiguration wird nicht unterstützt')
    locked, entries, widgets, once = data.get('gesperrt', False), data.get('widgets'), [], set()
    if type(locked) is not bool or not isinstance(entries, list):
        raise ValueError('Das ist keine Dashboard-Konfiguration')
    if len(entries) > TILES:
        raise ValueError('Möglich sind höchstens {} Widgets je Dashboard'.format(TILES))
    for number, entry in enumerate(entries, 1):
        if not isinstance(entry, dict) or set(entry)-{'id', 'art', 'titel', 'zu', 'optionen', 'platz'}:
            raise ValueError('Ein Widget enthält unbekannte Angaben')
        kind = entry.get('art')
        if not isinstance(kind, str) or kind not in WIDGETS:
            raise ValueError('Das Dashboard enthält ein unbekanntes Widget')
        if WIDGETS[kind].get('einmalig'):
            if kind in once:
                raise ValueError('„{}“ ist je Dashboard nur einmal möglich'.format(WIDGETS[kind]['name']))
            once.add(kind)
        options, spots, closed = entry.get('optionen', {}), entry.get('platz'), entry.get('zu', False)
        if not isinstance(options, dict) or set(options)-set(WIDGETS[kind]['felder']) or not isinstance(spots, dict) or 'gross' not in spots or set(spots)-set(GRIDS) or type(closed) is not bool:
            raise ValueError('Ein Widget enthält unbekannte Angaben')
        widgets.append(dict(id='w{}'.format(number), art=kind, titel=text(entry.get('titel', ''), 80, 'Titel'), zu=closed,
                            optionen={f: option(f, options.get(f, default)) for f, default in WIDGETS[kind]['felder'].items()},
                            platz={grid: place(kind, spots[grid], grid) for grid in GRIDS if grid in spots}))
    for grid in GRIDS:
        # Fehlt eine Anordnung auch nur bei einem Widget, entsteht sie für alle neu.
        if any(grid not in w['platz'] for w in widgets):
            flow(widgets, grid)
        arrange([w['platz'][grid] for w in widgets])
    return dict(version=VERSION, gesperrt=locked, widgets=widgets)


def check_name(value):
    name = text(value, 60, 'Name')
    if not name:
        raise ValueError('Bitte einen Namen für das Dashboard angeben')
    return name


# --- Vorlagen -------------------------------------------------------------
# Je Widget: Art, Spalte, Zeile, Breite, Höhe und abweichende Einstellungen.

TEMPLATES = {
    'start': ('Lage auf einen Blick', 'Die bisherige Startseite mit Bedrohungsstufe, Kennzahlen, Weltkarte und den dringendsten Updates.', [
        ('lage', 0, 0, 5, 7), ('kennzahlen', 5, 0, 7, 7), ('betrifft', 0, 7, 12, 7), ('ki', 0, 14, 12, 4), ('angriffe', 0, 18, 12, 12), ('wichtig', 0, 30, 12, 8), ('eigene', 0, 38, 12, 6), ('lieferkette', 0, 44, 12, 10),
        ('updates', 0, 54, 12, 6, {'anzahl': 3})]),
    'leitung': ('Executive Dashboard', 'Geschäftsrisiken, Kennzahlen für das Management und Trends.', [
        ('eigenestufe', 0, 0, 5, 7), ('briefing', 5, 0, 7, 7, {'briefing': 'management'}), ('kennzahlen', 0, 7, 12, 5), ('wichtig', 0, 12, 6, 6, {'anzahl': 5}), ('eigene', 6, 12, 6, 6), ('stufenverlauf', 0, 18, 6, 6), ('lage', 6, 18, 6, 6), ('ransomverlauf', 0, 24, 6, 5), ('opferbranchen', 6, 24, 6, 5)]),
    'ciso': ('CISO Dashboard', 'Eigene Betroffenheit, kritische Risiken, Lieferanten und Maßnahmen.', [
        ('eigenestufe', 0, 0, 5, 7), ('betrifft', 5, 0, 7, 7, {'anzahl': 4}), ('massnahmen', 0, 7, 7, 7), ('systeme', 7, 7, 5, 7), ('eigene', 0, 14, 6, 6), ('abhaengig', 6, 14, 6, 6), ('stufenverlauf', 0, 20, 6, 6), ('lage', 6, 20, 6, 6), ('betroffenheit', 0, 26, 6, 5), ('wichtig', 6, 26, 6, 5)]),
    'soc': ('SOC Dashboard', 'Laufende Vorfälle, Schwachstellen und aktuelle Meldungen.', [
        ('ticker', 0, 0, 12, 1), ('neu', 0, 1, 5, 7), ('vorfaelle', 5, 1, 7, 7, {'tage': '7', 'anzahl': 12}), ('kev', 0, 8, 4, 6, {'tage': '7'}), ('zeroday', 4, 8, 4, 6), ('epss', 8, 8, 4, 6),
        ('meldungen', 0, 14, 8, 7, {'tage': '7', 'anzahl': 12, 'thema': '!Analyse'}), ('quellen', 8, 14, 4, 7)]),
    'banken': ('Banking Dashboard', 'Finanzsektor, aktive Gruppen und Lieferketten.', [
        ('eigenestufe', 0, 0, 4, 7), ('meldungen', 4, 0, 8, 7, {'branche': 'Finanzwesen'}), ('vorfaelle', 0, 6, 7, 6, {'branche': 'Finanzwesen'}), ('gruppen', 7, 6, 5, 6, {'branche': 'Finanzwesen'}),
        ('radarverlauf', 0, 12, 6, 6, {'radar': 'Banken'}), ('radararten', 6, 12, 6, 6, {'radar': 'Banken'}), ('opferlaender', 0, 18, 6, 5, {'branche': 'Finanzwesen'}), ('vorfaelle', 6, 18, 6, 5, {'land': 'DEU'}), ('gefaehrdet', 0, 23, 6, 6), ('radarlage', 6, 23, 6, 6, {'radar': 'Zahlungsdienstleister'})]),
    'kritis': ('KRITIS Dashboard', 'Kritische Infrastrukturen, Versorgung und relevante Vorfälle.', [
        ('lage', 0, 0, 5, 6), ('wichtig', 5, 0, 7, 6), ('vorfaelle', 0, 6, 6, 6, {'branche': 'Energie'}), ('vorfaelle', 6, 6, 6, 6, {'branche': 'Gesundheitswesen'}),
        ('meldungen', 0, 12, 6, 6, {'branche': 'Verkehr und Logistik'}), ('meldungen', 6, 12, 6, 6, {'branche': 'Behörden'}), ('radarverlauf', 0, 18, 6, 6, {'radar': 'Kritische Infrastruktur'}), ('radarlage', 6, 18, 6, 6, {'radar': 'Kritische Infrastruktur'}), ('kev', 0, 24, 6, 5), ('eigene', 6, 24, 6, 5)]),
    'schwachstellen': ('Vulnerability Management', 'CVE, CVSS, EPSS, KEV, Zero-Days und Tenable.', [
        ('produkte', 0, 0, 6, 4), ('tenable', 6, 0, 6, 4), ('updates', 0, 4, 7, 7, {'anzahl': 8}), ('systeme', 7, 4, 5, 7), ('kritisch', 0, 11, 4, 6), ('kev', 4, 11, 4, 6), ('epss', 8, 11, 4, 6),
        ('zeroday', 0, 17, 6, 6), ('massnahmen', 6, 17, 6, 6), ('hersteller', 0, 23, 6, 6), ('risikoverlauf', 6, 23, 6, 6)]),
    'lieferketten': ('Supply Chain Dashboard', 'Lieferanten, Dienstleister und Abhängigkeiten.', [
        ('eigene', 0, 0, 6, 6), ('abhaengig', 6, 0, 6, 6), ('lieferkette', 0, 6, 12, 10), ('gefaehrdet', 0, 16, 12, 5), ('meldungen', 0, 21, 6, 6, {'branche': 'IT und Telekommunikation'}), ('vorfaelle', 6, 21, 6, 6, {'branche': 'IT und Telekommunikation'})]),
    'wand': ('Wallboard', 'Große Darstellung für den Büromonitor, für den automatischen Wechsel gedacht.', [
        ('eigenestufe', 0, 0, 5, 6), ('lage', 5, 0, 4, 6), ('stand', 9, 0, 3, 2), ('belege', 9, 2, 3, 4), ('updates', 0, 6, 6, 6), ('vorfaelle', 6, 6, 6, 6, {'tage': '7'}), ('ticker', 0, 12, 12, 1)]),
}


def template(key):
    """Vollständige, geprüfte Konfiguration einer Vorlage."""
    if key not in TEMPLATES:
        raise ValueError('Diese Vorlage ist unbekannt')
    rows = [(*row, {})[:6] for row in TEMPLATES[key][2]]
    return check(dict(version=VERSION, widgets=[dict(art=kind, optionen=options, platz=dict(gross=dict(x=x, y=y, w=w, h=h))) for kind, x, y, w, h, options in rows]))


def templates():
    return [dict(key=key, name=name, text=info, data=template(key)) for key, (name, info, _) in TEMPLATES.items()]
