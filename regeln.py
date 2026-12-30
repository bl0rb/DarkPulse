"""Benachrichtigungsregeln: prüfen, auswerten, Ruhezeiten und Zeitpunkte. Ohne Datenbank und Netz.

Eine Regel besteht aus Gruppen von Bedingungen. In einer Gruppe müssen alle zutreffen (UND), eine zutreffende Gruppe genügt (ODER).
Fehlt zu einer Bedingung die Angabe, trifft sie nicht zu. Eine Regel meldet jeden Sachverhalt nur einmal.
"""
import re
from datetime import datetime, timedelta, timezone

import profil

LEVELS = ('info', 'warnung', 'alarm')
CHANNELS = ('email', 'teams', 'webhook')
MOST, FLOOD = 50, 10  # Regeln insgesamt, einzelne Hinweise je Regel und Durchlauf. Der Rest kommt als ein Sammelhinweis.
YES = {'ja': 'ja', 'nein': 'nein'}
REGION = {k: v[0] for k, v in profil.REGIONS.items() if k != 'WELT'}
# Feld -> (Name, Art, mögliche Werte oder Grenzen)
FIELDS = {
    'art': ('Art der Meldung', 'wahl', {'schwachstelle': 'Schwachstelle', 'vorfall': 'Vorfall oder Bericht'}),
    'relevanz': ('Persönliche Relevanz', 'zahl', (0, 100)),
    'eigene_stufe': ('Eigene Bedrohungsstufe', 'zahl', (0, 100)),
    'weltweite_stufe': ('Weltweite Bedrohungsstufe', 'zahl', (0, 100)),
    'cvss': ('CVSS', 'zahl', (0, 10)),
    'epss': ('EPSS in Prozent', 'zahl', (0, 100)),
    'ausgenutzt': ('Aktive Ausnutzung bestätigt', 'wahl', YES),
    'neu_ausgenutzt': ('Bekannte Schwachstelle erstmals ausgenutzt', 'wahl', YES),
    'zeroday': ('Als Zero-Day dokumentiert', 'wahl', YES),
    'watchlist': ('Eigenes Produkt', 'wahl', {'treffer': 'möglicher oder bestätigter Treffer', 'bestaetigt': 'bestätigt betroffen'}),
    'systeme': ('Auf eigenen Systemen gefunden', 'wahl', YES),
    'name': ('Wichtiger Name oder Firma genannt', 'wahl', YES),
    'lieferant': ('Eigener Lieferant betroffen', 'wahl', {'ja': 'ja', 'kritisch': 'kritischer Lieferant'}),
    'branche': ('Branche', 'wahl', {n: n for n in profil.BRANCH_NAMES}),
    'land': ('Land oder Region', 'land', None),
    'angriffsart': ('Angriffsart', 'wahl', {n: n for n in profil.KINDS}),
    'gruppe': ('Beobachtete Gruppe', 'wahl', YES),
    'beleg': ('Belegstatus', 'wahl', {'behauptet': 'nur behauptet', 'berichtet': 'berichtet', 'bestaetigt': 'bestätigt'}),
    'stichwort': ('Stichwort', 'text', None),
}
LEVEL_FIELDS = {'eigene_stufe', 'weltweite_stufe'}  # Diese beschreiben die Lage und keinen einzelnen Sachverhalt.
OPS = {'zahl': ('ab', 'bis'), 'wahl': ('ist', 'nicht'), 'land': ('ist', 'nicht'), 'text': ('enthaelt',)}

TEMPLATES = [
    ('Neue Zero-Day-Schwachstelle für ein eigenes Produkt', 'alarm', [[('zeroday', 'ist', 'ja'), ('watchlist', 'ist', 'treffer')]]),
    ('Ransomware-Vorfall im deutschen Bankensektor', 'warnung', [[('angriffsart', 'ist', 'Ransomware'), ('branche', 'ist', 'Banken'), ('land', 'ist', 'DEU')]]),
    ('Eigene Bedrohungsstufe ab 80', 'alarm', [[('eigene_stufe', 'ab', 80)]]),
    ('Kritischer Lieferant ist betroffen', 'alarm', [[('lieferant', 'ist', 'kritisch')]]),
    ('EPSS ab 70 Prozent bei einem Produkt der Watchlist', 'warnung', [[('epss', 'ab', 70), ('watchlist', 'ist', 'treffer')]]),
    ('Bekannte Schwachstelle wird erstmals aktiv ausgenutzt', 'warnung', [[('neu_ausgenutzt', 'ist', 'ja')]]),
    ('Wichtiger Name oder Firma wird genannt', 'warnung', [[('name', 'ist', 'ja')]]),
]


def templates():
    return [dict(name=name, stufe=level, gruppen=[[dict(feld=f, op=op, wert=v) for f, op, v in group] for group in groups]) for name, level, groups in TEMPLATES]


def condition(c, lands):
    if not isinstance(c, dict) or set(c) != {'feld', 'op', 'wert'} or not isinstance(c['feld'], str) or c['feld'] not in FIELDS:
        raise ValueError('Eine Bedingung ist unvollständig oder unbekannt')
    name, kind, values = FIELDS[c['feld']]
    value = c['wert']
    if c['op'] not in OPS[kind]:
        raise ValueError('„{}“ lässt sich so nicht vergleichen'.format(name))
    if kind == 'zahl':
        if type(value) not in (int, float) or not values[0] <= value <= values[1]:
            raise ValueError('„{}“ braucht eine Zahl von {} bis {}'.format(name, *values))
    elif kind == 'text':
        value = profil.line(value, 80, name)
        if len(profil.analysis.norm(value)) < 3:
            raise ValueError('Das Stichwort braucht mindestens drei Zeichen')
    elif not isinstance(value, str) or value not in (values if kind == 'wahl' else {*lands, *REGION}):
        raise ValueError('„{}“ hat einen unbekannten Wert'.format(name))
    return dict(feld=c['feld'], op=c['op'], wert=value)


def check(data, lands):
    if not isinstance(data, dict) or set(data)-{'name', 'aktiv', 'stufe', 'gruppen', 'kanaele', 'takt', 'eskalation'}:
        raise ValueError('Die Regel enthält unbekannte Angaben')
    name, groups = profil.line(data.get('name', ''), 120, 'Name'), data.get('gruppen')
    if not name:
        raise ValueError('Bitte einen Namen für die Regel angeben')
    if not isinstance(groups, list) or not 1 <= len(groups) <= 10 or not all(isinstance(g, list) and 1 <= len(g) <= 10 for g in groups):
        raise ValueError('Eine Regel braucht 1 bis 10 Gruppen mit je 1 bis 10 Bedingungen')
    groups = [[condition(c, lands) for c in g] for g in groups]
    for g in groups:
        fields = {c['feld'] for c in g}
        if fields & LEVEL_FIELDS and fields-LEVEL_FIELDS:
            raise ValueError('Die Bedrohungsstufe lässt sich nicht mit Bedingungen zu einzelnen Meldungen mischen. Bitte zwei Gruppen anlegen')
    later = data.get('eskalation', dict(stunden=0, kanaele=[]))
    if not isinstance(later, dict) or set(later) != {'stunden', 'kanaele'} or type(later['stunden']) is not int or not 0 <= later['stunden'] <= 168:
        raise ValueError('Die Eskalation ist ungültig')
    for wanted in (data.get('kanaele', []), later['kanaele']):
        if not isinstance(wanted, list) or not all(isinstance(k, str) and k in CHANNELS for k in wanted):
            raise ValueError('Ein Kanal ist unbekannt')
    if data.get('stufe', 'info') not in LEVELS or data.get('takt', 'sofort') not in ('sofort', 'taeglich') or type(data.get('aktiv', True)) is not bool:
        raise ValueError('Die Regel enthält unbekannte Angaben')
    order = lambda wanted: [k for k in CHANNELS if k in wanted]
    return dict(name=name, aktiv=data.get('aktiv', True), stufe=data.get('stufe', 'info'), gruppen=groups, kanaele=order(data.get('kanaele', [])), takt=data.get('takt', 'sofort'),
                eskalation=dict(stunden=later['stunden'], kanaele=order(later['kanaele'])))


def holds(c, facts):
    kind, have, want = FIELDS[c['feld']][1], facts.get(c['feld']), c['wert']
    if have is None or have == []:
        return False
    if kind == 'zahl':
        return have >= want if c['op'] == 'ab' else have <= want
    if kind == 'text':
        return profil.analysis.has(profil.analysis.norm(want), profil.analysis.norm(have))
    values = have if isinstance(have, (list, tuple, set)) else [have]
    hit = any(v in profil.REGIONS[want][1] for v in values) if kind == 'land' and want in REGION else want in values
    return hit == (c['op'] == 'ist')


def matches(rule, facts):
    return any(all(holds(c, facts) for c in g) for g in rule['gruppen'])


# --- Zeiten ---------------------------------------------------------------

ZONES = {'MEZ': 'Mitteleuropa', 'WEZ': 'Großbritannien und Irland', 'UTC': 'UTC'}


def last_sunday(year, month):
    day = datetime(year, month, 31, 1, tzinfo=timezone.utc)
    return day-timedelta(days=(day.weekday()+1) % 7)


def local(moment, zone):
    """Ortszeit nach der Regel der EU: Sommerzeit vom letzten Sonntag im März bis zum letzten Sonntag im Oktober, 1 Uhr UTC. Im Container fehlen Zeitzonendaten."""
    if zone == 'UTC':
        return moment
    summer = last_sunday(moment.year, 3) <= moment < last_sunday(moment.year, 10)
    return moment+timedelta(hours=(1 if zone == 'MEZ' else 0)+summer)


def minutes(value):
    if not isinstance(value, str) or not re.fullmatch(r'(?:[01]\d|2[0-3]):[0-5]\d', value):
        raise ValueError('Eine Uhrzeit braucht die Form 22:00')
    return int(value[:2])*60+int(value[3:])


def quiet(moment, settings):
    """Liegt der Zeitpunkt in der Ruhezeit? Sie darf über Mitternacht gehen."""
    if not settings['ruhe']:
        return False
    here = local(moment, settings['zone'])
    now, start, end = here.hour*60+here.minute, minutes(settings['von']), minutes(settings['bis'])
    return start <= now < end if start <= end else now >= start or now < end


def due(moment, rule, settings):
    """Frühester Zeitpunkt für den Versand. Ein Alarm darf die Ruhezeit übergehen, wenn das so eingestellt ist."""
    if rule['takt'] == 'taeglich':
        goal = minutes(settings['sammel'])
        for step in range(1, 24*60+1):
            later = moment+timedelta(minutes=step)
            here = local(later, settings['zone'])
            if here.hour*60+here.minute == goal:
                return later
    if rule['stufe'] == 'alarm' and settings['alarm']:
        return moment
    while quiet(moment, settings):
        moment += timedelta(minutes=1)
    return moment
