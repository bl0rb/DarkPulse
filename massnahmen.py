"""Regeln für Maßnahmen: Angaben prüfen, Änderungen beschreiben, filtern, sortieren und Doppeltes finden. Ohne Datenbank und Netz."""
import re
from datetime import date

import analysis
import profil

STATES = {'offen': 'Offen', 'pruefung': 'In Prüfung', 'arbeit': 'In Bearbeitung', 'behoben': 'Behoben', 'akzeptiert': 'Risiko akzeptiert', 'nicht': 'Nicht betroffen'}
ACTIVE = ('offen', 'pruefung', 'arbeit')
BOARD = ('offen', 'arbeit', 'pruefung', 'behoben')  # Spalten des Boards. „Akzeptiert“ und „Nicht betroffen“ sind Entscheidungen, kein Fortschritt.
PRIORITIES = {'kritisch': 'Kritisch', 'hoch': 'Hoch', 'mittel': 'Mittel', 'gering': 'Gering'}
KINDS = {'risiko': 'Risiko', 'cve': 'Schwachstelle', 'meldung': 'Meldung', 'lieferant': 'Lieferant', 'hinweis': 'Hinweis'}
MOST = 5000
TEXTS = {'titel': ('Titel', 200), 'verantwortlich': ('Verantwortlich', 120)}
LONG = {'beschreibung': ('Beschreibung', 4000), 'begruendung': ('Begründung', 2000), 'empfehlung': ('Handlungsempfehlung', 2000)}
DATES = {'faellig': 'Fälligkeit', 'wiedervorlage': 'Wiedervorlage'}
NAMES = {**{k: v[0] for k, v in (*TEXTS.items(), *LONG.items())}, **DATES, 'status': 'Status', 'prioritaet': 'Priorität', 'bezug': 'Verknüpfungen'}
FIELDS = (*NAMES, 'person')
# „person“ ist die Kennung eines Kontos und bleibt gleich, auch wenn sich der Name ändert. Leer heißt: Der Name ist frei eingetragen oder fehlt.
EMPTY = dict(empfehlung='', person='')  # Ältere Maßnahmen kennen diese Felder noch nicht.


def long(value, limit, name):
    if not isinstance(value, str) or len(value) > limit or any(ord(c) < 32 and c not in '\n\r\t' or ord(c) == 127 for c in value):
        raise ValueError('„{}“ ist ungültig oder zu lang, möglich sind {} Zeichen'.format(name, limit))
    return value.replace('\r\n', '\n').strip()


def day(value, name):
    if value == '':
        return ''
    try:
        return date.fromisoformat(value).isoformat()
    except (ValueError, TypeError):
        raise ValueError('„{}“ ist kein gültiges Datum'.format(name)) from None


def reference(r):
    if not isinstance(r, dict) or set(r) != {'art', 'ref', 'titel', 'url'} or not isinstance(r['art'], str) or r['art'] not in KINDS:
        raise ValueError('Eine Verknüpfung ist unvollständig')
    url = profil.line(r['url'], 1000, 'Adresse')
    if url and not url.startswith('https://'):
        raise ValueError('Verknüpfungen führen nur auf https-Adressen')
    ref, title = profil.line(r['ref'], 400, 'Kennung'), profil.line(r['titel'], 400, 'Titel')
    if not ref or not title:
        raise ValueError('Eine Verknüpfung ist unvollständig')
    return dict(art=r['art'], ref=ref, titel=title, url=url)


def check(data):
    if not isinstance(data, dict) or set(data)-set(FIELDS):
        raise ValueError('Die Maßnahme enthält unbekannte Angaben')
    task = {k: profil.line(data.get(k, ''), limit, name) for k, (name, limit) in TEXTS.items()}
    task.update({k: long(data.get(k, ''), limit, name) for k, (name, limit) in LONG.items()})
    task.update({k: day(data.get(k, ''), name) for k, name in DATES.items()})
    task.update(status=data.get('status', 'offen'), prioritaet=data.get('prioritaet', 'mittel'), person=data.get('person', ''))
    if not isinstance(task['person'], str) or not re.fullmatch('(?:[0-9a-f]{16})?', task['person']):
        raise ValueError('Diese Person ist unbekannt')
    if not task['titel']:
        raise ValueError('Eine Maßnahme braucht einen Titel')
    if task['status'] not in list(STATES) or task['prioritaet'] not in list(PRIORITIES):
        raise ValueError('Status oder Priorität sind unbekannt')
    if task['status'] == 'akzeptiert' and len(task['begruendung']) < 10:
        raise ValueError('Ein akzeptiertes Risiko braucht eine Begründung mit mindestens zehn Zeichen')
    links = data.get('bezug', [])
    if not isinstance(links, list) or len(links) > 30:
        raise ValueError('Möglich sind höchstens 30 Verknüpfungen')
    task['bezug'] = list({(r['art'], r['ref']): r for r in map(reference, links)}.values())
    return task


def differences(old, new):
    """[(Feld, vorher, nachher)] für den Verlauf. Lange Texte stehen dort nur als geändert."""
    out = []
    for f in NAMES:
        a, b = old.get(f, EMPTY.get(f)), new.get(f)
        if a != b:
            show = (lambda v: STATES.get(v, v)) if f == 'status' else (lambda v: PRIORITIES.get(v, v)) if f == 'prioritaet' else (lambda v: '{} Einträge'.format(len(v or ()))) if f == 'bezug' else (lambda v: v or '–')
            out.append([NAMES[f], '', ''] if f in LONG else [NAMES[f], show(a), show(b)])
    if old.get('person', '') != new.get('person', '') and old.get('verantwortlich') == new.get('verantwortlich'):
        # Derselbe Name, aber jetzt mit oder ohne Konto.
        out.append([NAMES['verantwortlich'], *(t['verantwortlich']+(' (Konto)' if t.get('person') else '') for t in (old, new))])
    return out


def changed(old, change):
    """Nur die übergebenen Felder ändern sich. Was eine Ansicht nicht zeigt, schickt sie nicht mit, und es bleibt stehen."""
    if not isinstance(change, dict) or set(change)-set(FIELDS):
        raise ValueError('Die Maßnahme enthält unbekannte Angaben')
    if 'verantwortlich' in change and 'person' not in change and change['verantwortlich'] != old['verantwortlich']:
        change = dict(change, person='')
    return check({**{k: v for k, v in old.items() if k in FIELDS}, **change})


def due(task, today):
    """„ueberfaellig“, „bald“ (sieben Tage), „vorlage“ (Wiedervorlage erreicht) oder leer."""
    if task['status'] in ACTIVE and task['faellig']:
        left = (date.fromisoformat(task['faellig'])-date.fromisoformat(today)).days
        if left < 0:
            return 'ueberfaellig'
        if left <= 7:
            return 'bald'
    return 'vorlage' if again(task, today) else ''


def again(task, today):
    """Die Wiedervorlage ist erreicht. Das gilt auch, wenn zugleich eine Frist naht, die in „frist“ vorgeht."""
    return bool(task['wiedervorlage'] and task['wiedervorlage'] <= today and task['status'] != 'behoben')


ORDER = {k: i for i, k in enumerate(PRIORITIES)}


def rank(task):
    return (task['status'] not in ACTIVE, {'ueberfaellig': 0, 'vorlage': 1, 'bald': 2, '': 3}[task['frist']], ORDER[task['prioritaet']], task['faellig'] or '9999', task['id'])


SORTS = {'dringend': rank, 'faellig': lambda t: (t['faellig'] or '9999', *rank(t)), 'prioritaet': lambda t: (ORDER[t['prioritaet']], *rank(t)), 'titel': lambda t: (analysis.norm(t['titel']), t['id']),
         'status': lambda t: (list(STATES).index(t['status']), *rank(t)), 'neu': lambda t: -t['id'], 'geaendert': lambda t: (t['changed'].partition(' ')[0], t['id'])}
STATUS = ('', 'aktiv', 'fertig', *STATES)
DUE = ('', 'ueberfaellig', 'bald', 'vorlage', 'ohne')


def ordered(rows, sort='dringend', down=False):
    if sort not in SORTS:
        raise ValueError('Unbekannter Filter')
    # Bei „zuletzt geändert“ steht das Neueste zuerst.
    return sorted(rows, key=SORTS[sort], reverse=down != (sort == 'geaendert'))


def chooser(params, me='', known=()):
    """Prüft die Filter und liefert eine Funktion, die zu einer Maßnahme ja oder nein sagt. known sind die Kennungen der vorhandenen Konten."""
    state, priority, frist, origin, who = (params.get(k, '') for k in ('status', 'prioritaet', 'frist', 'herkunft', 'zustaendig'))
    if state not in STATUS or priority not in ('', *PRIORITIES) or frist not in DUE or origin not in ('', 'selbst', *KINDS) or not re.fullmatch('(?:|ich|niemand|[kn]:.{1,120})', who):
        raise ValueError('Unbekannter Filter')
    words, linked, person = analysis.norm(params.get('q', '')[:100]).split(), analysis.norm(params.get('bezug', '')[:100]).split(), analysis.norm(params.get('person', '')[:120])
    mine = {'': None, 'ich': lambda t: bool(me) and t['person'] == me, 'niemand': lambda t: not t['verantwortlich']}.get(who) or \
        (who[:2] == 'k:' and (lambda t: t['person'] == who[2:])) or (who[:2] == 'n:' and (lambda t: t['person'] not in known and t['verantwortlich'] == who[2:])) or (lambda t: True)

    def fits(t):
        links = ' '.join(r['titel']+' '+r['ref'] for r in t['bezug'])
        return (not state or (t['status'] in ACTIVE if state == 'aktiv' else t['status'] not in ACTIVE if state == 'fertig' else t['status'] == state)) and (not priority or t['prioritaet'] == priority) \
            and (not frist or (not t['faellig'] if frist == 'ohne' else t['wieder'] if frist == 'vorlage' else t['frist'] == frist)) and (not origin or (not t['bezug'] if origin == 'selbst' else t['bezug'][:1] != [] and t['bezug'][0]['art'] == origin)) \
            and mine(t) and (not person or analysis.norm(t['verantwortlich']) == person) and (not linked or all(w in analysis.norm(links) for w in linked)) \
            and (not words or all(w in analysis.norm(' '.join([t['titel'], t['beschreibung'], t['verantwortlich'], t['begruendung'], t['empfehlung'], links])) for w in words))
    return fits


def twins(rows, task):
    """Offene Maßnahmen zum selben Sachverhalt: dieselbe Verknüpfung oder derselbe Titel."""
    plain = lambda t: analysis.norm(t['titel']) or t['titel'].casefold()  # Von einem Titel ohne lateinische Buchstaben bliebe sonst nichts übrig.
    refs, title = {(r['art'], r['ref']) for r in task['bezug']}, plain(task)
    return [t for t in rows if t['status'] in ACTIVE and (refs & {(r['art'], r['ref']) for r in t['bezug']} or plain(t) == title)]
