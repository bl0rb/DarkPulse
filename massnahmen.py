"""Regeln für Maßnahmen: Angaben prüfen, Änderungen beschreiben, filtern. Ohne Datenbank und Netz."""
from datetime import date

import analysis
import profil

STATES = {'offen': 'Offen', 'pruefung': 'In Prüfung', 'arbeit': 'In Bearbeitung', 'behoben': 'Behoben', 'akzeptiert': 'Risiko akzeptiert', 'nicht': 'Nicht betroffen'}
ACTIVE = ('offen', 'pruefung', 'arbeit')
PRIORITIES = {'kritisch': 'Kritisch', 'hoch': 'Hoch', 'mittel': 'Mittel', 'gering': 'Gering'}
KINDS = {'risiko': 'Risiko', 'cve': 'Schwachstelle', 'meldung': 'Meldung', 'lieferant': 'Lieferant'}
MOST = 5000
TEXTS = {'titel': ('Titel', 200), 'verantwortlich': ('Verantwortlich', 120)}
LONG = {'beschreibung': ('Beschreibung', 4000), 'begruendung': ('Begründung', 2000)}
DATES = {'faellig': 'Fälligkeit', 'wiedervorlage': 'Wiedervorlage'}
NAMES = {**{k: v[0] for k, v in (*TEXTS.items(), *LONG.items())}, **DATES, 'status': 'Status', 'prioritaet': 'Priorität', 'bezug': 'Verknüpfungen'}
FIELDS = tuple(NAMES)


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
    task.update(status=data.get('status', 'offen'), prioritaet=data.get('prioritaet', 'mittel'))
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
    for f in FIELDS:
        a, b = old.get(f), new.get(f)
        if a != b:
            show = (lambda v: STATES.get(v, v)) if f == 'status' else (lambda v: PRIORITIES.get(v, v)) if f == 'prioritaet' else (lambda v: '{} Einträge'.format(len(v or ()))) if f == 'bezug' else (lambda v: v or '–')
            out.append([NAMES[f], '', ''] if f in LONG else [NAMES[f], show(a), show(b)])
    return out


def due(task, today):
    """„ueberfaellig“, „bald“ (sieben Tage), „vorlage“ (Wiedervorlage erreicht) oder leer."""
    if task['status'] in ACTIVE and task['faellig']:
        left = (date.fromisoformat(task['faellig'])-date.fromisoformat(today)).days
        if left < 0:
            return 'ueberfaellig'
        if left <= 7:
            return 'bald'
    return 'vorlage' if task['wiedervorlage'] and task['wiedervorlage'] <= today and task['status'] != 'behoben' else ''


ORDER = {k: i for i, k in enumerate(PRIORITIES)}


def rank(task):
    return (task['status'] not in ACTIVE, {'ueberfaellig': 0, 'vorlage': 1, 'bald': 2, '': 3}[task['frist']], ORDER[task['prioritaet']], task['faellig'] or '9999', task['id'])


def fits(task, words, state, priority, person, frist):
    text = analysis.norm(' '.join([task['titel'], task['beschreibung'], task['verantwortlich'], task['begruendung'], *(r['titel']+' '+r['ref'] for r in task['bezug'])]))
    return all(w in text for w in words) and (not state or (task['status'] in ACTIVE if state == 'aktiv' else task['status'] == state)) and (not priority or task['prioritaet'] == priority) \
        and (not person or analysis.norm(task['verantwortlich']) == analysis.norm(person)) and (not frist or task['frist'] == frist)
