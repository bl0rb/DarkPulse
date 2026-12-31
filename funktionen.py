"""Persönliche Auswahl der Funktionen, Navigation und Darstellung: Regeln, Prüfung und Arbeitsprofile. Ohne Datenbank und Netz.

Alle Funktionen stehen in funktionen.json, Server und Browser lesen dieselbe Datei. Die Auswahl ist eine Komfortfunktion: Sie blendet aus, gibt aber nie ein Recht.
Was jemand darf, prüft weiterhin jeder Aufruf in app.py.
"""
import json
from pathlib import Path

VERSION = 1
REGISTER = json.loads(Path(__file__).with_name('funktionen.json').read_text(encoding='utf-8'))
FEATURES, PAGES, PROFILES = REGISTER['funktionen'], REGISTER['seiten'], REGISTER['profile']
MENU = {key: pages for key, _, pages in REGISTER['menue']}
FRESH = 'standard'  # Profil für neue Personen
OWN = 12  # So viele eigene Profile sind möglich.

# Dieselben Namen wie THEMES, ICONS und ACCENTS in theme.js
THEMES = ('graphite', 'slate', 'sage', 'carbon', 'paper', 'system', 'strix', 'flux', 'eclipse', 'signal', 'prism', 'klassisch')
ICONS = ('graphite', 'strix', 'flux', 'eclipse', 'signal', 'prism', 'klassisch')
COLUMNS = ('nummer', 'prioritaet', 'titel', 'bezug', 'status', 'verantwortlich', 'faellig', 'wiedervorlage', 'geaendert')
SORTS = ('dringend', 'faellig', 'prioritaet', 'titel', 'status', 'neu', 'geaendert')
QUICK = ('meine', 'aktiv', 'ohne', 'ueberfaellig', 'fertig', 'alle')
SIZES = (15, 30, 50, 100)

# Teil -> Feld -> (Vorgabe, erlaubte Werte). Eine Liste als Vorgabe heißt: beliebig viele der erlaubten Werte, jeder einmal.
PARTS = {
    'navigation': {'ordnung': ([], tuple(PAGES)), 'gruppen': ([], tuple(MENU)), 'aus': ([], tuple(PAGES)), 'favoriten': ([], tuple(PAGES)), 'zu': ([], tuple(MENU)),
                   'start': ('uebersicht', tuple(PAGES)), 'leiste': ('auto', ('auto', 'offen', 'schmal'))},
    'massnahmen': {'ansicht': ('liste', ('liste', 'board')), 'spalten': (['prioritaet', 'titel', 'bezug', 'status', 'verantwortlich', 'faellig'], COLUMNS), 'filter': ('aktiv', QUICK), 'sortierung': ('dringend', SORTS), 'anzahl': (30, SIZES)},
    'aussehen': {'thema': ('graphite', THEMES), 'akzent': ('', ('', 'blau', 'tuerkis', 'gruen', 'grau', 'violett')), 'dichte': ('standard', ('kompakt', 'standard', 'gross')), 'bewegung': ('dezent', ('dezent', 'aus')), 'icon': ('graphite', ICONS)},
}


# --- Was ist eingeschaltet? -----------------------------------------------

def parent(key):
    """„tasks.kanban“ gehört zu „tasks“."""
    head = key.rpartition('.')[0]
    return head if head in FEATURES else ''


def needs(key):
    """Alles, was eingeschaltet sein muss, damit diese Funktion wirkt."""
    return [k for k in (parent(key), *FEATURES[key].get('braucht', ())) if k]


def profile_values(key, own=()):
    """Vollständige Auswahl eines Arbeitsprofils. Unterfunktionen behalten ihre Vorgabe, auch wenn das Profil ihr Modul ausschaltet."""
    mine = next((p for p in own if p['id'] == key), None)
    if mine:
        return {k: mine['funktionen'].get(k, f['standard']) for k, f in FEATURES.items()}
    if key not in PROFILES:
        return {k: f['standard'] for k, f in FEATURES.items()}
    profile = PROFILES[key]
    if profile['an'] == '*':
        return dict.fromkeys(FEATURES, True)
    chosen, off = set(profile['an']), set(profile.get('aus', ()))
    return {k: k in chosen or bool(parent(k)) and f['standard'] and k not in off for k, f in FEATURES.items()}


def values(settings):
    """Die eigene Auswahl: das Profil und darüber die Abweichungen. Noch ohne Abhängigkeiten."""
    return dict(profile_values(settings['profil'], settings['profile']), **{k: v for k, v in settings['funktionen'].items() if k in FEATURES})


def available(key, facts):
    """Eingerichtet und erlaubt? facts nennt, was es in dieser Installation gibt und ob die Person verwalten darf."""
    f = FEATURES[key]
    return (not f.get('wenn') or bool(facts.get(f['wenn']))) and (f.get('recht') != 'verwalter' or bool(facts.get('verwalter'))) and all(available(k, facts) for k in needs(key))


def enabled(key, chosen, facts):
    """Wirksam ist eine Funktion erst, wenn sie verfügbar, erlaubt und gewählt ist und alles läuft, was sie braucht."""
    f = FEATURES[key]
    return available(key, facts) and chosen[key] and all(enabled(k, chosen, facts) for k in needs(key)) and (not f.get('eine') or any(enabled(k, chosen, facts) for k in f['eine']))


def pages(settings, facts):
    chosen = values(settings)
    return [p for p, page in PAGES.items() if any(enabled(k, chosen, facts) for k in page['funktionen'])]


# --- Lesen und prüfen -----------------------------------------------------

def blank(profile=FRESH):
    return dict(version=VERSION, profil=profile, funktionen={}, navigation={}, massnahmen={}, aussehen={}, profile=[])


def allowed(field, value):
    preset, choices = field
    if isinstance(preset, list):
        return isinstance(value, list) and all(isinstance(v, str) and v in choices for v in value) and len(set(value)) == len(value)
    return type(value) is type(preset) and value in choices


def clean(stored):
    """Gespeichertes lesen. Was diese Fassung nicht kennt oder was ungültig ist, bleibt außen vor, statt die Seite zu stören."""
    settings = blank('')
    if not isinstance(stored, dict):
        return settings
    for part, fields in PARTS.items():
        kept = stored.get(part) if isinstance(stored.get(part), dict) else {}
        settings[part] = {k: v for k, v in kept.items() if k in fields and allowed(fields[k], v)}
    if 'spalten' in settings['massnahmen'] and 'titel' not in settings['massnahmen']['spalten']:
        del settings['massnahmen']['spalten']
    flags = lambda data: {k: v for k, v in data.items() if k in FEATURES and type(v) is bool} if isinstance(data, dict) else {}
    settings['funktionen'] = flags(stored.get('funktionen'))
    for p in stored.get('profile') if isinstance(stored.get('profile'), list) else ():
        if isinstance(p, dict) and isinstance(p.get('id'), str) and isinstance(p.get('name'), str):
            settings['profile'].append(dict(id=p['id'], name=p['name'], funktionen=flags(p.get('funktionen')), navigation=clean(dict(navigation=p.get('navigation')))['navigation']))
    settings['profil'] = stored.get('profil') if stored.get('profil') in (*PROFILES, *(p['id'] for p in settings['profile'])) else ''
    return tidy(settings)


def tidy(settings):
    """Gemerkt werden nur Abweichungen vom Profil. So lässt sich zeigen, ob es angepasst ist, und neue Funktionen bekommen ihre Vorgabe."""
    base = profile_values(settings['profil'], settings['profile'])
    settings['funktionen'] = {k: v for k, v in settings['funktionen'].items() if base[k] != v}
    chosen = values(settings)
    for key, f in FEATURES.items():
        # Ein Modul ohne Ansicht wäre leer. Dann gilt die erste.
        if f.get('mindestens') and not any(chosen[k] for k in f['mindestens']):
            settings['funktionen'][f['mindestens'][0]] = True
            if base[f['mindestens'][0]]:
                del settings['funktionen'][f['mindestens'][0]]
    return settings


def full(settings):
    """Mit allen Vorgaben, so wie der Browser es braucht."""
    return dict(settings, **{part: {k: settings[part].get(k, preset) for k, (preset, _) in fields.items()} for part, fields in PARTS.items()})


def reachable(settings, facts):
    if not pages(settings, facts):
        raise ValueError('Mindestens ein Modul mit eigener Seite bleibt eingeschaltet')
    return settings


def merge(settings, change, facts):
    """Eine Änderung prüfen und übernehmen. Es kommen nur die geänderten Felder, damit zwei Geräte sich nicht gegenseitig überschreiben."""
    if not isinstance(change, dict) or not change or set(change)-{'funktionen', *PARTS}:
        raise ValueError('Ungültige Anfrage')
    settings = clean(settings)
    for part, fields in PARTS.items():
        new = change.get(part, {})
        if not isinstance(new, dict) or any(k not in fields or not allowed(fields[k], v) for k, v in new.items()):
            raise ValueError('Eine Einstellung hat einen unbekannten Wert')
        if 'titel' not in new.get('spalten', ['titel']):
            raise ValueError('Die Spalte „Maßnahme“ bleibt immer sichtbar')
        settings[part].update(new)
    flags = change.get('funktionen', {})
    if not isinstance(flags, dict) or any(k not in FEATURES or type(v) is not bool for k, v in flags.items()):
        raise ValueError('Diese Funktion ist unbekannt')
    for key, on in flags.items():
        if on and FEATURES[key].get('recht') == 'verwalter' and not facts.get('verwalter'):
            raise PermissionError('Das dürfen nur Verwalter')
        settings['funktionen'][key] = on
    chosen = values(settings)
    for key, f in FEATURES.items():
        if f.get('mindestens') and set(flags) & set(f['mindestens']) and not any(chosen[k] for k in f['mindestens']):
            raise ValueError('Mindestens eine Ansicht von „{}“ bleibt eingeschaltet'.format(f['name']))
    # Fiel das letzte Modul von außen weg, etwa weil Tenable getrennt wurde, bleiben andere Einstellungen trotzdem änderbar.
    return reachable(tidy(settings), facts) if flags else tidy(settings)


# --- Arbeitsprofile -------------------------------------------------------

def name_of(value):
    name = ' '.join(value.split()) if isinstance(value, str) else ''
    if not 1 <= len(name) <= 40 or not name.isprintable():
        raise ValueError('Bitte einen Namen mit höchstens 40 Zeichen eintragen')
    return name


def free_name(value, others):
    name = name_of(value)
    if any(p['name'].casefold() == name.casefold() for p in others):
        raise ValueError('Ein eigenes Profil mit diesem Namen gibt es schon')
    return name


def profile(settings, data, facts):
    """Profil anwenden, das Jetzige als eigenes Profil speichern, umbenennen oder löschen. Rechte und fachliche Daten bleiben unberührt."""
    settings, action, key = clean(settings), data.get('aktion'), data.get('id')
    if set(data)-{'aktion', 'id', 'name'} or key is not None and not isinstance(key, str):
        raise ValueError('Ungültige Anfrage')
    own = settings['profile']
    mine = next((p for p in own if p['id'] == key), None)
    if action == 'anwenden':
        if not mine and key not in PROFILES:
            raise ValueError('Dieses Arbeitsprofil gibt es nicht')
        # Das Menü folgt den Funktionen. Favoriten, Reihenfolge und Startseite bleiben, nur ein eigenes Profil bringt seine Navigation mit.
        settings.update(profil=key, funktionen={}, navigation=dict(mine['navigation']) if mine else settings['navigation'])
        return reachable(tidy(settings), facts)
    elif action == 'speichern':
        name = free_name(data.get('name'), own)
        if len(own) >= OWN:
            raise ValueError('Möglich sind höchstens {} eigene Profile'.format(OWN))
        fresh = 'eigen{}'.format(max([int(p['id'][5:]) for p in own if p['id'][5:].isdecimal()] or [0])+1)
        own.append(dict(id=fresh, name=name, funktionen=values(settings), navigation=dict(settings['navigation'])))
        settings.update(profil=fresh, funktionen={})
    elif action == 'umbenennen' and mine:
        mine['name'] = free_name(data.get('name'), [p for p in own if p is not mine])
    elif action == 'loeschen' and mine:
        # Wer es gerade nutzt, behält seine Auswahl.
        chosen = values(settings)
        own.remove(mine)
        if settings['profil'] == key:
            settings.update(profil='', funktionen=chosen)
    else:
        raise ValueError('Dieses Arbeitsprofil gibt es nicht')
    return tidy(settings)


def reset(settings, part):
    """Einen Bereich oder alles auf die Vorgabe zurücksetzen. Eigene Profile und fachliche Daten bleiben erhalten."""
    settings = clean(settings)
    if part == 'alles':
        return dict(blank(), profile=settings['profile'])
    if part == 'funktionen':
        # Zurück zum gewählten Profil. Ohne Profil gilt wieder die Vorgabe jeder Funktion.
        return tidy(dict(settings, funktionen={}))
    if not isinstance(part, str) or part not in PARTS:
        raise ValueError('Diesen Bereich gibt es nicht')
    return dict(settings, **{part: {}})
