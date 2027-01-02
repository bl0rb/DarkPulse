"""Empfehlungen und Fristen von NIST und BSI. Ohne Datenbank und Netz.

Die geprüften Einträge stehen in empfehlungen.json, jeder mit Datum, Geltung und Quelle. Die Fristen je Verfahren liest Lagebild zusätzlich
aus dem Katalog, den NIST als JSON veröffentlicht. Weicht er von einem Eintrag ab, gilt der Katalog, und der Eintrag sagt das.
"""
import datetime as dt
import json
import re
from pathlib import Path

REGISTER = json.loads(Path(__file__).with_name('empfehlungen.json').read_text(encoding='utf-8'))
ENTRIES, CHECKED = REGISTER['eintraege'], REGISTER['geprueft']
STATUS = ('acceptable', 'deprecated', 'legacy-use', 'disallowed')
OVER = ('legacy-use', 'disallowed')  # Für neuen Schutz ist es dann vorbei.
# Nur was neuen Schutz anwendet. Das Prüfen alter Signaturen und das Lesen alter Daten bleibt nach NIST länger erlaubt und hätte andere Fristen.
USES = {'sign': 'Signieren', 'ke-initiate': 'Schlüsselaustausch', 'key-establish': 'Schlüsselaustausch', 'encrypt': 'Verschlüsseln', 'apply': 'Hashen', 'mac-generate': 'Prüfsummen mit Schlüssel (MAC)',
        'derive': 'Schlüsselableitung', 'generate': 'Zufallszahlen', 'wrap': 'Schlüsselverpackung'}
LIMITS = {'modulus_bits': 'RSA ', 'p_bits': 'DH ', 'key_strength': 'Schlüsselstärke '}
LISTS = ('curve', 'hash', 'block_cipher', 'domain_parameters', 'prf', 'mac', 'aux_function')
CURVES = {'edwards25519': 'Ed25519', 'edwards448': 'Ed448'}
SOON = 365  # Tage, ab denen eine Frist als nah gilt
# Meldungen mit Bezug zu Kryptografie. Alle anderen bleiben sichtbar, nur ohne diese Kennzeichnung.
CRYPTO = re.compile(r'krypt(?!owähr)|crypt|quanten|quantum|post-quant|\bpqc\b|\btls\b|02102|mceliece|ellipti|pseudorandom|threshold call|\b(?:sp )?800-(?:38|52|56|57|90|107|108|131|185|186|208|227)(?!\d)|\bfips 20[3-6]\b', re.I)


def day(value):
    """Ein Tag aus dem Katalog. Alles andere als JJJJ-MM-TT ist ein Fehler und keine fehlende Frist."""
    if value is None:
        return None
    return dt.date.fromisoformat(value).isoformat()


def bits(limits, what):
    """{'gte': 112, 'lt': 128} -> „Schlüsselstärke 112 bis 127 Bit“"""
    low, high = limits.get('gte'), limits.get('lt')
    if not limits or set(limits)-{'gte', 'lt'} or any(type(v) is not int for v in limits.values()):
        raise ValueError('Unbekannte Grenze im NIST-Katalog')
    size = '{} bis {} Bit'.format(low, high-1) if low and high else 'ab {} Bit'.format(low) if low else 'unter {} Bit'.format(high)
    return what+size


def scope(parameters):
    """(einzelne Werte, übriger Geltungsbereich). Ein unbekanntes Merkmal ist ein Fehler, sonst gälte eine Frist scheinbar für mehr, als NIST sagt."""
    values, rest = [''], []
    for key, value in parameters.items():
        if key in LIMITS:
            rest.append(bits(value, LIMITS[key]))
        elif key == 'domain_size' and list(value) == ['lt'] and type(value['lt']) is int:
            rest.append('Wertebereich unter {}'.format(value['lt']))
        elif key in LISTS and isinstance(value, list) and value and all(isinstance(v, str) for v in value):
            names = [CURVES.get(v, v)[:40] for v in value]
            if key in ('curve', 'hash') and values == ['']:
                values = names
            else:
                rest.append(', '.join(names))
        else:
            raise ValueError('Unbekanntes Merkmal im NIST-Katalog: '+str(key)[:40])
    return values, ' · '.join(rest)


def steps(timeline):
    """[[Status, erster Tag, letzter Tag], …], lückenlos und mit offenem Ende."""
    found = [[s['status'], day(s.get('from')), day(s.get('until'))] for s in timeline]
    if not found or any(s not in STATUS for s, _, _ in found):
        raise ValueError('Unbekannter Status im NIST-Katalog')
    if found[0][1] or found[-1][2]:
        raise ValueError('Zeitplan ohne Anfang oder Ende im NIST-Katalog')
    for (_, _, until), (_, start, _) in zip(found, found[1:]):
        if not until or not start or dt.date.fromisoformat(until)+dt.timedelta(days=1) != dt.date.fromisoformat(start):
            raise ValueError('Lücke zwischen zwei Fristen im NIST-Katalog')
    return found


def catalogue(raw):
    """Eine Angabe je Verfahren, Einsatz und einzelner Kurve oder Hashfunktion. Zusammengefasst wird erst für die Anzeige, siehe table.

    Auch Angaben ohne Frist zählen. Nur so fällt auf, wenn NIST etwas sofort verbietet oder eine Frist streicht.
    """
    data = json.loads(raw)
    records = data.get('records') if isinstance(data, dict) else None
    if not isinstance(records, list) or not records:
        raise ValueError('NIST-Katalog ohne Einträge')
    found = {}
    for record in records:
        for entry in record['status']:
            plan, name = steps(entry['timeline']), str(record['name'])[:80]
            uses = list(dict.fromkeys(USES[u] for u in entry['uses'] if u in USES))
            if not uses:
                continue
            try:
                values, rest = scope(entry.get('parameters') or {})
            except ValueError:
                if len(plan) > 1:
                    raise
                continue  # Ohne Frist fehlt die Angabe nur, eine falsche entsteht nicht.
            for use in uses:
                for value in values:
                    fact = dict(verfahren=name, einsatz=use, wert=value, rest=rest, stufen=plan, quanten=bool(record.get('quantum_vulnerable')))
                    if found.setdefault(key_of(fact), fact)['stufen'] != plan:
                        raise ValueError('Widersprüchliche Fristen im NIST-Katalog: '+name)
    if not any(len(f['stufen']) > 1 for f in found.values()):
        raise ValueError('NIST-Katalog ohne Fristen')
    return list(found.values())


def key_of(fact):
    return ' | '.join(fact[k] for k in ('verfahren', 'einsatz', 'wert', 'rest'))


def compare(facts, before, today):
    """Verschobene Fristen merken. Der frühere Zeitplan bleibt mit dem Tag der Änderung an der Angabe stehen."""
    old = {key_of(f): f for f in before}
    for fact in facts:
        last = old.get(key_of(fact))
        if last and last['stufen'] != fact['stufen']:
            fact.update(vorher=last['stufen'], geaendert=today)
        elif last and last.get('vorher'):
            fact.update(vorher=last['vorher'], geaendert=last['geaendert'])
    return facts


def now_and_next(plan, today):
    """Heutiger Status, sein letzter Tag und was danach gilt."""
    n = next(n for n, (_, _, until) in enumerate(plan) if not until or today <= until)
    return dict(status=plan[n][0], bis=plan[n][2], danach=plan[n+1][0] if n+1 < len(plan) else None)


def end_of(plan):
    """Letzter Tag, an dem neuer Schutz damit noch zulässig ist."""
    return next((plan[n-1][2] for n, s in enumerate(plan) if n and s[0] in OVER), None)


def left(until, today):
    return (dt.date.fromisoformat(until)-dt.date.fromisoformat(today)).days


def merged(rows, field, many):
    """Zeilen zusammenfassen, die sich nur in diesem Feld unterscheiden."""
    groups = {}
    for row in rows:
        same = json.dumps({k: v for k, v in row.items() if k != field}, sort_keys=True)
        groups.setdefault(same, dict(row, **{many: []}))[many].append(row[field])
    return [{k: v for k, v in row.items() if k != field} for row in groups.values()]


def table(facts, today):
    """Zeilen für die Anzeige. In einer Zeile steht nur, was in allem übereinstimmt, auch im Einsatz."""
    rows = merged(merged(merged(facts, 'einsatz', 'einsaetze'), 'wert', 'werte'), 'verfahren', 'namen')
    found = []
    for r in rows:
        end = end_of(r['stufen'])
        found.append(dict(id=' '.join([*r['namen'], *r['werte'], r['rest'], *r['einsaetze']]), verfahren=r['namen'], einsatz=r['einsaetze'], umfang=' · '.join(filter(None, (', '.join(filter(None, r['werte'])), r['rest']))),
                          quanten=r['quanten'], **now_and_next(r['stufen'], today), ende=end, geaendert=r.get('geaendert'), vorher_ende=end_of(r['vorher']) if r.get('vorher') else None))
    return sorted(found, key=lambda r: (not r['quanten'], r['ende'] or '', r['bis'] or '', r['id']))


def check(entry, facts):
    """Den geprüften Text mit dem Katalog vergleichen: was sich geändert hat und welches Datum jetzt gilt. Es zählt die strengste Angabe."""
    want, notes, dates = entry['nist'], set(), []
    for name, value, use in want['angaben']:
        plan = next((f['stufen'] for f in facts if (f['verfahren'], f['einsatz']) == (name, use) and value in (f['wert'], f['rest'])), None)
        if plan is None:
            notes.add('fehlt')
            continue
        end, fine = end_of(plan), next((until for status, _, until in plan if status == 'acceptable'), None)
        if plan[0][0] in OVER:
            notes.add('verboten')
        elif want['bis'] == 'zulaessig' and plan[0][0] != 'acceptable':
            notes.add('veraltet')
            dates += [end] if end else []
        else:
            until = fine if want['bis'] == 'zulaessig' else end
            notes |= set() if until == entry['frist'] else {'datum'} if until else {'keine'}
            dates += [until] if until else []
    note = next((n for n in ('verboten', 'veraltet', 'datum', 'fehlt', 'keine') if n in notes), None)
    if not note:
        return {}
    until = None if note == 'verboten' else min(dates, default=entry['frist'] if note == 'fehlt' else None)
    return dict(katalog=note, frist=until, fristart='Letzter zulässiger Tag' if note == 'veraltet' else entry['fristart'])


def overview(facts, today):
    """Einträge und Fristen für die Oberfläche, das Dringendste zuerst."""
    entries = []
    for e in ENTRIES:
        e = dict(e, katalog=None)
        if facts and e.get('nist'):
            e.update(check(e, facts))
        e.pop('nist', None)
        e['tage'] = left(e['frist'], today) if e['frist'] else None
        entries.append(e)
    # Nahe Fristen zuerst, dann Empfehlungen ohne Datum, denn sie gelten ab sofort. Danach ferne Fristen, zuletzt Abgelaufenes.
    entries.sort(key=lambda e: e['datum'], reverse=True)
    entries.sort(key=lambda e: (1, 0) if e['tage'] is None else (3, -e['tage']) if e['tage'] < 0 else (0 if e['tage'] <= SOON else 2, e['tage']))
    dated = [f for f in facts if len(f['stufen']) > 1 or f.get('vorher')]
    gone = [f for f in facts if len(f['stufen']) == 1 and not f.get('vorher') and f['stufen'][0][0] in OVER]
    return dict(eintraege=entries, plan=table(dated, today), verboten=table(gone, today), bald=SOON)
