"""Eigene Bewertung nach festen Regeln: Relevanz je Sachverhalt und daraus die eigene Bedrohungsstufe. Ohne Datenbank und Netz.

Alle Punkte und Schwellen stehen hier und sind gesetzt, nicht statistisch hergeleitet. Der Wert ordnet nach Dringlichkeit, er ist keine Eintrittswahrscheinlichkeit.
Verwandte Merkmale zählen als Gruppe, darin gilt nur das stärkste. So wird aus KEV-Eintrag, Zero-Day-Hinweis und hohem EPSS nicht dreimal dieselbe Aussage.
"""
from datetime import date

import analysis
import profil

FORMULA = 2  # Bei jeder Änderung an Punkten oder Regeln erhöhen. Der Verlauf kennzeichnet den Wechsel.

# Höchstpunkte je Gruppe, zusammen 100.
CVE_PARTS = {'eigen': ('Eigene Betroffenheit', 50), 'nutzung': ('Ausnutzung', 30), 'schwere': ('Technische Schwere', 12), 'frisch': ('Aktualität', 8)}
CASE_PARTS = {'eigen': ('Eigene Betroffenheit', 30), 'branche': ('Branche', 25), 'art': ('Angriffsart', 20), 'land': ('Region', 15), 'frisch': ('Aktualität', 10)}
# Anteil der Punkte für „Eigene Betroffenheit“
HIT = {'system': 1, 'bestaetigt': .9, 'moeglich': .45, 'name': .7, 'wort': .3, 'offen': .3}
SUPPLIER = {'gemeldet': 1, 'behauptet': .6, 'pruefen': .4}
PROOF = {'bestaetigt': 1, 'berichtet': .9, 'behauptet': .7}  # Reine Behauptungen der Täter zählen weniger.
UNKNOWN = .4  # Ist Branche oder Land unbekannt, zählt dieser Anteil. Null hieße „betrifft uns nicht“, und das weiß niemand.
NAMED = 90  # Wird die eigene Organisation genannt, gilt mindestens dieser Wert.
IMPORTANT = 85  # Wichtige Namen und Firmen: So viele Punkte gelten bei Gewicht 100 mindestens, sonst im Verhältnis. Sicherheitshinweise sind davon ausgenommen.
RELEVANCE = [(80, 'Sehr hohe persönliche Relevanz', 4), (60, 'Hohe persönliche Relevanz', 3), (35, 'Mittlere persönliche Relevanz', 2), (0, 'Geringe persönliche Relevanz', 1)]
OWN, AROUND = 70, 30  # Höchstpunkte der eigenen Stufe: eigene Risiken und Umfeld
TOP = 5
WEIGHTS = {'hoch': 100, 'mittel': 60, 'gering': 30}


def factor(weight):
    """Kritikalität 0 bis 100 als Faktor 0,5 bis 1. Auch auf einem unwichtigen System bleibt eine ausgenutzte Lücke ein Befund."""
    return .5+.5*(profil.UNSET if weight is None else weight)/100


def age(day, today):
    return max(0, (date.fromisoformat(today)-date.fromisoformat(day[:10])).days) if day else 99


def fresh(day, today, most):
    days = age(day, today)
    return most if days <= 7 else round(most*.6) if days <= 14 else round(most*.25) if days <= 30 else 0


def finish(parts, layout, gaps, reasons, least=0):
    rows = [dict(key=k, name=name, points=round(parts.get(k, (0, ''))[0], 1), most=most, text=parts.get(k, (0, ''))[1]) for k, (name, most) in layout.items()]
    score = max(least, min(100, round(sum(r['points'] for r in rows))))
    level = next(l for l in RELEVANCE if score >= l[0])
    return dict(score=score, level=level[1], step=level[2], parts=rows, gaps=gaps, reasons=reasons)


def nothing(layout, reason):
    return dict(finish({}, layout, [], [reason]), off=True)


def cve(c, today, checked=True):
    """Relevanz einer Schwachstelle. c nennt score, epss, added, ransom, day, flag (dokumentierte Ausnutzung), hosts, critical (kritisches System), hits [(Befund, Kritikalität, Name)] und word.

    checked ist falsch, wenn weder Watchlist noch Tenable eingerichtet sind.
    """
    parts, gaps, reasons = {}, [], []
    hits = sorted((h for h in c['hits'] if h[0] in ('bestaetigt', 'moeglich')), key=lambda h: -HIT[h[0]]*factor(h[1]))
    most = CVE_PARTS['eigen'][1]
    options = [(most*HIT[state]*factor(weight), 'Eingesetzte Version ist betroffen: '+name if state == 'bestaetigt' else 'Möglicher Treffer in der Watchlist: '+name) for state, weight, name in hits[:1]]
    if c['hosts']:
        options.append((most*HIT['system']*factor(100 if c.get('critical') else None), 'Eigene Systeme betroffen laut Tenable: {}'.format(c['hosts'])))
    names = c.get('names') or ()
    if names:
        options.append((most*HIT['name']*factor(names[0][0]), 'Wichtiger Name: '+', '.join(n for _, n in names)))
    if c.get('word'):
        options.append((most*HIT['wort'], 'Eigenes Schlüsselwort: '+c['word']))
    if not options and any(h[0] == 'nicht' for h in c['hits']):
        return nothing(CVE_PARTS, 'Die eingesetzte Version ist laut Datensatz nicht betroffen')
    if not options and not checked:
        options.append((most*HIT['offen'], 'Ob ihr betroffen seid, lässt sich nicht prüfen'))
        gaps.append('Es sind keine Produkte hinterlegt und Tenable ist nicht verbunden')
    if options:
        parts['eigen'] = max(options)
        reasons += [text for _, text in sorted(options, reverse=True)]
    if hits and hits[0][0] == 'moeglich' and not c['hosts']:
        gaps.append('Die Betroffenheit ist nur möglich, die Version fehlt oder ist nicht vergleichbar')
    most = CVE_PARTS['nutzung'][1]
    used = [(most, 'Aktive Ausnutzung bestätigt'+(', auch durch Ransomware' if c['ransom'] else ''))] if c['added'] else []
    if c.get('flag'):
        used.append((most*.85, 'Hinweis auf Ausnutzung: '+c['flag']))
    if c['epss'] is None:
        gaps.append('EPSS-Wert fehlt')
    else:
        used.append((most*.9*c['epss'], 'EPSS '+analysis.percent(c['epss'])))
    if used:
        parts['nutzung'] = max(used)
        if parts['nutzung'][0] >= 3:
            reasons.append(parts['nutzung'][1])
    most = CVE_PARTS['schwere'][1]
    if c['score'] is None:
        parts['schwere'] = most/2, 'CVSS-Wert fehlt, gerechnet wird mit der Mitte'
        gaps.append('CVSS-Wert fehlt')
    else:
        parts['schwere'] = most*c['score']/10, 'CVSS '+'{:.1f}'.format(c['score']).replace('.', ',')
        if c['score'] >= 9:
            reasons.append('Kritische Schwere, '+parts['schwere'][1])
    parts['frisch'] = fresh(c['day'], today, CVE_PARTS['frisch'][1]), 'Stand '+'.'.join(reversed((c['day'] or '')[:10].split('-')))
    return dict(finish(parts, CVE_PARTS, gaps, reasons), names=[n for _, n in names])


def case(profile, i, today, suppliers=(), names=(), important=IMPORTANT):
    """Relevanz eines Vorfalls oder Berichts. i nennt title, text (alles zum Suchen), sector, codes, origins, topic, status und day. suppliers sind (Art, Kritikalität, Name)."""
    org, parts, gaps, reasons = profile['organisation'], {}, [], []
    own = profil.named([n for n in (org['name'], *org['synonyme']) if n], i['text'])
    if profil.named(org['ausschluss'], i['text']) and not own and not suppliers and not names:
        return nothing(CASE_PARTS, 'Ausschlussbegriff: '+profil.named(org['ausschluss'], i['text']))
    word, proof = profil.named(org['schluesselwoerter'], i['text']), PROOF[i['status']]
    options, most = [], CASE_PARTS['eigen'][1]
    if own:
        options.append((most, 'Die eigene Organisation wird genannt: '+own))
    for state, weight, name in suppliers:
        options.append((most*SUPPLIER[state]*factor(weight), 'Lieferant betroffen: '+name))
    if names:
        options.append((most*factor(names[0][0]), 'Wichtiger Name: '+', '.join(n for _, n in names)))
    if word:
        options.append((most*.5, 'Eigenes Schlüsselwort: '+word))
    if options:
        parts['eigen'] = max(options)
        reasons += [text for _, text in sorted(options, reverse=True)]
    branch, place, kind = profil.branch(profile, i['text'], i['sector']), profil.place(profile, i['codes']), profil.kind(profile, i['text'], i['topic'])
    if branch and not branch[0] and not options:
        return nothing(CASE_PARTS, 'Branche wird ignoriert: '+branch[1])
    most = CASE_PARTS['branche'][1]
    if branch:
        parts['branche'] = most*branch[0]/100, 'Branche {}, Gewicht {}'.format(branch[1], branch[0])
        if branch[0] >= 60:
            reasons.append('Angriff in einer für euch wichtigen Branche: '+branch[1])
        if not branch[2]:
            gaps.append('Die genaue Branche ist nicht bekannt')
    else:
        parts['branche'] = most*UNKNOWN, 'Branche unbekannt'
        gaps.append('Die Branche ist nicht bekannt')
    most = CASE_PARTS['land'][1]
    if place:
        parts['land'] = most*place[0]/100, 'Land {}, Gewicht {}'.format(place[1], place[0])
        if place[0] >= 60:
            reasons.append('Vorfall in einer für euch wichtigen Region')
    else:
        parts['land'] = most*UNKNOWN, 'Land unbekannt'
        gaps.append('Das betroffene Land ist nicht bekannt')
    origin = max(((profile['herkunft'][c], c) for c in i['origins'] if c in profile['herkunft']), default=None)
    if origin and most*origin[0]/100 > parts['land'][0]:
        # Betroffenes Land und zugeschriebene Herkunft sind verschiedene Aussagen, gezählt wird nur die stärkere.
        parts['land'] = most*origin[0]/100, 'Zugeschriebene Herkunft {}, Gewicht {}'.format(origin[1], origin[0])
    kind = kind or (profile['arten'].get('Sonstige Angriffe', 0), 'Sonstige Angriffe')
    parts['art'] = CASE_PARTS['art'][1]*kind[0]/100, 'Angriffsart {}, Gewicht {}'.format(kind[1], kind[0])
    if kind[0] >= 75:
        reasons.append('Für euch wichtige Angriffsart: '+kind[1])
    if proof < 1:
        for key in ('eigen', 'branche', 'land', 'art'):
            if key in parts:
                parts[key] = parts[key][0]*proof, parts[key][1]
    if i['status'] == 'behauptet':
        gaps.append('Unbestätigte Behauptung der Täter')
    parts['frisch'] = fresh(i['day'], today, CASE_PARTS['frisch'][1]), 'Stand '+'.'.join(reversed(i['day'][:10].split('-')))
    least = max(NAMED if own else 0, important*names[0][0]/100 if names else 0)
    return dict(finish(parts, CASE_PARTS, gaps, reasons, round(least*proof)), names=[n for _, n in names])


def level(risks, around, coverage):
    """Eigene Bedrohungsstufe. risks sind die schon gebündelten eigenen Risiken, around Vorfälle ohne eigene Betroffenheit, coverage [(Name, Gewicht, vorhanden, Hinweis)]."""
    own = sorted((r['score'] for r in risks), reverse=True)[:TOP]
    near = sorted((r['score'] for r in around), reverse=True)[:TOP]
    filled = lambda values: sum(values)/TOP
    own_score, near_score = (.8*own[0]+.2*filled(own) if own else 0), filled(near)
    total, have = sum(c[1] for c in coverage), sum(c[1] for c in coverage if c[2])
    share = round(100*have/total)
    names = '; '.join('{} ({})'.format(r['title'], r['score']) for r in sorted(risks, key=lambda r: -r['score'])[:3])
    factors = [dict(key='eigen', name='Eigene Risiken', weight=OWN, score=round(own_score), share=round(own_score*OWN/100, 1), value='{} Risiken mit eigener Betroffenheit'.format(len(risks)),
                    rule='80 % das schwerste Risiko, 20 % der Schnitt der fünf schwersten'),
               dict(key='umfeld', name='Umfeld', weight=AROUND, score=round(near_score), share=round(near_score*AROUND/100, 1), value='{} Vorfälle ohne eigene Betroffenheit bewertet'.format(len(around)),
                    rule='Schnitt der fünf relevantesten Vorfälle in Branche, Region und Angriffsart')]
    missing = [c[3] for c in coverage if not c[2]]
    result = dict(formula=FORMULA, factors=factors, coverage=share, missing=missing, partial=False, score=None, level='Unbekannt', step=0)
    if share < 100*analysis.MIN_COVERAGE:
        return dict(result, reason='Zu wenige Daten für eine eigene Einstufung. Es liegen {} % der Grundlage vor, nötig sind {} %.'.format(share, round(100*analysis.MIN_COVERAGE)))
    result['score'] = round(own_score*OWN/100+near_score*AROUND/100)
    _, result['level'], result['step'] = next(l for l in analysis.LEVELS if result['score'] >= l[0])
    result['reason'] = 'Schwerste eigene Risiken: '+names+'.' if own else 'Kein eigenes Risiko gefunden, bewertet ist nur das Umfeld.'
    return result


def explain():
    """Die Regeln als Tabelle für die Oberfläche."""
    return dict(formula=FORMULA, cve=[[n, m] for n, m in CVE_PARTS.values()], case=[[n, m] for n, m in CASE_PARTS.values()], own=OWN, around=AROUND, important=IMPORTANT, levels=[[l[0], l[1]] for l in RELEVANCE])
