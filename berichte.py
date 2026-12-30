"""Persönliche Briefings und Berichte nach festen Regeln, ohne KI, Datenbank und Netz. Beide bestehen aus denselben Abschnitten.

facts kommt aus app.report_facts. Alles bleibt auf dem Rechner, an die KI geht davon nichts, außer ein Verwalter erlaubt es für ein Modell im eigenen Netz.
"""
import massnahmen

# Abschnitt -> Überschrift
SECTIONS = {'organisation': 'Organisation', 'lage': 'Eigene und weltweite Lage', 'risiken': 'Was uns betrifft', 'massnahmen': 'Offene Maßnahmen', 'akzeptiert': 'Akzeptierte Risiken', 'schwachstellen': 'Dringende Updates', 'neu': 'Neu zu unseren Produkten',
            'lieferanten': 'Lieferanten mit offenen Fällen', 'abhaengigkeiten': 'Abhängigkeiten', 'branche': 'Branche', 'verlauf': 'Entwicklung', 'rahmen': 'Bezug zu Anforderungen', 'daten': 'Datenlage und Grenzen'}
BRIEFINGS = {
    'morgen': ('Persönliches Morgenbriefing', ('lage', 'risiken', 'massnahmen', 'neu', 'lieferanten', 'daten')),
    'management': ('Management-Briefing', ('lage', 'risiken', 'lieferanten', 'massnahmen', 'daten')),
    'technik': ('Technisches Briefing', ('schwachstellen', 'risiken', 'neu', 'massnahmen', 'daten')),
    'branche': ('Branchenbriefing', ('branche', 'lage', 'daten')),
    'lieferanten': ('Lieferantenbriefing', ('lieferanten', 'abhaengigkeiten', 'daten')),
    'woche': ('Wochenrückblick', ('verlauf', 'lage', 'branche', 'massnahmen', 'daten')),
}
REPORTS = {
    'leitung': ('Bericht für die Geschäftsführung', ('lage', 'risiken', 'lieferanten', 'massnahmen', 'verlauf', 'daten')),
    'ciso': ('Bericht für den CISO', ('lage', 'risiken', 'massnahmen', 'akzeptiert', 'lieferanten', 'abhaengigkeiten', 'verlauf', 'branche', 'daten')),
    'it': ('Bericht für die IT-Leitung', ('lage', 'schwachstellen', 'risiken', 'massnahmen', 'neu', 'daten')),
    'isb': ('Bericht für Informationssicherheitsbeauftragte', ('organisation', 'lage', 'risiken', 'massnahmen', 'akzeptiert', 'lieferanten', 'verlauf', 'daten')),
    'dora': ('Arbeitshilfe zu DORA', ('organisation', 'rahmen', 'lage', 'risiken', 'lieferanten', 'abhaengigkeiten', 'massnahmen', 'akzeptiert', 'verlauf', 'daten')),
    'nis2': ('Arbeitshilfe zu NIS2', ('organisation', 'rahmen', 'lage', 'risiken', 'lieferanten', 'abhaengigkeiten', 'massnahmen', 'akzeptiert', 'verlauf', 'daten')),
    'iso': ('Arbeitshilfe zu ISO 27001', ('organisation', 'rahmen', 'lage', 'risiken', 'schwachstellen', 'lieferanten', 'massnahmen', 'akzeptiert', 'verlauf', 'daten')),
    'branche': ('Persönlicher Branchenbericht', ('branche', 'lage', 'risiken', 'lieferanten', 'daten')),
}
NO_PROOF = 'Dieser Bericht unterstützt die eigene Arbeit. Er belegt weder Konformität noch eine Zertifizierung und ersetzt keine rechtliche Prüfung.'
# Anforderung -> (was Lagebild dazu beiträgt, was offen bleibt)
FRAMES = {
    'dora': [('IKT-Risikomanagement (Art. 5 bis 16)', 'Eigene Risiken, Maßnahmen und akzeptierte Risiken mit Begründung', 'Governance, Schutzkonzepte und Notfallplanung'),
             ('Vorfälle (Art. 17 bis 23)', 'Hinweise auf Vorfälle bei Lieferanten und in der Branche', 'Eigene Vorfälle, Einstufung und Meldungen an die Aufsicht'),
             ('Tests (Art. 24 bis 27)', 'Bekannte Schwachstellen eigener Produkte und Systeme', 'Testprogramm und Penetrationstests'),
             ('Drittparteien (Art. 28 bis 44)', 'Lieferantenliste mit Kritikalität, Abhängigkeit und offenen Fällen', 'Informationsregister, Vertragsprüfung und Ausstiegspläne'),
             ('Informationsaustausch (Art. 45)', 'Öffentliche Warnungen und Lageinformationen', 'Vereinbarungen zum Austausch mit anderen Instituten')],
    'nis2': [('Risikoanalyse (Art. 21 Abs. 2 a)', 'Eigene Bedrohungsstufe, Risiken und Verlauf', 'Konzepte für die Sicherheit der Systeme'),
             ('Bewältigung von Vorfällen (Art. 21 Abs. 2 b)', 'Hinweise und Maßnahmen mit Verlauf', 'Prozesse zur Erkennung und Reaktion im eigenen Netz'),
             ('Lieferkette (Art. 21 Abs. 2 d)', 'Lieferantenliste, Abhängigkeiten und offene Fälle', 'Vertragliche Anforderungen und Prüfungen'),
             ('Schwachstellen (Art. 21 Abs. 2 e)', 'Abgleich eigener Produkte, bestätigte Ausnutzung und Updates', 'Sicherheit bei Entwicklung und Beschaffung'),
             ('Meldepflichten (Art. 23)', 'Keine automatische Meldung, nur Lageinformation', 'Fristen, Meldungen und Ansprechpartner')],
    'iso': [('A.5.7 Bedrohungsinformationen', 'Weltweite und eigene Lage aus benannten Quellen', 'Einbindung in das eigene Risikomanagement'),
            ('A.5.19 bis A.5.23 Lieferanten und Cloud', 'Lieferantenliste, Abhängigkeiten und offene Fälle', 'Vereinbarungen, Überwachung und Ausstieg'),
            ('A.5.24 bis A.5.28 Vorfälle', 'Maßnahmen mit Verantwortlichen und Verlauf', 'Eigener Vorfallprozess und Beweissicherung'),
            ('A.8.8 Technische Schwachstellen', 'Betroffene Produkte, Systeme und Updates', 'Nachweis der Umsetzung auf jedem System')],
}


def day(value):
    return '.'.join(reversed(value[:10].split('-'))) if value else '–'


def many(n, one, more):
    return '{} {}'.format(n, one if n == 1 else more)


def item(text, detail='', url='', source='', bold=False):
    return dict(text=text, detail=detail, url=url, source=source, bold=bold)


def section(key, f, full=True):
    """Ein Abschnitt als dict(key, title, items, empty). Leere Abschnitte sagen, warum sie leer sind."""
    items, empty = [], ''
    if key == 'organisation':
        o = f['organisation']
        items = [item('{}: {}'.format(name, value)) for name, value in (('Unternehmen', o['name']), ('Branche', o['branche']), ('Beschäftigte', o['groesse']), ('Standorte', ', '.join(o['standorte'])), ('Kritische Geschäftsprozesse', ', '.join(o['prozesse'])),
                 ('Kritische Systeme', ', '.join(o['systeme'])), ('Kritische Dienstleister', ', '.join(o['dienstleister'])), ('Rahmenbedingungen', ', '.join(o['regeln']))) if value]
        empty = 'Im Risikoprofil sind keine Angaben zur Organisation hinterlegt.'
    elif key == 'lage':
        m, w = f['mine'], f['threat']
        known = [(m['changes'][k], name) for k, name in (('day', 'zum Vortag'), ('week', 'zur Vorwoche')) if m['changes'].get(k)]
        # Mit „ · “ getrennte Teile übersetzt die englische Fassung einzeln.
        move = ['{:+d} {}'.format(c['value'], name) for c, name in known]+(['Profil oder Formel haben sich geändert'] if any(not c['same'] for c, _ in known) else [])
        items = [item('Eigene Bedrohungsstufe: '+m['level']+('' if m['score'] is None else ' ({} von 100 Punkten)'.format(m['score'])), m['reason'], bold=True)]
        items += [item('Veränderung', ' · '.join(move))] if move else []
        items.append(item('Weltweite Bedrohungsstufe: '+w['level']+('' if w['score'] is None else ' ({} von 100 Punkten)'.format(w['score'])), w['reason'], bold=True))
    elif key == 'risiken':
        items = [item('{} ({}/100)'.format(r['title'], r['score']), ' · '.join([*r['reasons'][:3], r['urgency'], r['advice']]), r['sources'][0]['url'] if r['sources'] else '', r['sources'][0]['source'] if r['sources'] else '', True) for r in f['risks'][:10 if full else 5]]
        empty = 'Kein eigenes Risiko gefunden. Das gilt nur für das, was hinterlegt und geprüft ist.'
    elif key == 'massnahmen':
        rows = [t for t in f['tasks'] if t['status'] in massnahmen.ACTIVE or t['frist'] == 'vorlage']
        late = sum(t['frist'] == 'ueberfaellig' for t in rows)
        items = [item('{} offen, davon {} überfällig'.format(many(len(rows), 'Maßnahme', 'Maßnahmen'), late), bold=True)] if rows else []
        items += [item(t['titel'], '{} · Priorität {}{}{}'.format(massnahmen.STATES[t['status']], massnahmen.PRIORITIES[t['prioritaet']], ' · '+t['verantwortlich'] if t['verantwortlich'] else ' · ohne Verantwortliche', ' · fällig '+day(t['faellig']) if t['faellig'] else '')) for t in rows[:20 if full else 5]]
        empty = 'Es sind keine offenen Maßnahmen erfasst.'
    elif key == 'akzeptiert':
        items = [item(t['titel'], 'Begründung: '+t['begruendung']+(' · Wiedervorlage '+day(t['wiedervorlage']) if t['wiedervorlage'] else ' · ohne Wiedervorlage')) for t in f['tasks'] if t['status'] == 'akzeptiert'][:30]
        empty = 'Es sind keine akzeptierten Risiken erfasst.'
    elif key == 'schwachstellen':
        items = [item('{} · {}'.format(u['id'], u['title']), u['why']+' · '+u['advice'], u['url'], 'Empfehlung', True) for u in f['updates'][:8 if full else 5]]
        empty = 'Im Zeitraum gibt es keine Einträge mit erhöhter Priorität.'
    elif key == 'neu':
        items = [item(i['title'], day(i['day']), i.get('url') or ('https://nvd.nist.gov/vuln/detail/'+i['id'] if i['kind'] == 'cve' else ''), ', '.join(i['sources'])) for i in f['news'][:12 if full else 5]]
        empty = 'In den letzten 24 Stunden gab es nichts Neues zu den hinterlegten Produkten.'
    elif key == 'lieferanten':
        words = {'gemeldet': 'Vorfall gemeldet', 'behauptet': 'nur von Tätern behauptet', 'pruefen': 'Zuordnung prüfen'}
        items = [item(s['name'], '; '.join('{} seit {}'.format(words[c['kind']], day(c['first'])) for c in s['open'][:3]), s['open'][0]['proofs'][0]['url'] if s['open'][0]['proofs'] else '', 'Beleg', True) for s in f['suppliers'] if s['open']][:20]
        empty = 'Zu den hinterlegten Lieferanten liegt keine offene Meldung vor.' if f['suppliers'] else 'Es sind keine eigenen Lieferanten hinterlegt.'
    elif key == 'abhaengigkeiten':
        d = f['dependencies']
        items = [item('{} (Abhängigkeit {}/100)'.format(r['name'], r['score']), '; '.join(r['reasons']+r['gaps'])) for r in sorted(d['rows'], key=lambda r: -r['score'])[:15 if full else 5]]
        items += [item('Konzern {}: {}'.format(g['name'], many(g['count'], 'Lieferant', 'Lieferanten')), ', '.join(g['names'])) for g in d['groups'][:5]]
        empty = 'Es sind keine eigenen Lieferanten hinterlegt.'
    elif key == 'branche':
        r = f['radar']
        if r.get('since'):
            where, total = ', '.join(f['branches']) or 'Alle Branchen', r['total']
            items = [item('{}: {} vom {} bis {}'.format(where, many(total['now'], 'Vorfall', 'Vorfälle'), day(r['start']), day(r['end'])), 'Einordnung der letzten 7 Tage: '+r['activity']['level']+('' if total['before'] is None else '. Zeitraum davor: {}'.format(total['before'])), bold=True)]
            for name, rows in (('Aktivste Gruppen', r['groups']), ('Häufigste Angriffsarten', r['kinds'])):
                items += [item(name+': '+', '.join('{} ({})'.format(x['name'], x['now']) for x in rows[:5]))] if rows else []
            items += [item(v['title'], '{} · {}'.format(day(v['day']), {'behauptet': 'unbestätigte Behauptung', 'berichtet': 'Medienbericht', 'bestaetigt': 'laut Bericht bestätigt'}[v['status']]), v['url'], 'Beleg') for v in r['victims'][:8 if full else 4]]
        empty = 'Das Archiv enthält noch keine Vorfälle.'
    elif key == 'verlauf':
        c, words = f['course'], {'behoben': 'behoben', 'geklaert': 'geklärt', 'entfernt': 'Produkt entfernt', 'abgelaufen': 'nicht mehr im Datenbestand', 'neu bewertet': 'neu bewertet'}
        if c['course']:
            first, last = c['course'][0], c['course'][-1]
            show = lambda v: 'unbekannt' if v is None else str(v)
            items = [item('Eigene Stufe {} am {}, {} am {}'.format(show(first['own']), day(first['day']), show(last['own']), day(last['day'])), 'Weltweite Stufe {} und {}'.format(show(first['world']), show(last['world'])), bold=True)]
        items += [item('Neues Risiko: '+r['title'], 'seit {}, offen seit {}'.format(day(r['first']), many(r['days'], 'Tag', 'Tagen'))) for r in c['open'] if r['first'] >= c['start']][:8]
        items += [item('Beendetes Risiko: '+r['title'], '{} am {}, nach {}'.format(words.get(r['reason'], r['reason']), day(r['gone']), many(r['days'], 'Tag', 'Tagen'))) for r in c['gone']][:8]
        empty = 'Für einen Verlauf liegen noch keine Tageswerte vor.'
    elif key == 'rahmen':
        items = [item(name, 'Beitrag: {}. Offen: {}'.format(has, lacks)) for name, has, lacks in FRAMES.get(f['report'], ())]
        items.append(item(NO_PROOF, bold=True))
    elif key == 'daten':
        m = f['mine']
        items = [item('Datenabdeckung der eigenen Bewertung: {} %'.format(m['coverage']))]+[item(text) for text in m['missing']]
        items += [item('Nicht aktuell: '+', '.join(f['stale']))] if f['stale'] else []
        items.append(item('Fehlende Einträge belegen keine Sicherheit. Behauptungen von Tätern sind unbestätigt.'))
    return dict(key=key, title=SECTIONS[key], items=items, empty=empty if not items else '')


def compose(sections, facts, full=True):
    return [section(key, facts, full) for key in sections]


def choose(kind, wanted):
    """Abschnitte eines Berichts, auf Wunsch eine Auswahl. Der Hinweis zu den Grenzen bleibt bei den Arbeitshilfen immer dabei."""
    if kind not in REPORTS:
        raise ValueError('Diese Berichtsvorlage ist unbekannt')
    offered = REPORTS[kind][1]
    chosen = [k for k in wanted if k] if wanted else list(offered)
    if set(chosen)-set(SECTIONS):
        raise ValueError('Ein Abschnitt ist unbekannt')
    fixed = {'rahmen'} & set(offered) | {'daten'}
    return [k for k in SECTIONS if k in chosen or k in fixed] if wanted else list(offered)
