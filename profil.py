"""Risikoprofil der Organisation: Angaben prüfen, Gewichte bestimmen, Vorlagen. Ohne Datenbank und Netz.

Das Profil bestimmt nur die eigene Bewertung. Die weltweite Bedrohungsstufe und die Wichtigkeit von Meldungen bleiben davon unberührt.
"""
import re

import analysis
import deutsch
import wichtig

VERSION = 1
# Stufe -> Gewicht. Auf Wunsch gilt jede ganze Zahl von 0 bis 100.
STEPS = {'Sehr hoch': 100, 'Hoch': 75, 'Mittel': 50, 'Gering': 25, 'Sehr gering': 10, 'Ignorieren': 0}
UNSET = 75  # Fehlt eine Angabe zur Kritikalität, gilt „hoch“. Unbekannt heißt nicht unwichtig.

# Feinere Branchen: Name -> (Branche der Meldungen, Wörter in Überschrift oder Firmenname). Ohne Wörter gilt der Name für alles Übrige der Branche.
BRANCHES = {
    'Banken': ('Finanzwesen', r'banks?|banking|banken|\w*bank|sparkassen?|\w*sparkasse|credit unions?|kreditinstitut\w*|lenders?|bancorp|banco|banca|banque'),
    'Finanzdienstleistungen': ('Finanzwesen', None),
    'Versicherungen': ('Finanzwesen', r'insurance|insurers?|versicherung\w*|\w+versicherung(?:en)?|assurance|assicurazioni|rückversicher\w*|allianz|axa|ergo|generali'),
    'Zahlungsdienstleister': ('Finanzwesen', r'payments?|zahlungs(?:dienst\w*|verkehr|abwickl\w*|anbieter)|paypal|stripe|adyen|worldline|nexi|klarna|visa|mastercard|kartenzahlung\w*|bezahldienst\w*'),
    'Börsen und Finanzmärkte': ('Finanzwesen', r'stock exchange|börsen?(?:betreiber\w*)?|crypto (?:exchange|firm|platform)|kryptobörsen?|broker(?:age)?s?|clearing\w*|nasdaq|asset management|fonds\w*'),
    'Gesundheitswesen': ('Gesundheitswesen', None),
    'Krankenhäuser': ('Gesundheitswesen', r'hospitals?|\w*krankenh[aä]us\w*|\w*klinik\w*|clinics?|medical cent(?:er|re)s?|klinikum|charité'),
    'Pharmaindustrie': ('Gesundheitswesen', r'pharma\w*|arzneimittel\w*|biotech\w*|drug ?makers?|laborator(?:y|ies)|impfstoff\w*'),
    'Energieversorgung': ('Energie', None),
    'Wasserversorgung': ('Energie', r'water (?:system|utility|plant|supplier|company)s?|wasser(?:werk|versorg|wirtschaft)\w*|abwasser\w*|wastewater'),
    'Telekommunikation': ('IT und Telekommunikation', r'telecoms?|telco|telekom\w*|vodafone\w*|telef[oó]nica|mobilfunk\w*|carrier|internet provider|broadband|glasfaser\w*|rogers|verizon|at&t|swisscom'),
    'IT-Dienstleister': ('IT und Telekommunikation', None),
    'Cloud-Anbieter': ('IT und Telekommunikation', r'cloud|hosting|hoster|rechenzentr\w+|data cent(?:er|re)s?|aws|azure|snowflake|ionos|hetzner|ovh\w*'),
    'Öffentliche Verwaltung': ('Behörden', r'stadt\w*|gemeinde\w*|landkreis\w*|kommun\w*|landratsamt|city of|county|municipal\w*|rathaus|bezirk\w*|town of|council'),
    'Behörden': ('Behörden', None),
    'Verteidigung': ('Behörden', r'defen[cs]e|military|army|navy|air force|verteidigung\w*|bundeswehr|rüstung\w*|nato|streitkräfte'),
    'Industrie': ('Industrie', None),
    'Automobilindustrie': ('Industrie', r'auto(?:maker|motive|mobil\w*|hersteller\w*|zulieferer\w*)s?|carmakers?|volkswagen|vw|bmw|mercedes\w*|porsche|audi|toyota|stellantis|jaguar\w*|continental|zf'),
    'Verkehr und Logistik': ('Verkehr und Logistik', None),
    'Luftfahrt': ('Verkehr und Logistik', r'airlines?|airports?|flugh[aä]fen\w*|aviation|luftfahrt\w*|fluggesellschaft\w*|lufthansa|aerospace|air traffic'),
    'Lebensmittelversorgung': ('Landwirtschaft und Lebensmittel', None),
    'Handel': ('Handel', None),
    'Bildung und Forschung': ('Bildung', None),
    'Medien': ('Medien', None),
    'Dienstleistungen': ('Dienstleistungen', None),
    'Gastgewerbe': ('Gastgewerbe', None),
    'Sonstige': ('Sonstige', None),
}
WORDS = {name: re.compile(r'(?<![\w-])(?:' + words + r')(?![\w])', re.I) for name, (_, words) in BRANCHES.items() if words}
CRITICAL = 'Kritische Infrastruktur'  # gilt zusätzlich für alle Branchen der Versorgung
SUPPLY = {'Gesundheitswesen', 'Energie', 'Verkehr und Logistik', 'IT und Telekommunikation', 'Finanzwesen', 'Behörden', 'Landwirtschaft und Lebensmittel'}
BRANCH_NAMES = (*BRANCHES, CRITICAL)

EU = set('AUT BEL BGR HRV CYP CZE DNK EST FIN FRA DEU GRC HUN IRL ITA LVA LTU LUX MLT NLD POL PRT ROU SVK SVN ESP SWE'.split())
REGIONS = {'DACH': ('Deutschland, Österreich, Schweiz', {'DEU', 'AUT', 'CHE'}), 'EU': ('Europäische Union', EU),
           'EUROPA': ('Europa', EU | set('CHE GBR NOR ISL LIE ALB BIH MKD MNE SRB UKR MDA BLR RUS XKX'.split())), 'WELT': ('Weltweit', None)}

# Angriffsart -> (Themen der Meldungen, Wörter)
KINDS = {
    'Ransomware': (('Ransomware',), r'ransom\w*|erpress\w*|lösegeld\w*|extort\w*|verschlüsselungstrojaner'),
    'Phishing': ((), r'phishing|smishing|quishing|vishing|spear-?phishing'),
    'DDoS': ((), r'd?dos(?:-\w+)?|denial.of.service|überlastungsangriff\w*'),
    'Datenabfluss': (('Datenabfluss',), None),
    'Zero-Days': ((), r'(?:zero|0)-?days?(?:-\w+)?'),
    'Lieferkettenangriffe': ((), r'supply.chain|lieferkette\w*|third.party|dienstleister\w*|zulieferer\w*|npm|pypi'),
    'Identitätsdiebstahl': ((), r'identity theft|identitätsdiebstahl\w*|credentials?|zugangsdaten|passw[oö]rt\w*|passwords?|kontoübernahme\w*|account takeover|mfa'),
    'Business Email Compromise': ((), r'bec|business e-?mail compromise|ceo.?fraud|chef-?trick|rechnungsbetrug'),
    'Cloud-Sicherheitsvorfälle': ((), r'cloud|saas|aws|azure|salesforce|snowflake|microsoft 365|okta'),
    'Insider-Bedrohungen': ((), r'insiders?|innentäter\w*|ex-?mitarbeiter\w*|former employees?'),
    'Spionage': ((), r'espionage|spionage\w*|spy(?:ing)?|spies|cyberspies|apt\d*|state-(?:sponsored|backed|linked)|staatlich\w*'),
    'Sabotage': ((), r'sabotage\w*|wiper|destructive|zerstör\w*|lahmgelegt|critical infrastructure attacks?'),
    'Aktive Ausnutzung': (('Ausnutzung',), None),
    'Schadsoftware-Kampagnen': (('Kampagne',), r'botnet\w*|infostealers?|malware'),
    'Sonstige Angriffe': (('Angriff',), None),
}
KIND_WORDS = {name: re.compile(r'(?<![\w-])(?:' + words + r')(?!\w)', re.I) for name, (_, words) in KINDS.items() if words}

SIZES = ('', 'bis 49', '50 bis 249', '250 bis 999', '1.000 bis 4.999', 'ab 5.000')
RULES = ('DORA', 'NIS2', 'KRITIS-Dachgesetz', 'BSI-Gesetz', 'ISO 27001', 'BSI IT-Grundschutz', 'DSGVO', 'BAIT / VAIT', 'TISAX', 'PCI DSS', 'B3S', 'MaRisk', 'Cyber Resilience Act')
# Listen der Organisation: Feld -> (Name, größte Zahl, größte Länge)
LISTS = {'standorte': ('Standorte', 40, 80), 'prozesse': ('Kritische Geschäftsprozesse', 40, 120), 'systeme': ('Kritische Systeme', 100, 120), 'dienstleister': ('Kritische Dienstleister', 100, 120),
         'schluesselwoerter': ('Eigene Schlüsselwörter', 60, 60), 'ausschluss': ('Ausschlussbegriffe', 60, 60), 'synonyme': ('Alternative Firmennamen', 30, 120)}
# Technologien der Watchlist
TECHNOLOGIES = ('', 'Betriebssystem', 'Netzwerkkomponente', 'Cloud-Dienst', 'Sicherheitsprodukt', 'Geschäftskritische Anwendung', 'Sonstiges')


# --- Standard und Vorlagen ------------------------------------------------

def standard():
    """Das bisherige Verhalten als Profil: die festen Punkte aus wichtig.py, auf 0 bis 100 umgerechnet."""
    most = max(points for _, points, _, _ in wichtig.AREAS)
    points = lambda parent: wichtig.AREA_OF.get(parent, wichtig.OTHER)[1]
    near = max(wichtig.HOME.values())
    return dict(blank(), branchen={**{name: round(100*points(parent)/most) for name, (parent, _) in BRANCHES.items()}, CRITICAL: 0},
                laender={code: round(100*value/near) for code, value in wichtig.HOME.items()}, regionen=dict(DACH=67, EU=33, EUROPA=33, WELT=10),
                arten={name: {'Ransomware': 75, 'Datenabfluss': 60}.get(name, 45) for name in KINDS})


def blank():
    return dict(version=VERSION, vorlage='', branchen={}, eigene_branchen=[], laender={}, regionen={}, gruppen=[], herkunft={}, arten={}, begriffe=[],
                organisation=dict(name='', branche='', groesse='', regeln=[], **{field: [] for field in LISTS}))


# Vorlage -> (Name, Beschreibung, Branchen, Länder und Regionen, Angriffsarten). Was fehlt, übernimmt „Gering“ bei Branchen und „Mittel“ bei Angriffsarten.
S, H, M, G, T = 100, 75, 50, 25, 10
HOME_FIRST = dict(DEU=S, DACH=H, EU=H, EUROPA=M, WELT=G)
TEMPLATES = {
    'banken': ('Banken und Finanzwesen', 'Banken, Zahlungsverkehr und ihre Dienstleister.',
               {'Banken': S, 'Finanzdienstleistungen': S, 'Zahlungsdienstleister': S, 'Börsen und Finanzmärkte': H, 'Versicherungen': H, 'IT-Dienstleister': H, 'Telekommunikation': H, 'Cloud-Anbieter': H, 'Energieversorgung': M},
               HOME_FIRST, {'Ransomware': S, 'Datenabfluss': S, 'Phishing': S, 'DDoS': H, 'Lieferkettenangriffe': S, 'Identitätsdiebstahl': H, 'Business Email Compromise': H, 'Zero-Days': H, 'Aktive Ausnutzung': H}),
    'versicherungen': ('Versicherungen', 'Erst- und Rückversicherer mit vielen Personendaten.',
                       {'Versicherungen': S, 'Banken': H, 'Finanzdienstleistungen': H, 'Zahlungsdienstleister': M, 'IT-Dienstleister': H, 'Cloud-Anbieter': H, 'Gesundheitswesen': M},
                       HOME_FIRST, {'Datenabfluss': S, 'Ransomware': S, 'Phishing': H, 'Identitätsdiebstahl': H, 'Lieferkettenangriffe': H, 'Business Email Compromise': H}),
    'kritis': ('KRITIS', 'Betreiber kritischer Infrastrukturen, Versorgung geht vor.',
               {CRITICAL: H, 'Energieversorgung': S, 'Wasserversorgung': S, 'Krankenhäuser': H, 'Gesundheitswesen': H, 'Telekommunikation': H, 'Verkehr und Logistik': H, 'Lebensmittelversorgung': H, 'IT-Dienstleister': H, 'Behörden': M, 'Öffentliche Verwaltung': M},
               HOME_FIRST, {'Ransomware': S, 'Sabotage': S, 'DDoS': H, 'Lieferkettenangriffe': S, 'Spionage': H, 'Zero-Days': S, 'Aktive Ausnutzung': S}),
    'gesundheit': ('Gesundheitswesen', 'Krankenhäuser, Praxen, Labore und Pharma.',
                   {'Krankenhäuser': S, 'Gesundheitswesen': S, 'Pharmaindustrie': H, 'IT-Dienstleister': H, 'Cloud-Anbieter': M, 'Versicherungen': M},
                   HOME_FIRST, {'Ransomware': S, 'Datenabfluss': S, 'Phishing': H, 'Lieferkettenangriffe': H, 'Zero-Days': H, 'Aktive Ausnutzung': H}),
    'industrie': ('Industrie', 'Produktion, Maschinenbau und Zulieferer.',
                  {'Industrie': S, 'Automobilindustrie': H, 'Verkehr und Logistik': H, 'Energieversorgung': M, 'IT-Dienstleister': H, 'Cloud-Anbieter': M},
                  HOME_FIRST, {'Ransomware': S, 'Spionage': S, 'Sabotage': H, 'Lieferkettenangriffe': S, 'Datenabfluss': H, 'Aktive Ausnutzung': H}),
    'verwaltung': ('Öffentliche Verwaltung', 'Kommunen, Länder und Bundesbehörden.',
                   {'Öffentliche Verwaltung': S, 'Behörden': S, 'Verteidigung': M, 'IT-Dienstleister': H, 'Bildung und Forschung': M, 'Telekommunikation': M, 'Krankenhäuser': M},
                   HOME_FIRST, {'Ransomware': S, 'DDoS': H, 'Datenabfluss': H, 'Phishing': H, 'Spionage': H, 'Lieferkettenangriffe': H}),
    'it': ('IT-Dienstleister', 'Systemhäuser, Softwarehersteller und Betreiber.',
           {'IT-Dienstleister': S, 'Cloud-Anbieter': S, 'Telekommunikation': H, 'Industrie': M, 'Banken': M, 'Behörden': M},
           dict(DEU=S, DACH=H, EU=H, EUROPA=M, WELT=M), {'Lieferkettenangriffe': S, 'Zero-Days': S, 'Aktive Ausnutzung': S, 'Ransomware': S, 'Cloud-Sicherheitsvorfälle': S, 'Identitätsdiebstahl': H, 'Datenabfluss': H}),
    'energie': ('Energieversorgung', 'Strom, Gas, Wasser und Netzbetrieb.',
                {'Energieversorgung': S, 'Wasserversorgung': S, CRITICAL: M, 'Telekommunikation': H, 'IT-Dienstleister': H, 'Industrie': M},
                HOME_FIRST, {'Sabotage': S, 'Ransomware': S, 'Spionage': H, 'DDoS': H, 'Zero-Days': S, 'Aktive Ausnutzung': S, 'Lieferkettenangriffe': H}),
    'mittelstand': ('Mittelstand', 'Unternehmen ohne eigene Sicherheitsabteilung.',
                    {'Industrie': H, 'Handel': H, 'Dienstleistungen': H, 'IT-Dienstleister': S, 'Cloud-Anbieter': H, 'Verkehr und Logistik': M},
                    HOME_FIRST, {'Ransomware': S, 'Phishing': S, 'Business Email Compromise': S, 'Datenabfluss': H, 'Aktive Ausnutzung': H}),
    'allgemein': ('Allgemeines Unternehmensprofil', 'Ausgewogene Gewichte als Ausgangspunkt.',
                  {name: M for name in BRANCHES}, dict(DEU=S, DACH=H, EU=M, EUROPA=M, WELT=G), {'Ransomware': H, 'Datenabfluss': H, 'Phishing': H, 'Aktive Ausnutzung': H}),
}


def template(key):
    """Eine Vorlage als vollständiges Profil ohne Angaben zur Organisation."""
    if key == 'standard':
        return standard()
    if key not in TEMPLATES:
        raise ValueError('Diese Vorlage ist unbekannt')
    _, _, branches, places, kinds = TEMPLATES[key]
    return dict(blank(), vorlage=key, branchen={**{name: G for name in BRANCHES}, CRITICAL: 0, **branches}, laender={k: v for k, v in places.items() if k not in REGIONS},
                regionen={k: places.get(k, 0) for k in REGIONS}, arten={**{name: M for name in KINDS}, **kinds})


def templates():
    rows = [('standard', 'Standardprofil', 'Die bisherigen festen Gewichte von Lagebild.'), *((k, v[0], v[1]) for k, v in TEMPLATES.items())]
    return [dict(key=key, name=name, text=info, data=template(key)) for key, name, info in rows]


# --- Prüfung --------------------------------------------------------------

def line(value, limit, name):
    if not isinstance(value, str) or len(value) > limit or re.search(r'[\x00-\x1f\x7f]', value):
        raise ValueError('„{}“ ist ungültig oder zu lang, möglich sind {} Zeichen'.format(name, limit))
    return ' '.join(value.split())


def weight(value):
    if type(value) is not int or not 0 <= value <= 100:
        raise ValueError('Ein Gewicht muss eine ganze Zahl von 0 bis 100 sein')
    return value


def weights(value, allowed, name):
    if not isinstance(value, dict) or set(value)-set(allowed):
        raise ValueError('„{}“ enthält unbekannte Einträge'.format(name))
    return {k: weight(value[k]) for k in allowed if k in value}


def entries(value, most, limit, name):
    if not isinstance(value, list) or len(value) > most:
        raise ValueError('„{}“ ist auf {} Einträge begrenzt'.format(name, most))
    return list(dict.fromkeys(filter(None, (line(v, limit, name) for v in value))))


def check(data, lands):
    """Geprüftes Profil. lands sind die bekannten Länderkürzel. Fehlende Teile bleiben leer, unbekannte werden abgelehnt."""
    empty = blank()
    if not isinstance(data, dict) or set(data)-set(empty) or data.get('version') != VERSION or type(data['version']) is not int:
        raise ValueError('Das ist kein Risikoprofil in einer bekannten Fassung')
    data = dict(empty, **data)
    if data['vorlage'] not in ('', 'standard', *TEMPLATES):
        raise ValueError('Diese Vorlage ist unbekannt')
    own, names = [], {analysis.norm(n) for n in BRANCH_NAMES}
    if not isinstance(data['eigene_branchen'], list) or len(data['eigene_branchen']) > 20:
        raise ValueError('Möglich sind höchstens 20 eigene Branchen')
    for b in data['eigene_branchen']:
        if not isinstance(b, dict) or set(b) != {'name', 'woerter', 'gewicht'}:
            raise ValueError('Eine eigene Branche ist unvollständig')
        name, words = line(b['name'], 60, 'Branche'), entries(b['woerter'], 30, 60, 'Wörter')
        if not name or analysis.norm(name) in names:
            raise ValueError('Eigene Branchen brauchen einen eigenen, noch nicht vergebenen Namen')
        if not words or any(len(analysis.norm(w)) < 3 for w in words):
            raise ValueError('„{}“ braucht mindestens ein Wort mit drei Zeichen, an dem Meldungen zu erkennen sind'.format(name))
        names.add(analysis.norm(name))
        own.append(dict(name=name, woerter=words, gewicht=weight(b['gewicht'])))
    groups = []
    if not isinstance(data['gruppen'], list) or len(data['gruppen']) > 20:
        raise ValueError('Möglich sind höchstens 20 Ländergruppen')
    for g in data['gruppen']:
        if not isinstance(g, dict) or set(g) != {'name', 'laender', 'gewicht'} or not isinstance(g['laender'], list) or not g['laender'] or not all(isinstance(c, str) and c in lands for c in g['laender']):
            raise ValueError('Eine Ländergruppe braucht einen Namen und bekannte Länder')
        name = line(g['name'], 60, 'Ländergruppe')
        if not name:
            raise ValueError('Eine Ländergruppe braucht einen Namen und bekannte Länder')
        groups.append(dict(name=name, laender=sorted(set(g['laender'])), gewicht=weight(g['gewicht'])))
    terms = []
    if not isinstance(data['begriffe'], list) or len(data['begriffe']) > 100:
        raise ValueError('Möglich sind höchstens 100 wichtige Namen und Firmen')
    for t in data['begriffe']:
        if not isinstance(t, dict) or set(t) != {'name', 'auch', 'gewicht'}:
            raise ValueError('Ein wichtiger Name ist unvollständig')
        name, also = line(t['name'], 80, 'Name'), entries(t['auch'], 15, 80, 'Weitere Schreibweisen')
        if any(len(analysis.norm(v)) < 3 for v in (name, *also)):
            raise ValueError('Wichtige Namen und Schreibweisen brauchen mindestens drei Buchstaben oder Ziffern')
        if analysis.norm(name) in {analysis.norm(o['name']) for o in terms}:
            raise ValueError('„{}“ steht schon in der Liste'.format(name))
        terms.append(dict(name=name, auch=also, gewicht=weight(t['gewicht'])))
    org = data['organisation']
    if not isinstance(org, dict) or set(org)-set(empty['organisation']):
        raise ValueError('Die Angaben zur Organisation enthalten Unbekanntes')
    org = dict(empty['organisation'], **org)
    branch = line(org['branche'], 60, 'Unternehmensbranche')
    if branch and branch not in BRANCH_NAMES and branch not in {b['name'] for b in own}:
        raise ValueError('Die Unternehmensbranche ist unbekannt')
    if org['groesse'] not in SIZES or not isinstance(org['regeln'], list) or not all(isinstance(r, str) and r in RULES for r in org['regeln']):
        raise ValueError('Die Angaben zur Organisation enthalten Unbekanntes')
    lists = {field: entries(org[field], most, limit, name) for field, (name, most, limit) in LISTS.items()}
    for field in ('schluesselwoerter', 'ausschluss', 'synonyme'):
        if any(len(analysis.norm(v)) < 3 for v in lists[field]):
            raise ValueError('„{}“: Jeder Eintrag braucht mindestens drei Buchstaben oder Ziffern'.format(LISTS[field][0]))
    return dict(version=VERSION, vorlage=data['vorlage'], branchen=weights(data['branchen'], BRANCH_NAMES, 'Branchen'), eigene_branchen=own, laender=weights(data['laender'], lands, 'Länder'),
                regionen=weights(data['regionen'], REGIONS, 'Regionen'), gruppen=groups, herkunft=weights(data['herkunft'], lands, 'Zugeschriebene Herkunft'), arten=weights(data['arten'], KINDS, 'Angriffsarten'), begriffe=terms,
                organisation=dict(name=line(org['name'], 120, 'Unternehmensname'), branche=branch, groesse=org['groesse'], regeln=[r for r in RULES if r in org['regeln']], **lists))


# --- Gewichte bestimmen ---------------------------------------------------

def branches_of(text, sector):
    """(Branchen, genau). Nennt der Text keine feinere Branche, kommen alle der groben Branche in Frage, und genau ist falsch."""
    fine = [n for n, pattern in WORDS.items() if BRANCHES[n][0] == sector and pattern.search(text)]
    if fine:
        return fine, True
    family = [n for n, (parent, _) in BRANCHES.items() if parent == sector]
    return family, len(family) == 1


def branch(profile, text, sector):
    """(Gewicht, Name, genau) der Branche mit dem höchsten Gewicht. None ohne erkennbare Branche: Das ist eine Lücke, kein geringes Risiko."""
    value, found = analysis.norm(text), []
    for b in profile['eigene_branchen']:
        if any(analysis.has(analysis.norm(w), value) for w in b['woerter']):
            found.append((b['gewicht'], b['name'], True))
    names, exact = branches_of(text, sector)
    # Ohne genaue Angabe zählt das höchste Gewicht der Familie. Ein Vorfall bei „einem Finanzunternehmen“ kann eine Bank treffen.
    found += [(profile['branchen'].get(n, 0), n if exact else sector, exact) for n in names]
    if sector in SUPPLY and profile['branchen'].get(CRITICAL):
        found.append((profile['branchen'][CRITICAL], CRITICAL, True))
    return max(found, key=lambda f: (f[0], f[2]), default=None)


def place(profile, codes):
    """(Gewicht, Kürzel) des betroffenen Landes mit dem höchsten Gewicht, None ohne Land. Eine eigene Angabe zum Land schlägt Gruppen und Regionen."""
    def one(code):
        if code in profile['laender']:
            return profile['laender'][code]
        spans = [g['gewicht'] for g in profile['gruppen'] if code in g['laender']]
        # Die engste Region gilt: DACH vor EU vor Europa vor Welt.
        region = next((profile['regionen'][r] for r, (_, members) in REGIONS.items() if r in profile['regionen'] and (members is None or code in members)), 0)
        return max(spans) if spans else region
    return max(((one(c), c) for c in codes), default=None)


def kinds_of(text, topic=''):
    return [n for n, (topics, _) in KINDS.items() if topic in topics or n in KIND_WORDS and KIND_WORDS[n].search(text)]


def kind(profile, text, topic=''):
    """(Gewicht, Name) der Angriffsart mit dem höchsten Gewicht."""
    return max(((profile['arten'].get(n, 0), n) for n in kinds_of(text, topic)), default=None)


def named(terms, text):
    """Der erste Begriff, der als ganze Wortfolge vorkommt."""
    value = analysis.norm(text)
    return next((t for t in terms if analysis.has(analysis.norm(t), value)), '')


# Mehrzahlen auf s, die auch in deutschen Texten stehen. „Teams“ meint nicht die Firma Team.
# Dazu Namen aus der Herstellerliste, die nur durch das s ein anderer Name sind: „Canvas“ ist nicht Canva, „Junos“ nicht Juno.
ORDINARY = set('assets boards brands canvas epages events flags forms forums frames icons images junos knowns lines minis motors novus omnis pandas panels polls popups rhinos sails slims solis spaces spikes stacks themes vibes views wheels wings autos babys blogs chats chips clouds clubs codes deals decks demos euros files fonds fotos games hacks handys infos klicks kontos leaks links logos mails parks partys phones posts radios scams scans shops teams tests tipps '
               'tokens tools trends tricks users videos'.split())
ENGLISH = re.compile(r'\b(?:the|of|to|for|and|with|by|from|after|over|into|is|are|its|as|at)\b', re.I)


def genitive(text):
    """Kleingeschriebene Wörter, deren letztes s in „Ciscos Firewalls“ den Besitz anzeigt. Für Namen unter sechs Zeichen, längere sind auch ohne diese Prüfung eindeutig.

    Ein s ohne Apostroph kennt nur das Deutsche, im Englischen ist es die Mehrzahl. Drei Buchstaben genügen nur einer Abkürzung wie „SAPs“, sonst träfe „Buns“ den Namen Bun und „Axis“ den Namen Axi."""
    words = analysis.norm(text, False).split()
    foreign = not deutsch.german(text) and (ENGLISH.search(text) or len(words) > 2 and not any(w[0].islower() for w in words))
    # Das typografische Apostroph entfernt norm(), aus „Okta’s“ würde sonst ein fremdes Wort.
    return {analysis.norm(w)+'s' for w in re.findall(r'([^\W_]+)’s\b', text)} | {w.lower() for w in words if w.endswith('s') and len(w) > 3 and (w[:-1].isupper() or not foreign and len(w) > 4 and not w.islower() and w.lower() not in ORDINARY)}


def finder(profile):
    """Suche nach den wichtigen Namen: Text -> [(Gewicht, Name)], das höchste Gewicht zuerst. „HanseMerkur“, „Hanse Merkur“ und „HanseMerkurs“ sind dasselbe, Teile anderer Wörter treffen nie."""
    known = {}
    for t in profile['begriffe']:
        for word in (t['name'], *t['auch']):
            value = analysis.norm(word)
            known.setdefault(value.replace(' ', ''), []).append((t['gewicht'], t['name'], value))
    if not known:
        return lambda text: []
    longest = max(len(v[2].split()) for found in known.values() for v in found)+1

    def search(text):
        words, hits = analysis.norm(text).split(), {}
        # Fast immer kommt kein Name vor. Dieser Vergleich ist billig und erspart die Suche nach allen Wortfolgen.
        flat = ''.join(words)
        if not any(key in flat for key in known):
            return []
        for word in genitive(text):
            for weight, name, value in known.get(word[:-1], ()):
                if value == word[:-1]:
                    hits[name] = max(weight, hits.get(name, 0))
        for i in range(len(words)):
            for size in range(1, longest+1):
                span = words[i:i+size]
                joined = ''.join(span)
                for key in (joined, joined[:-1] if joined.endswith('s') and len(joined) > 6 else ''):
                    for weight, name, value in known.get(key, ()):
                        # Kurze Namen nur in genau dieser Schreibweise, sonst ergäben zwei fremde Wörter zufällig einen Treffer.
                        if len(key) >= 6 or ' '.join(span) == value:
                            hits[name] = max(weight, hits.get(name, 0))
        return sorted(((w, n) for n, w in hits.items() if w), reverse=True)
    return search


def step(value):
    """Nächstliegende Stufe zu einem Gewicht, für die Anzeige."""
    return min(STEPS, key=lambda s: (abs(STEPS[s]-value), -STEPS[s]))
