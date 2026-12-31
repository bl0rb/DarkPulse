"""Wichtigkeit von Presseberichten nach festen Regeln: Wen trifft es, was ist die Folge, wie nah ist es, wie gut ist es belegt. Ohne Datenbank und Netz."""
import re
from collections import Counter
from datetime import date

import analysis
import deutsch

# (Bereich, Punkte, Branchen der Meldungen, zusätzliche Wörter in der Überschrift). Der erste Treffer bei den Wörtern zählt.
AREAS = [
    ('Krankenhäuser und Gesundheit', 40, ('Gesundheitswesen',), r'\w*krankenh[aä]us\w*|\w*klinik\w*|hospitals?|\b(?-i:[A-Z]\w+ Health)\b|health ?care|zahnarzt\w*|patient(?:en|s)\w*|apotheke\w*'),
    ('Strom, Gas und Wasser', 40, ('Energie',), r'stadtwerke\w*|stromnetz\w*|\w*stromversorg\w*|wasserwerk\w*|wasserversorg\w*|power grid|water (?:system|utility|plant)s?|kraftwerk\w*'),
    ('Verkehr', 35, ('Verkehr und Logistik',), r'flugh[aä]fen\w*|airports?|airlines?|\w*bahn(?:en|hof\w*|verkehr\w*)?|railways?|verkehrsbehörde\w*|verkehrsbetrieb\w*|nahverkehr\w*|rufbus\w*|busverkehr\w*|zugverkehr\w*|postal service|usps|traffic authority|rail operator|billigflieger\w*|passagier\w*|passengers?|fluggesellschaft\w*|\w*tunnel'),
    ('Staat und Verwaltung', 30, ('Behörden',), r'\w*behörde\w*|\w*ministeri\w+|stadtverwaltung\w*|gemeinde\w*|landkreis\w*|municipal|governor|state of emergency|courts?|government|bundestag\w*|zollbehörde\w*|my number|tax portal|state websites|(?:justice|state|pensions|affairs|energy) department|department of \w+'),
    ('Banken und Versicherungen', 30, ('Finanzwesen',), None),
    ('IT und Telefon', 20, ('IT und Telekommunikation',), r'vodafone\w*|telekom|telefónica|plusnet|rogers|mobilfunk\w*|internet provider'),
    ('Schulen und Forschung', 20, ('Bildung',), r'universit\w+|hochschule\w*|schulen?\b|schools?|u of \w\b|blackboard'),
    ('Wirtschaft', 20, ('Industrie', 'Handel', 'Dienstleistungen', 'Gastgewerbe', 'Landwirtschaft und Lebensmittel'), r'batter(?:y|ie)\w*|lg energy solution'),
    ('Medien', 15, ('Medien',), None),
]
OTHER = ('Sonstiges', 10)
AREA_WORDS = [(name, points, re.compile(r'(?<!\w)(?:' + words + r')(?!\w)', re.I)) for name, points, _, words in AREAS if words]
AREA_OF = {sector: (name, points) for name, points, sectors, _ in AREAS for sector in sectors}

STOPPED = re.compile(r'offline|outages?|disrupt\w*|shuts? down|shutdown|\b(?:services?|websites?|systems?) (?:\w+ )?down\b|\btaken down\b|\blocks? \w+ out\b|\bsperrt\b|stoppt\b.*produktion|zerstört|paraly[sz]\w*|\bdown due\b|cancel\w*|delays?\b|suspends?|restrict\w*|state of emergency|cyber emergenc\w+|national guard|stymies|restoring|wrestles|'
                     r'lahm\w*|gestört|störung\w*|ausfall|ausfälle|ausgefallen|einschränkung\w*|eingeschränkt|chaos|notbetrieb|notstand|blockier\w*|abgeschaltet|arbeitsunfähig|herunter\b|'
                     r'schalte[nt]\b.*\bab\b|stillstand|vom netz|halts\b|pulls services|shelves empty|leere regale|steht still|stehen still|dicht\b|wieder möglich|nicht (?:mehr )?(?:möglich|erreichbar|nutzen)|probleme bei', re.I)
RESTORED = re.compile(r'keine (?:ausfälle|einschränkung\w*|störung\w*)|no (?:disruption|outage)|ohne (?:ausfall|einschränkung\w*)', re.I)
RANSOM = re.compile(r'ransom\w*|erpress\w*|(?<!keine )lösegeld\w*|extort\w*|verschlüssel\w*', re.I)
THEFT = re.compile(r'daten-?(?:leck|panne|klau|dieb|abfluss)\w*|breach\w*|stol(?:e|en)\b|steal\w*|theft|erbeute\w*|gestohlen|abgeflossen|greif\w* .*(?:daten|konten).*\bab\b|\bdaten\b.*\bbetroffen|kundendaten|personendaten|bankdaten', re.I)
EFFECTS = [(35, 'Betrieb gestört', lambda t, topic: STOPPED.search(t) and not RESTORED.search(t)), (25, 'Erpressung', lambda t, topic: topic == 'Ransomware' or RANSOM.search(t)),
           (20, 'Daten gestohlen', lambda t, topic: topic == 'Datenabfluss' or THEFT.search(t)), (15, 'Angriff', lambda t, topic: True)]
AMOUNT = re.compile(r'(?<![\w.,])(\d{1,3}(?:[., \u00a0\x27\u2019]\d{3})+(?!\d)|\d+(?:[.,]\d+)?)\s*(million\w*|mio\.?|milliarden?|mrd\.?|billion)?\s+(?:(?!\d)\w+\s+){0,2}?'
                    r'["„“”]?(?:[\w-]*["“”]?-)?(?:kunden|nutzer\w*|menschen|personen|passagier\w*|passengers?|versicherte\w*|clients?|individuals|(?:email )?addresses|cards|patient\w*|mitarbeit\w*|reisende\w*|konten|rechnungen|abonnenten|journalisten|bürger\w*|customers?|users?|people|accounts?|employees|records|transactions|students)\b', re.I)
HOME = {'DEU': 15, 'AUT': 10, 'CHE': 10}
NEIGHBOURS = set('BEL BGR CZE CYP DNK ESP EST FIN FRA GBR GRC HRV HUN IRL ISL ITA LIE LTU LUX LVA MLT NLD NOR POL PRT ROU SVK SVN SWE'.split())
LEVELS = [(80, 'sehr hoch'), (60, 'hoch'), (40, 'mittel'), (0, 'gering')]
IMPORTANT = 60

# Ratgeber, Rückblicke, Statistik und Werbung berichten über keinen einzelnen Vorfall.
GUIDE = re.compile(r'^(?:warum|wie|so |was |wer |darum|weshalb|how|why|what|when|six|five|ten|\d+ (?:tipps|things|praxis\w*|ways|fragen))\b|^(?!.*(?:datenleck|angriff)[^:]*:).*\?$|\btipps?\b|das (?:solltet|sollten|müssen|muss) |jetzt (?:wissen|tun) müssen|wissen müssen|schadens?ersatz|'
                   r'\bstudie\b|umfrage|\bstatistik|rekord(?:jahr|summe)|experten warnen|kommentar|interview|recap|weekly|podcast|webinar|analyse:|\breport:|roundup|the best|jump in|wave hits|zu zielen|öfter|im visier|'
                   r'yacht|jacht|^(?:cyber|hacker)angriffe in\b|börsen-tag|keine fälle bekannt|^ransomware i[mn]\b|\breport$|festgenommen|arrest\w*|sentenced|verurteilt|pleads|abgewehrt|researchers? (?:uncover|find|warn)', re.I)

ENGLISH = [re.compile(p) for p in (
    r'(?i:attacks?|breach|hack|cyberattack) (?i:on|at|against|hits|disrupts|cripples|targeting) (?i:the )?(?:[a-z]+ (?:[a-z]+ )?)?' + deutsch.NAME,
    r'^(?:[A-Z][\w-]+ (?:[Gg]iant|[Ff]irm|[Cc]ompany|[Cc]hain|[Mm]aker) )?' + deutsch.NAME + r' (?i:confirms?|says?|hit|discloses?|warns?|suffers?|takes|breached|breach|data breach|cyberattack|restoring|restricts|wrestles|declares|governor|delays|reports?|suspends|officials|links|disrupted|courts|loses|exposes|patches|urges|is|was)\b')]
# Wörter, die in vielen Überschriften stehen und keine Stelle benennen.
GENERIC = re.compile(r'(?:cyber|hacker|daten|sicherheits|ransomware|online|kunden|it$|ki$|ai$)\w*|\w*(?:angriff\w*|attacke\w*|leck|panne|vorfall|mitarbeiter\w*|dienstleister\w*|zulieferer|bank|banken|behörde\w*|kunden|nutzer\w*|minister\w*|konzern\w*|firma|firmen)|(?:uni)?klinik\w*|krankenhauser|krankenhaus|universitat\w*|hochschule\w*|schulen?|flughafen|sparkassen?|volksbank|stadtwerke\w*|gemeinde\w*|verwaltung|ministerium|praxis|airport|clinic|school|schools|college', re.I)
STOP = {analysis.norm(w) for w in ('der die das und von für mit bank stadt land kreis gruppe group giant global online cloud digital health hospital hospitals university state city county french german austrian swiss british japan china europe europa '
           'deutschland frankreich spanien italien schweiz österreich nach december dezember january januar weihnachten christmas kunden daten hackers hacker breach confirms says data attack cyberattack security sicherheit '
           'dienstleister behörde polizei nutzer app apps systems system service services company software network report news update recap public credentials customers zulieferer mutter konzern firmen energy energie solution department financial insurance bankdaten möglicher mail email used using were platform provider major grosste grosse unbekannt north south west east new').split()}


# „Omaha-Douglas County“ hat nichts mit der Parfümerie zu tun.
COUNTY = re.compile(r'\w+ County\b')


# Behörden tragen selten einen eigenen Namen. Hier kennzeichnet die Art der Stelle zusammen mit dem Land den Vorfall.
BODIES = [(name, re.compile(words, re.I)) for name, words in (
    ('ministerium', r'innenministerium|interior ministry|\bministry pulls'), ('energie', r'energy (?:sector|cyberattack)|energieversorgung|atomenergie\w*'),
    ('verkehr', r'traffic authority|verkehrsbehörde'), ('steuer', r'tax portal|steuerportal|steuerbehörde'))]
JOBLESS = re.compile(r'\bunemployment\b', re.I)


def bodies(report):
    lands = [c for c in report['codes'] if c not in report['origins']][:1]
    return {'@' + name + c for name, pattern in BODIES if pattern.search(report['title']) for c in lands} | ({'@arbeitslos'} if JOBLESS.search(report['title']) else set())


def area(title, sector):
    hit = next(((name, points) for name, points, pattern in AREA_WORDS if pattern.search(title)), None)
    return hit or AREA_OF.get(sector, OTHER)


def people(title):
    """Größte genannte Zahl betroffener Menschen, Konten oder Datensätze."""
    best = 0
    for number, unit in AMOUNT.findall(title):
        if unit:
            number = number.split()[-1]  # „Office 365 400 million users“: Nur die letzte Zahl gehört zur Einheit.
        value = float(re.sub(r"[., \u00a0\x27\u2019](?=\d{3}(?!\d))", '', number).replace(',', '.'))
        if unit:
            value *= 1e9 if unit.lower().startswith(('milliard', 'mrd', 'billion')) else 1e6
        best = max(best, value)
    return int(best)


def guide(title):
    return bool(GUIDE.search(title))


def names(title, excluded=frozenset()):
    """Wörter, die die betroffene Stelle benennen. Daran sind Berichte über denselben Vorfall zu erkennen. excluded sind Länder und andere Allerweltswörter."""
    title = COUNTY.sub(' ', title)
    if deutsch.german(title):
        found = [deutsch.subject(title)]
    else:
        found = [m['name'] for p in ENGLISH for m in p.finditer(title)][:1]
    words = {w for f in found if f for w in analysis.norm(f).replace('-', ' ').split()}
    # Auch eine auffällige Zahl kennzeichnet einen Vorfall: „575.000 Kunden“. Runde Zahlen wie 500.000 sind zu häufig.
    count = str(people(title))
    marks = {'#'+count} if len(count) >= 5 and len(count.rstrip('0')) >= 2 else set()
    return marks | {w for w in words if len(w) >= 3 and w not in STOP and w not in analysis.COMMON and w not in excluded and not w.isdigit() and not any(p.fullmatch(w) for p in (deutsch.KIND, GENERIC, deutsch.NOBODY))}


def groups(reports, excluded=frozenset()):
    """Berichte über denselben Vorfall zusammenlegen: gleicher Name der betroffenen Stelle, höchstens sieben Tage nach dem letzten Bericht."""
    # Ein Wort, das irgendwo klein geschrieben vorkommt, ist kein Eigenname.
    plain = {w for r in reports for w in re.findall(r'(?<![\w-])[a-zäöüß]{3,}(?![\w-])', r['title'])}
    named = []
    for r in sorted(reports, key=lambda r: (r['day'], r['title'])):
        # Verglichen wird mit Umlaut, damit „über“ nicht den Namen Uber ausschließt.
        common = {analysis.norm(w) for w in re.findall(r'\w+', r['title']) if w.lower() in plain}
        named.append((r, common, names(r['title'], common | excluded) | bodies(r)))
    known = {w for _, _, found in named for w in found}
    result = []
    for r, common, found in named:
        words = (set(analysis.norm(COUNTY.sub(' ', r['title'])).replace('-', ' ').split())-common | found) & known
        hit = next((g for g in reversed(result) if analysis._days(g['last'], r['day']) <= 7 and (found & g['words'] or words & g['names'])), None)
        if hit is None:
            hit = dict(names=set(), words=set(), last=r['day'], reports=[])
            result.append(hit)
        hit['names'] |= found
        hit['words'] |= words
        hit['last'] = r['day']
        hit['reports'].append(r)
    return result


def rate(reports):
    """Punkte, Stufe und Gründe für einen Vorfall aus allen Berichten dazu."""
    titles = [r['title'] for r in reports]
    found = Counter(area(r['title'], r['sector']) for r in reports)
    known = {a: n for a, n in found.items() if a != OTHER}
    place = max(known or found, key=lambda a: (found[a], a[1]))
    points, effect = next((p, name) for p, name, test in EFFECTS if any(test(r['title'], r['topic']) for r in reports))
    hurt = max(map(people, titles))
    size = 15 if hurt >= 1_000_000 else 10 if hurt >= 100_000 else 5 if hurt >= 10_000 else 0
    codes = {c for r in reports for c in r['codes'] if c not in r['origins']}
    near, where = max(((HOME[c], c) for c in codes if c in HOME), default=(5, 'Europa') if codes & NEIGHBOURS else (0, ''))
    papers = len({r['source'] for r in reports})
    confirmed = any(map(analysis.confirms, titles))
    proof = (10 if papers >= 3 else 5 if papers == 2 else 0) + 5 * confirmed
    score = min(100, place[1] + points + size + near + proof)
    return dict(area=place[0], effect=effect, hurt=hurt if size else 0, where=where, papers=papers, confirmed=confirmed, score=score, level=next(name for least, name in LEVELS if score >= least),
                parts=dict(area=place[1], effect=points, size=size, near=near, proof=proof))


def lead(reports, german):
    """Die jüngste Überschrift, möglichst in der gewünschten Sprache, solange sie höchstens zwei Tage älter ist."""
    last = max(r['day'] for r in reports)
    best = max(reports, key=lambda r: (deutsch.german(r['title']) == german and analysis._days(last, r['day']) <= 2, r['published'] or r['day'], r['title']))
    return {k: best[k] for k in ('title', 'url', 'source')}


def top(reports, limit=10, excluded=frozenset()):
    """Die neuesten Vorfälle mit hoher Wichtigkeit. Je Vorfall ein Eintrag, die Überschrift gibt es für beide Sprachen der Oberfläche."""
    rows = []
    for g in groups([r for r in reports if not guide(r['title'])], excluded):
        rating = rate(g['reports'])
        if rating['score'] >= IMPORTANT:
            at = max(r['published'] or r['day'] for r in g['reports'])
            rows.append(dict(rating, at=at, day=at[:10], de=lead(g['reports'], True), en=lead(g['reports'], False),
                             state='new' if any(r.get('state') == 'new' for r in g['reports']) else '',
                             urls=[r['url'] for r in g['reports']],
                             reports=[{k: r[k] for k in ('title', 'url', 'source', 'day')} for r in reversed(g['reports'][-8:])]))
    return sorted(rows, key=lambda r: (r['at'], r['score'], r['de']['title']), reverse=True)[:limit]
