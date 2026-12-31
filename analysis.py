"""Auswertung ohne Datenbank- und Netzzugriff: Watchlist-Abgleich, Einordnung, Bedrohungsstufe und Briefing."""
import json
import re
import unicodedata
from collections import Counter, defaultdict
from datetime import date
from functools import lru_cache

import deutsch

# --- Watchlist ------------------------------------------------------------

VENDOR_ALIASES = [{'vmware', 'broadcom', 'vmware by broadcom'}, {'hp', 'hpe', 'hewlett packard enterprise', 'hewlett packard enterprise hpe'},
                  {'palo alto', 'palo alto networks', 'paloaltonetworks'}, {'citrix', 'cloud software group', 'netscaler'},
                  {'proxmox', 'proxmox server solutions'}, {'red hat', 'redhat'}, {'check point', 'checkpoint', 'check point software technologies'}, {'f5', 'f5 networks'},
                  {'juniper', 'juniper networks'}, {'aruba networks', 'arubanetworks'}, {'notepad++', 'notepad plus plus'},
                  {'hcl', 'hcl software', 'hcltech', 'hcltechsw'}, {'unisoc', 'unisoc shanghai technologies'}, {'epson', 'seiko epson'}, {'rexroth', 'bosch rexroth'},
                  {'tenda', 'shenzhen tenda technology'}, {'iconics', 'mitsubishi electric iconics digital solutions'}]
# Firmen, die nur zufällig gleich heißen, sobald Leerzeichen fehlen. Fox-IT baut Datendioden, Foxit PDF-Programme.
APART = {'fox it'}
# Schreibweisen desselben Herstellers aus der mitgelieferten Liste, siehe learn().
SPELLINGS, JOINED, KNOWN = {}, {}, {}
# Eigene Sparten: Wer sie nennt, meint nicht den ganzen Konzern.
BRANCHES = {'hitachi vantara', 'vmware tanzu', 'ibm merge healthcare', 'quest kace', 'samsung mobile'}
# Zusätze, die ein Produkt nicht zu einem anderen machen. Alles andere bleibt ein „möglicher Treffer“.
NEUTRAL = {'software', 'server', 'core', 'installation', 'edition', 'standard', 'enterprise', 'version', 'for', 'x64', 'x86',
           'arm64', 'based', 'systems', 'system', 'os', 'r2', 'lts', 'ltsc', 'the', 'and', 'firmware'}


# Gleiche Produkte unter verschiedenen Namen. Beide Seiten werden vor dem Vergleich vereinheitlicht.
PRODUCT_NAMES = [('linux kernel', 'linux'), ('esxi', 'esx'), ('diskstation manager', 'dsm'), ('virtual environment', 've'), ('version', '')]


@lru_cache(maxsize=200000)
def norm(value, lower=True):
    value = unicodedata.normalize('NFKD', re.sub('[™®©]', '', str(value or '').replace('ß', 'ss'))).encode('ascii', 'ignore').decode()
    return ' '.join(re.findall(r'[A-Za-z0-9+#]+', value.lower() if lower else value))


@lru_cache(maxsize=200000)
def norm_product(value):
    value = ' ' + norm(value) + ' '
    for name, short in PRODUCT_NAMES:
        value = value.replace(' ' + name + ' ', ' ' + short + ' ' if short else ' ')
    return value.strip()


def has(needle, haystack):
    """Ganze Wortfolge suchen, damit „Microsoft 365“ nicht „Dynamics 365“ trifft."""
    return bool(needle) and ' ' + needle + ' ' in ' ' + haystack + ' '


def joined(name):
    """„d link“ und „dlink“ sind dieselbe Firma."""
    return name if name in APART else name.replace(' ', '')


def learn(groups):
    """Schreibweisen je Hersteller übernehmen. Namen, die zu mehreren Einträgen passen, sagen nichts aus und bleiben außen vor."""
    SPELLINGS.clear()
    JOINED.clear()
    KNOWN.clear()
    double = set()
    for number, names in enumerate(groups):
        for name in names:
            if KNOWN.setdefault(name, number) != number:
                double.add(name)
    for number, names in enumerate(groups):
        clear = frozenset(n for n in names if n not in double)
        for name in clear:
            SPELLINGS[name] = frozenset({name}) if name in BRANCHES else clear
            JOINED.setdefault(joined(name), SPELLINGS[name])
    vendor_names.cache_clear()
    own_name.cache_clear()


@lru_cache(maxsize=2000)
def vendor_names(vendor):
    """Schreibweisen des Herstellers, auch ohne Rechtsform: „Fortinet Inc.“ findet „Fortinet“."""
    names = {norm(vendor), ' '.join(w for w in norm(vendor).split() if w not in LEGAL) or norm(vendor)}
    names |= {n[4:] for n in names if n.startswith('the ')}
    names |= {alias for group in VENDOR_ALIASES if names & group for alias in group}
    return names.union(*(SPELLINGS.get(n) or JOINED.get(joined(n), ()) for n in names))


def vendor_key(vendor):
    """Gemeinsamer Schlüssel für Schreibweisen desselben Herstellers."""
    name = norm(vendor)
    short = ' '.join(w for w in name.split() if w not in LEGAL) or name
    return next((min(g, key=lambda n: (len(n), n)) for g in VENDOR_ALIASES if name in g or short in g), short)


def initials_of(short, name):
    """Ist „ASA“ die Abkürzung des Namens davor? „(CP200)“ oder „(Business)“ bezeichnen dagegen eine eigene Ausführung mit eigenen Versionen."""
    if short in ('RHOAI', 'ZCS') or re.fullmatch(r'GDR|CU ?\d+', short):
        return True
    starts = iter(re.findall(r'\b\w|(?<=[a-z])[A-Z]', name))
    return short.isalpha() and all(any(s.upper() == letter for s in starts) for letter in short.upper())


def product_core(name):
    """„Adaptive Security Appliance (ASA) Software“ und „dir-816_firmware“ auf den eigentlichen Namen kürzen."""
    name = ' '.join(name.replace('_', ' ').split())
    while True:
        short = re.sub(r'\s*\([^()]*(?i:installation)\)$|(?<=\S\s)(?i:firmware|software)$', '', name).strip(' ,;')
        extra = re.fullmatch(r'(.*\w)\s*\(([A-Z][\w-]{1,9})\)', short)
        if extra and initials_of(extra[2], extra[1]):
            short = extra[1]
        if short == name or not norm(short):
            return name
        name = short


def version(value):
    """Rein numerische Versionen als Tupel. „9.16(4)14“ ist die Cisco-Schreibweise. Alles andere ist nicht vergleichbar."""
    value = re.sub(r'[()]', '.', str(value or '').strip().lstrip('vV')).replace('..', '.').strip('.')
    return tuple(int(p) for p in value.split('.')) if re.fullmatch(r'\d+(?:\.\d+)*', value) else None


def checkable(product, value):
    """Lässt sich ein Eintrag der Watchlist prüfen? Eine bloße Jahreszahl gehört zum Produktnamen."""
    return bool(product) and version(value) is not None and not re.fullmatch(r'(?:19|20)\d\d', value)


def _bound(value):
    """Grenze eines Bereichs. „7.4-rc1“ liegt direkt vor 7.4, für reine Zahlenversionen ist der Vergleich mit 7.4 exakt."""
    return version(re.sub(r'[-.~]?(?:rc|alpha|beta|preview|pre|dev)[-.]?\d*(?:\.\d+)*$', '', str(value or ''), flags=re.I))


def _prerelease(value):
    return version(value) is None and _bound(value) is not None


def _trim(v):
    while v and not v[-1]:
        v = v[:-1]
    return v


def _less(mine, bound):
    """mine < bound. None, wenn die eigene Angabe zu ungenau ist oder ein anderes Versionsschema nutzt.

    „10.0.20348“ sagt nichts über den Patchstand 10.0.20348.5870, und „2022“ ist keine Buildnummer.
    """
    if _trim(bound) and (mine[0] >= 1000) != (bound[0] >= 1000):
        return None
    if len(mine) < len(bound) and mine == bound[:len(mine)] and any(bound[len(mine):]):
        return None
    return _trim(mine) < _trim(bound)


def _open_end(high, mine, fixed):
    """„Bis 7.6“ kann die ganze Reihe 7.6.x meinen, für 7.6.3 bleibt das offen. fixed sind korrigierte Versionen: Nennt die Quelle eine für den eigenen Zweig und ist sie nicht neuer, war nur 7.6 selbst gemeint."""
    size = len(high)
    own = [f for f in fixed if f[:size] == high and any(f[size:]) and mine[:len(f) - 1] == f[:-1]]
    return any(mine[size:]) and mine[:size] == high and not (own and all(_less(mine, f) is False for f in own))


def _expression(expression, mine, fixed):
    """Ausdrücke wie „>= 1.0, < 2.0“. None bedeutet nicht auswertbar."""
    results = []
    for part in expression.split(','):
        found = re.fullmatch(r'\s*(<=|>=|<|>|=)\s*(\S+)\s*', part)
        other = version(found[2]) if found else None
        if other is None:
            return None
        if _trim(mine) == _trim(other):
            results.append('=' in found[1])
            continue
        if found[1] == '<=' and _open_end(other, mine, fixed):
            results.append(None)
            continue
        less = _less(mine, other)
        results.append(None if less is None else found[1] != '=' and less == found[1].startswith('<'))
    return False if False in results else None if None in results else True


def _low(start):
    return () if start in ('', '0', '*', '-', 'unspecified', 'n/a') else _bound(start)


def in_range(row, mine, fixed):
    """Liegt die Version im Bereich? None, wenn die Quelle keine vergleichbare Angabe macht. fixed siehe _open_end."""
    start, under, upto, state = row
    if re.search('[<>]', start):
        return _expression(start, mine, fixed)
    low = _low(start)
    if not under and not upto:
        if start == '*':
            return True
        if not low:
            return None
        if _trim(low) == _trim(mine):
            return not _prerelease(start)  # Betroffen ist nur die Vorabversion, nicht die fertige.
        # „7.4“ kann die ganze Reihe 7.4.x meinen. Das bleibt offen.
        return None if mine[:len(low)] == low or _less(mine, low) is None else False
    if low is None:
        return None
    limit = under or upto
    if state != 'affected' and under and start == under:
        return _trim(low) == _trim(mine)  # „nicht betroffen ab X vor X“ meint nur X selbst.
    if limit == '*':
        above = True
    elif limit.endswith('.*'):
        # „kleiner als 7.4.*“ meint in der Praxis das Ende des Zweigs 7.4.
        train = version(limit[:-2])
        if train is None or (mine[0] >= 1000) != (train[0] >= 1000):
            return None
        above = (mine + (0,) * len(train))[:len(train)] <= train
    else:
        high = _bound(limit)
        if high is None:
            return None
        if low and _trim(low) == _trim(high) and under:
            low = ()  # Google schreibt „ab X vor X“ und meint alle Versionen vor X.
        elif low and _trim(high) < _trim(low):
            return None
        above = _less(mine, high)
        if above is False and upto and not under and not _prerelease(upto):
            above = _trim(mine) == _trim(high) or (None if _open_end(high, mine, fixed) else False)
    below = _less(mine, low) if low else False
    if above is False or below is True:
        return False
    return None if above is None or below is None else True


def _upper(row):
    return _bound(row[1] or row[2]) if not re.search('[<>]', row[0]) else None


def _branch(rows, mine):
    """Hersteller wie Apple nennen je Versionszweig nur die Korrektur: vor 15.8.4, vor 26.7.4, vor 27.2.

    Wer 15.8.4 einsetzt, ist korrigiert, obwohl 15.8.4 kleiner als 26.7.4 ist. Liefert False, wenn der eigene Zweig
    korrigiert ist, None bei unklarer Lage und True, wenn die Bereiche wörtlich gelten.
    """
    bounds = {_upper(r) for r in rows if r[3] == 'affected' and not _low(r[0]) and r[1] and _upper(r)}
    if len(bounds) < 2:
        return True

    def common(b):
        return next((i for i, (x, y) in enumerate(zip(mine, b)) if x != y), min(len(mine), len(b)))
    best = max(map(common, bounds))
    own = [b for b in bounds if common(b) == best]
    if not best or any(_less(mine, b) is not False for b in own):
        return True
    # Nur wer bis auf die letzte Stelle mit der Korrektur übereinstimmt, liegt sicher in diesem Zweig.
    return False if len({b[0] for b in bounds}) == len(bounds) and any(mine[:len(b) - 1] == b[:-1] for b in own) else None


def check_version(data, value):
    """„bestaetigt“, „nicht“ oder „moeglich“ samt Begründung.

    „nicht“ braucht immer einen Beleg im Datensatz. Fehlt er, bleibt der Treffer „moeglich“.
    """
    if not value:
        return 'moeglich', 'Keine Version in der Watchlist hinterlegt'
    mine = version(value)
    if mine is None:
        return 'moeglich', 'Hinterlegte Version ist nicht vergleichbar'
    data = json.loads(data)
    rows = data['ranges']
    repaired = [v for v in (_low(row[0]) if row[3] == 'unaffected' else _bound(row[1]) for row in rows) if v]
    # Mit der eigenen Version als Korrektur gilt jede Grenze wörtlich. Ein offenes Ende von „nicht betroffen“ zählt nur, wenn alles Übrige als betroffen gilt.
    hits = [(row, in_range(row, mine, repaired if row[3] == 'affected' or data['default'] == 'affected' else [mine])) for row in rows]
    vague = [row for row, hit in hits if hit is None and row[3] == 'affected' and in_range(row, mine, [mine]) is False]
    fixed = [row for row in rows if row[3] == 'unaffected']
    start = lambda row: _trim(_low(row[0]) or ()) if not re.search('[<>]', row[0]) else ()
    clear = [start(row) for row, hit in hits if hit and row[3] == 'unaffected']
    hurt = [start(row) for row, hit in hits if hit and row[3] == 'affected']
    if clear and hurt and max(clear) == max(hurt):
        return 'moeglich', 'Die Quelle macht widersprüchliche Angaben zu dieser Version'
    # Passen beide, gilt der später beginnende Bereich. Ein offenes „nicht betroffen ab 1.5.1“ hebt „betroffen ab 2.0“ nicht auf.
    if clear and (not hurt or max(clear) > max(hurt)):
        if any(start(row) and start(row) >= max(clear) for row in vague):
            return 'moeglich', 'Versionsangaben der Quelle fehlen, sind ungenau oder nicht vergleichbar'
        return 'nicht', 'Version {} gilt laut Datensatz als nicht betroffen'.format(value)
    for row, hit in sorted(hits, key=lambda x: not start(x[0])):  # Bereiche mit klarer Untergrenze zuerst
        if hit and row[3] == 'affected':
            branch = _branch(rows, mine) if not _low(row[0]) else True
            if branch:
                return 'bestaetigt', 'Version {} liegt im betroffenen Bereich {}'.format(value, describe([row]))
            if branch is None or vague:
                return 'moeglich', 'Mehrere Korrekturstände, der eigene Versionszweig ist nicht eindeutig'
            return 'nicht', 'Version {} enthält die Korrektur des eigenen Versionszweigs'.format(value)
    open_rows = [row for row, hit in hits if hit is None]
    past = [row for row in rows if row[3] == 'affected' and _upper(row) and _less(mine, _upper(row)) is False]
    if data['default'] == 'affected' and past and all(row in vague for row in open_rows) and all(row in past for row in rows if row[3] == 'affected'):
        return 'moeglich', 'Neuer als alle genannten betroffenen Versionen, die Quelle bestätigt die Korrektur aber nicht'
    if data['default'] == 'affected' and fixed and all(row[3] == 'affected' for row in open_rows):
        return 'bestaetigt', 'Alle nicht ausgenommenen Versionen gelten als betroffen'
    if open_rows or not rows or not data['complete'] or any(hit for _, hit in hits):
        return 'moeglich', 'Versionsangaben der Quelle fehlen, sind ungenau oder nicht vergleichbar'
    # Schweigt die Quelle zu nicht genannten Versionen, zählt nur: neuer als jede Korrektur oder im selben Zweig korrigiert.
    beyond = len(past) == sum(row[3] == 'affected' for row in rows)
    same = any(len(_upper(row)) > 1 and mine[:len(_upper(row)) - 1] == _upper(row)[:-1] for row in past)
    if data['default'] == 'unaffected' or data['default'] == 'unknown' and past and (beyond or same):
        return 'nicht', 'Version {} liegt außerhalb der betroffenen Bereiche'.format(value)
    if fixed:
        return 'moeglich', 'Die Quelle nennt nur korrigierte Versionen: ab ' + ', '.join(row[0] for row in fixed[:3])
    return 'moeglich', 'Die Quelle sagt nichts über diese Version aus'


def describe(ranges, limit=6):
    """Versionsbereiche lesbar ausgeben."""
    out = []
    for start, under, upto, state in ranges:
        if state != 'affected':
            continue
        low = '' if start in ('', '0', '*', '-', 'unspecified') or start == under else start
        if under or upto:
            end = 'vor ' + under if under and under != '*' else 'bis ' + upto if upto and upto != '*' else 'alle folgenden'
            if end.endswith('.*'):
                end = 'bis Ende ' + end.split(' ')[-1][:-2]
            out.append(('ab {} '.format(low) if low else '') + end)
        else:
            out.append(low or 'alle Versionen')
    more = len(out) - limit
    return '; '.join(out[:limit]) + (' und {}'.format('1 weiterer Bereich' if more == 1 else '{} weitere Bereiche'.format(more)) if more > 0 else '')


def fixed_versions(ranges):
    """Erste nicht mehr betroffene Versionen laut Datensatz."""
    found = [r[1] for r in ranges if r[3] == 'affected' and version(r[1])] or [r[0] for r in ranges if r[3] == 'unaffected' and _low(r[0])]
    return list(dict.fromkeys(found))


def has_product(wanted, value, names):
    """Reine Zahlen wie „365“ gelten nur direkt hinter dem Hersteller, sonst träfe auch „Dynamics 365“ zu."""
    return any(has(n + ' ' + wanted, value) for n in names) if wanted.replace(' ', '').isdigit() else has(wanted, value)


def wanted_product(watch):
    wanted = norm_product(watch['product'])
    return 'linux' if wanted == 'kernel' and norm(watch['vendor']) == 'linux' else wanted


@lru_cache(maxsize=50000)
def own_name(vendor):
    """Hersteller eines Datensatzes: Namen und Namensteile, eigene Schreibweisen und ob er einen eigenen Eintrag in der Liste hat."""
    name = re.sub(r'^the ', '', norm(vendor))
    # „Liquid Web / StellarWP“, „Becton, Dickinson and Company (BD)“, „CyberArk Software, a Palo Alto Networks Company“
    parts = re.split(r'\s*/\s*|[()]|, an? (?=.* company)|\b(?:a )?(?:subsidiary|division) of\b|\bby\b', str(vendor), flags=re.I)
    parts = [name] + [p for p in (re.sub(r'^the ', '', norm(p)) for p in parts[1:]) if p]
    return parts, joined(name), tuple(sorted(vendor_names(vendor), key=len, reverse=True)), name in KNOWN or vendor_key(vendor) in KNOWN


def vendor_hit(watch, vendor, product):
    names, product = vendor_names(watch['vendor']), norm(product)
    parts, whole, own, known = own_name(vendor)
    if not parts[0]:
        return any(has(n, product) for n in names)
    if any((p + ' ').startswith(n + ' ') for p in parts for n in names) or any(joined(n) == whole for n in names):
        return True
    # „Tomcat“ im Herstellerfeld soll „Apache Tomcat“ finden, „NVIDIA“ aber nicht „Enterprise Linux for NVIDIA“ von Red Hat.
    rest = next((product[len(o) + 1:] for o in own if product.startswith(o + ' ')), product)
    rest = rest[9:] if rest.startswith('build of ') else rest  # „Red Hat build of Keycloak“
    if any((text + ' ').startswith(n + ' ') for text in {product, rest} for n in names):
        return True
    # Steuerungen von WAGO, Beckhoff und anderen laufen mit CODESYS, gemeldet wird die Lücke dort.
    if parts[0].startswith('codesys') and any(has(n, product) for n in names):
        return True
    # „Digital“ steckt auch in „Western Digital“. Ist das ein eigener bekannter Hersteller, zählt die Wortfolge nicht.
    return not known and any(has(n, parts[0]) for n in names)


def extra_words(watch, product):
    """Was ein gemeldetes Produkt mehr im Namen trägt als das eingetragene: „XE“ bei „IOS XE“. Leer, wenn beide dasselbe meinen."""
    wanted, names = wanted_product(watch), vendor_names(watch['vendor'])
    # „Adaptive Security Appliance (ASA) Software“ ist genau das Produkt „ASA“.
    if any(norm_product(s) == wanted for s in re.findall(r'\(([^()]+)\)', product)):
        return []
    core = norm_product(product_core(product))  # „(ASA)“ hinter dem Namen macht kein anderes Produkt daraus.
    return [t for t in (' ' + core + ' ').replace(' ' + wanted + ' ', ' ', 1).split()
            if t not in NEUTRAL and not t.isdigit() and not re.fullmatch(r'\d\dh[12]', t) and not any(t in n.split() for n in names) and t not in wanted.split()]


def same_product(watch, vendor, product, data):
    """Meint die Angabe genau das eingetragene Produkt, kein verwandtes und keine andere Windows-Ausgabe?"""
    hit = match_product(watch, vendor, product, data)
    return bool(hit) and not hit[1].startswith('Betrifft eine andere Windows-Ausgabe') and not extra_words(watch, product)


def match_product(watch, vendor, product, data):
    """Einen Watchlist-Eintrag mit einer strukturierten Produktangabe vergleichen. None heißt anderes Produkt."""
    if not vendor_hit(watch, vendor, product):
        return None
    wanted, names = wanted_product(watch), vendor_names(watch['vendor'])
    if not wanted:
        return 'moeglich', 'Nur der Hersteller ist hinterlegt'
    original, vendor, product = product, norm(vendor), norm_product(product)
    if not has_product(wanted, vendor + ' ' + product, names):
        return None
    value = watch['version']
    if wanted.startswith('windows') and re.fullmatch(r'\d{5}(?:\.\d+)?', value):
        value = '10.0.' + value  # winver zeigt nur Build und Revision.
    if re.fullmatch(r'(?:19|20)\d\d', value):
        years = re.findall(r'\b(?:19|20)\d\d\b', product)
        if years and value not in years:
            return None  # „Windows Server 2019“ ist ein anderes Produkt als „Windows Server 2022“.
        if years:
            return 'moeglich', 'Die Jahreszahl gehört zum Produktnamen, die Versionsnummer fehlt'
    mine, builds = version(value), list(dict.fromkeys(re.findall(r'"(10\.0\.\d{5})\.', data)))
    if wanted.startswith('windows') and builds and mine and len(mine) > 2 and mine[:3] not in map(version, builds) and mine[2] >= 10000:
        return 'nicht', 'Betrifft eine andere Windows-Ausgabe (Build {})'.format(', '.join(builds))
    state, reason = check_version(data, value)
    if state == 'bestaetigt' and extra_words(watch, original):
        return 'moeglich', 'Ähnliches Produkt „{}“ in betroffener Version'.format(product)
    return state, reason


def match_text(watch, value):
    """Nennung in Freitext. Das ist nie mehr als ein möglicher Treffer."""
    names, wanted = vendor_names(watch['vendor']), wanted_product(watch)
    if not wanted:
        value = norm(value)
        return any(has(n, value) for n in names)
    # Kurze Produktnamen wie „ASA“ sind ohne Hersteller zu unscharf.
    value = norm_product(value)
    return has_product(wanted, value, names) and (len(wanted) >= 6 or any(has(n, value) for n in names))


def combine(results):
    """Mehrere Produktzeilen einer CVE zusammenfassen. Der ungünstigste Befund zählt."""
    for state in ('bestaetigt', 'moeglich', 'nicht'):
        for found in results:
            if found[0] == state:
                return found
    return None


# --- Branchen und Herkunft ------------------------------------------------

SECTOR_WORDS = [
    ('Behörden', r'government|department of|state agenc\w+|ministry|city of|unemployment|states? declare'),
    ('Gesundheitswesen', r'hospitals?|health\s?care|healthcare|health (?:system|provider|plan|network|insurer)|medical|clinics?|patients?|pharma\w*|dental|hipaa|'
                         r'krankenhaus\w*|krankenhäuser\w*|klinik\w*|universitätsklinik\w*|patienten\w*|gesundheits\w*|arztprax\w*|apotheken?|krankenkassen?|gematik|telematikinfrastruktur'),
    ('Finanzwesen', r'banks?|banking|financial|insurance|insurers?|credit union|fintech|payments?|crypto (?:exchange|firm|platform)|lenders?'),
    ('Energie', r'energy|power grid|utilit(?:y|ies)|oil|gas (?:company|operator|pipeline)|pipelines?|nuclear|electric(?:ity)?|water (?:system|utility|plant)s?'),
    ('Behörden', r'government|city of|county|ministry|municipal\w*|state agenc\w+|federal|police|sheriff|courts?|parliament|military|army|navy|agency|council|public sector|states? declare'),
    ('Bildung', r'schools?|universit(?:y|ies)|colleges?|students?|education|campus|canvas'),
    ('Verkehr und Logistik', r'airlines?|airports?|railways?|railroad|shipping|logistics|ports?|transit|trucking'),
    ('Handel', r'retail\w*|supermarkets?|grocer\w*|e-commerce|fashion|stores?'),
    ('Industrie', r'manufactur\w+|factor(?:y|ies)|automaker|carmaker|industrial|steel|chemical|semiconductor|aerospace'),
    ('IT und Telekommunikation', r'telecoms?|telco|software (?:firm|maker|company|vendor)|cloud provider|hosting|tech (?:giant|firm|company)|internet provider|carrier'),
    ('Medien', r'newspapers?|broadcasters?|media (?:company|group|outlet)|publishers?|streaming')]
SECTOR_PATTERNS = [(name, re.compile(r'\b(?:' + words + r')\b', re.I)) for name, words in SECTOR_WORDS]
SECTORS = ['Gesundheitswesen', 'Industrie', 'Behörden', 'Finanzwesen', 'Energie', 'Bildung', 'Handel', 'IT und Telekommunikation',
           'Verkehr und Logistik', 'Dienstleistungen', 'Gastgewerbe', 'Landwirtschaft und Lebensmittel', 'Medien', 'Sonstige', 'Unbekannt']


def sector(title):
    home = deutsch.firm(title)
    if home and not deutsch.NAMESAKE.search(title):
        return home[1]
    return deutsch.german(title) and (deutsch.sector(title) or deutsch.brand(title)) or next((name for name, pattern in SECTOR_PATTERNS if pattern.search(title)), 'Unbekannt')


ORIGIN_AFTER = re.compile(r'\s*(?:-|–)?\s*(?:state[- ])?(?:linked|backed|aligned|nexus|sponsored|affiliated|based|government|state|speaking|'
                          r'military|intelligence|nation-state)?\s*(?:-|–)?\s*(?:hackers?|hacking|apt\d*|spies|spy|cyber ?spies|cyber ?espionage|'
                          r'threat actors?|cyber ?criminals?|attackers|espionage|hacktivists?|gang|group|linked|backed|sponsored|aligned|nexus)\b', re.I)


def origins(title, patterns):
    """Zugeschriebene Herkunft, etwa „Russian hackers“. Bloße Ländernennungen zählen nicht."""
    return [code for code, pattern in patterns.items() if any(ORIGIN_AFTER.match(title, m.end()) for m in pattern.finditer(title))]


# --- Ransomware-Vorfälle bündeln -----------------------------------------

LEGAL = {'inc', 'llc', 'ltd', 'limited', 'gmbh', 'ag', 'kg', 'co', 'corp', 'corporation', 'company', 'plc', 'sa', 'spa', 'srl', 'bv', 'nv',
         'ab', 'as', 'oy', 'pty', 'group', 'holding', 'holdings', 'the', 'se', 'sas', 'lp', 'llp', 'pvt', 'private'}
CONFIRMS = re.compile(r'\b(?:confirm(?:s|ed)?|disclos(?:es|ed)|admits?|acknowledg(?:es|ed)|officials? sa(?:y|id)|bestätig(?:t|en|te|ten)|räumt .{0,60}\bein(?=\s*(?:$|[^\w\s]|und\b))|gibt .{0,60}\bzu(?=\s*(?:$|[^\w\s]|und\b)))\b', re.I)
# Dementi, offene Bestätigung und Bekennerschreiben. „Kundendaten nicht betroffen“ nach Komma oder Doppelpunkt ist kein Dementi.
DENIES = re.compile(r'\bnicht (?:\w+ ){0,2}bestätig|\bbestätig(?:t|en|te|ten)\b[^:;,–]{0,60}\bnicht(?=\s*(?:$|[:;,.–]))|'
                    r'(?:gruppe|gang|bande|hacker|erpresser|täter)(?: [A-Z]\w+)? bestätig', re.I)
COMMON = set('ransomware attack attacks cyberattack cyberattacks cyber cybersecurity breach data hackers hacker hacked gang gangs group system '
             'systems network services service company city county state states national security threat report news new center university '
             'school schools hospital health department police court district public over after hit from with says said claims'.split())


NOISE = re.compile(r'\s+[—–-]+\s+.*(?:sample|dataset|leak|records?|\d+\s?[kmgt]b?\b).*$|\s*\[[^\]]*\]|\s+leak(?:s|ed)?(?:\s+date)?\b.*$', re.I)


def victim_key(name):
    """Rechtsformen nur am Ende entfernen. „AG Insurance“ darf nicht zu „insurance“ werden."""
    words = norm(NOISE.sub('', name) or name).split()
    core = words[1:] if words[:1] == ['the'] else list(words)
    while len(core) > 1 and core[-1] in LEGAL:
        core.pop()
    return ' '.join(core or words)


def _days(a, b):
    return abs((date.fromisoformat(a[:10]) - date.fromisoformat(b[:10])).days)


def _proper_nouns(titles):
    """Eigennamen aus Überschriften im Fließtextstil. In durchgehend großgeschriebenen Titeln sind sie nicht erkennbar."""
    proper = set()
    for title in titles:
        if deutsch.german(title):
            continue  # Dort beginnt jedes Hauptwort groß, siehe deutsch.subject().
        words = re.findall(r"[A-Za-z][\w'’&.-]*", title)
        if len(words) < 4 or sum(w[0].isupper() for w in words) > .7 * len(words):
            continue
        proper |= {norm(w) for w in words[1:] if w[0].isupper()}
    return {w for w in proper if len(w) >= 4 and w not in COMMON}


def _same_owner(claim, incident):
    """Quellen tragen gelegentlich falsche Domains ein. Eine gleiche Domain zählt nur, wenn auch die Namen zusammenpassen."""
    label = norm(claim['domain'].split('.')[0]).replace(' ', '')
    names = [set(victim_key(claim['victim']).split()), set(incident['key'].split())]
    fits = [label in ''.join(sorted(n, key=len)) or label in key.replace(' ', '') or any(len(w) >= 4 and w in label for w in n)
            for n, key in zip(names, (victim_key(claim['victim']), incident['key']))]
    return bool({w for w in names[0] & names[1] if len(w) >= 3}) or all(fits)


def _named(incident, title):
    """Kurze Namen wie „USPS“ oder „Roche“ nur als Eigennamen im Originaltext suchen, nie als gewöhnliches Wort."""
    words = re.findall(r"[A-Za-z][\w&]*", unicodedata.normalize('NFKD', title).encode('ascii', 'ignore').decode())
    german = deutsch.german(title)
    if not german and (len(words) < 4 or sum(w[0].isupper() for w in words) > .7 * len(words)):
        return False
    return any(w[0].isupper() and w.lower() in incident['short'] and (i and not german or w.isupper() or w.lower() in incident['labels'])
               for i, w in enumerate(words))


def bundle(claims, reports, excluded=frozenset()):
    """Behauptungen und Medienberichte zum selben Vorfall zusammenführen.

    Gleiches Opfer (Name oder passende Domain) innerhalb von 21 Tagen ergibt einen Vorfall. Medienberichte werden dem
    Opfer zugeordnet, wenn sein Name in der Überschrift steht, sonst untereinander über gemeinsame Eigennamen.
    """
    incidents, index = [], defaultdict(list)
    for c in sorted(claims, key=lambda c: (c['source'] != 'ransomware.live', c['discovered'], c['id'])):
        keys = [('n', victim_key(c['victim']))] + ([('d', c['domain'])] if c['domain'] else [])
        found = next((i for k in keys for i in index[k] if k[1] and _days(i['day'], c['discovered']) <= 21 and
                      (k[0] == 'n' or _same_owner(c, i))), None)
        if found is None:
            found = dict(victim=c['victim'], day=c['discovered'][:10], first=c['discovered'][:10], groups=[], sector='Unbekannt', country='',
                         status='behauptet', state='', sources=[], reports=[], key=victim_key(c['victim']), short=set(), labels=set())
            incidents.append(found)
        for k in keys:
            if k[1] and found not in index[k]:
                index[k].append(found)
        host = c['domain'].split('.')
        label = host[0] if all(len(p) <= 3 for p in host[1:-1]) else ''
        for word in {victim_key(c['victim']), label if label in victim_key(c['victim']).split() else ''}:
            if 4 <= len(word) < 7 and ' ' not in word and word not in COMMON and word not in excluded:
                found['short'].add(word)
        found['labels'].add(label)
        if c['grp'] and c['grp'].replace(' ', '') not in [g.replace(' ', '') for g in found['groups']]:
            found['groups'].append(c['grp'])
        found['sector'] = c['sector'] if found['sector'] == 'Unbekannt' else found['sector']
        found['country'] = found['country'] or c['country']
        found['first'] = min(found['first'], c['discovered'][:10])
        found['day'] = max(found['day'], c['discovered'][:10])
        found['state'] = max(found['state'], c.get('state') or '')
        if c['press'] and found['status'] == 'behauptet':
            found['status'] = 'berichtet'
        found['sources'].append(dict(id=c['id'], name=c['source'], url=c['url'], day=c['discovered'][:10], group=c['grp'], press=c['press']))

    # Nur unterscheidbare Namen in Überschriften suchen, sonst passt „Target“ auf alles.
    first_word, short = defaultdict(list), []
    for i in incidents:
        words = i['key'].split()
        if len(words) >= 2 and len(i['key']) >= 8 or len(words) == 1 and len(i['key']) >= 7 and i['key'] not in COMMON:
            first_word[words[0]].append(i)
        if i['short']:
            short.append(i)
    loose = []
    for r in reports:
        if r['topic'] == 'Ausnutzung':
            continue
        title = norm(r['title'])
        near = lambda i: _days(i['day'], r['day']) <= 21
        hit = next((i for w in title.split() for i in first_word.get(w, []) if has(i['key'], title) and near(i)), None) or \
            next((i for i in short if near(i) and _named(i, r['title'])), None)
        if hit:
            _attach(hit, r)
        elif r['topic'] == 'Ransomware' and r.get('subject') != '':
            loose.append(r)  # Deutsche Überschriften ohne erkennbares Opfer sind meist Ratgeber und Statistiken.

    proper = _proper_nouns(r['title'] for r in reports) - set(excluded)
    clusters = []
    for r in sorted(loose, key=lambda r: (r['day'], r['title'])):
        names = set(norm(r['title']).split()) & proper
        if r.get('subject'):
            names = _telling(r['subject'], excluded)
        # Ein deutscher Bericht nennt das Opfer, der englische nur den ganzen Namen im Satz.
        text, phrase = norm(r['title']), _phrase(r['subject']) if r.get('subject') else ''
        hit = next((c for c in clusters if (names & c['names'] or phrase and any(has(phrase, t) for t in c['foreign']) or not phrase and any(has(p, text) for p in c['phrases']))
                    and _days(c['incident']['day'], r['day']) <= 10), None)
        if hit is None:
            hit = dict(names=set(), foreign=set(), phrases=set(), incident=dict(victim=r['title'], day=r['day'], first=r['day'], groups=[], sector='Unbekannt', country='',
                                                  status='berichtet', state='', sources=[], reports=[], headline=True))
            clusters.append(hit)
            incidents.append(hit['incident'])
        hit['names'] |= names
        hit['phrases' if phrase else 'foreign'].add(phrase or text)
        _attach(hit['incident'], r)
    for i in incidents:
        for field in ('key', 'short', 'labels'):
            i.pop(field, None)
        i['country_origin'] = 'Angabe der Quelle' if i['country'] else ''
        if not i['country']:
            # Das Land der mutmaßlichen Täter ist nicht der Vorfallsort.
            codes = [c for r in i['reports'] for c in r['codes'] if c not in r['origins']]
            if codes:
                i['country'], i['country_origin'] = Counter(codes).most_common(1)[0][0], 'Nennung in der Überschrift'
    return sorted(incidents, key=lambda i: (i['day'], i['status'] != 'behauptet', i['victim']), reverse=True)


def _phrase(subject):
    words = [w for w in subject.split() if not deutsch.KIND.fullmatch(w) and not deutsch.sector(w)]
    name = norm(' '.join(words))
    return name if len(name) >= 5 and name not in COMMON else ''


def _telling(subject, excluded):
    words = {norm(w) for w in re.split(r'[\s-]+', subject) if not deutsch.KIND.fullmatch(w) and not deutsch.sector(w)}
    return {w for w in words if len(w) >= 4 and w not in COMMON and w not in excluded} or {norm(subject)}


def confirms(title):
    """Spricht die Überschrift von einer Bestätigung? Ein Dementi oder das Bekenntnis der Täter ist keine."""
    return bool(CONFIRMS.search(title) and not DENIES.search(title))


def _attach(incident, report):
    incident['reports'].append(dict({k: report[k] for k in ('title', 'url', 'source', 'day', 'codes')}, origins=report.get('origins', [])))
    incident['state'] = max(incident['state'], report.get('state') or '')
    incident['day'] = max(incident['day'], report['day'])
    incident['first'] = min(incident['first'], report['day'])
    if incident['sector'] == 'Unbekannt':
        incident['sector'] = report['sector']
    if confirms(report['title']):
        incident['status'] = 'bestaetigt'
    elif incident['status'] == 'behauptet':
        incident['status'] = 'berichtet'


# --- Bedrohungsstufe ------------------------------------------------------

LEVELS = [(75, 'Kritisch', 4), (55, 'Hoch', 3), (30, 'Erhöht', 2), (0, 'Niedrig', 1)]
MIN_COVERAGE = .7


def _relative(recent, before, days_before):
    """7-Tage-Wert gegen den Wochendurchschnitt davor: halb so viel ergibt 5, gleich viel 30, doppelt so viel 80 Punkte."""
    if before < 1:
        return None, None
    ratio = recent / (before * 7 / days_before)
    return max(0, min(100, round((ratio - .4) * 50))), ratio


def threat(f):
    """Weltweite Lage aus offengelegten Faktoren. f enthält Zählwerte und je Faktor, ob die Quelle aktuell ist. Eigene Produkte zählen nicht mit, siehe exposure."""
    number = lambda n: '{:,}'.format(n).replace(',', '.')
    times = lambda r: '{:.1f}'.format(r).replace('.', ',') + '-fache des Wochenschnitts davor'
    factors, missing = [], f.get('missing', {})

    def add(key, name, weight, score, value, rule, fresh):
        factors.append(dict(key=key, name=name, weight=weight, score=score if fresh else None,
                            value=value if fresh else 'Daten fehlen oder sind älter als 3 Tage', rule=rule))

    add('kev', 'Neu bestätigte Ausnutzung', 30, min(100, f['kev7'] * 5), '{} neue KEV-Einträge in 7 Tagen'.format(f['kev7']),
        '5 Punkte je Eintrag, höchstens 100', f['fresh']['kev'])
    add('epss', 'Wahrscheinliche Ausnutzung', 20, min(100, f['epss10']), '{} CVEs im Zeitraum mit EPSS ab 10 %'.format(number(f['epss10'])),
        '1 Punkt je CVE, höchstens 100', f['fresh']['epss'])
    for key, name, weight, unit in (('critical', 'Kritische Schwachstellen', 10, 'CVEs mit CVSS ab 9,0'),
                                    ('news', 'Berichte über Angriffe und Ausnutzung', 15, 'Artikel'),
                                    ('ransom', 'Ransomware-Vorfälle', 25, 'gemeldete Vorfälle')):
        recent, before = f[key]
        score, ratio = _relative(recent, before, 23)
        add(key, name, weight, score, '{} {} in 7 Tagen, das {}'.format(number(recent), unit, times(ratio)) if ratio is not None else
            '{} {} in 7 Tagen, kein Vergleichszeitraum'.format(number(recent), unit),
            'Vergleich mit den 23 Tagen davor: gleich viel 30, doppelt so viel 80 Punkte'+('. {} Artikel nur aus der deutschen Suche zählen erst mit, wenn sie 30 Tage läuft'.format(
                number(f['news_skipped'])) if key == 'news' and f.get('news_skipped') else '')
            +('. Ohne {}, dort fehlen aktuelle Daten'.format(', '.join(missing[key])) if missing.get(key) else ''), f['fresh'][key])
    base = sum(x['weight'] for x in factors)
    covered = sum(x['weight'] for x in factors if x['score'] is not None)
    used = [x for x in factors if x['score'] is not None]
    total = sum(x['weight'] for x in used)
    for x in factors:
        x['share'] = round(x['weight'] * x['score'] / total, 1) if x['score'] is not None and total else None
    result = dict(factors=factors, partial=any(missing.values()), coverage=round(100 * covered / base), score=None, level='Unbekannt', step=0)
    if covered / base < MIN_COVERAGE or not f['fresh']['kev']:
        result['reason'] = 'Zu wenige aktuelle Daten für eine Einstufung. Es liegen {} % der Gewichtung vor, nötig sind {} % und ein aktueller KEV-Katalog.'.format(
            result['coverage'], round(MIN_COVERAGE * 100))
        return result
    result['score'] = round(sum(x['weight'] * x['score'] for x in used) / total)
    _, result['level'], result['step'] = next(l for l in LEVELS if result['score'] >= l[0])
    top = sorted(used, key=lambda x: -x['share'])[:2]
    result['reason'] = 'Größter Einfluss: ' + '; '.join('{} ({})'.format(x['name'], x['value']) for x in top if x['share']) + '.' \
        if any(x['share'] for x in top) else 'Kein Faktor ist auffällig.'
    return result


def exposure(o):
    """Eigene Betroffenheit nach festen Regeln, unabhängig von der weltweiten Lage. parts sind einzelne Sätze, der wichtigste zuerst.

    „Kein Treffer“ gibt es nur, wenn wirklich geprüft wurde. Was sich nicht prüfen ließ, steht immer dabei.
    """
    if not o['entries'] and not o['scan']:
        return dict(step=0, level='Nicht geprüft', parts=['Es sind keine Produkte hinterlegt und Tenable ist nicht verbunden.'])
    urgent, check, gaps = [], [], []
    if o['kev_confirmed'] or o['kev_possible']:
        (urgent if o['kev_confirmed'] else check).append('Ausgenutzte Schwachstellen in euren Produkten: {} bestätigt, {} möglich.'.format(o['kev_confirmed'], o['kev_possible']))
    if o['scan_kev']:
        urgent.append('Ausgenutzte Schwachstellen auf eigenen Systemen laut Tenable: {}.'.format(o['scan_kev']))
    if o['critical_confirmed'] or o['critical_possible']:
        check.append('Kritische Schwachstellen in euren Produkten: {} bestätigt, {} möglich.'.format(o['critical_confirmed'], o['critical_possible']))
    if o['scan'] and not o['scan_ok']:
        gaps.append('Tenable hat noch keine Daten geliefert.')
    elif o['scan'] and o['scan_stale']:
        gaps.append('Der letzte Abgleich mit Tenable ist vom {} und muss erneuert werden.'.format('.'.join(reversed(o['scan_ok'][:10].split('-')))))
    elif o['scan'] and not o['scan_cves']:
        gaps.append('Tenable liefert keine CVEs.')
    if not o['current']:
        gaps.append('Die CVE-Daten sind älter als 3 Tage.')
    if o['unversioned']:
        gaps.append('Einträge ohne prüfbare Version: {} von {}.'.format(o['unversioned'], o['entries']))
    if urgent or check or gaps:
        return dict(step=3 if urgent else 2, level='Sofort handeln' if urgent else 'Prüfen', parts=urgent+check+gaps)
    return dict(step=1, level='Kein Treffer', parts=['Kein dringender Treffer bei den hinterlegten Produkten.' if o['entries'] else 'Kein dringender Treffer laut Tenable.',
                                                     'Was nicht hinterlegt oder nicht gescannt ist, wurde nicht geprüft.'])


# --- Hersteller -----------------------------------------------------------

def vendor_ranking(rows, limit=15):
    """rows: (CVE, Hersteller, im KEV). Zählt eindeutige CVEs je Hersteller."""
    ids, exploited, names = defaultdict(set), defaultdict(set), defaultdict(Counter)
    for key, vendor, kev in rows:
        name = vendor_key(vendor)
        if not name:
            continue
        ids[name].add(key)
        names[name][vendor] += 1
        if kev:
            exploited[name].add(key)
    ranked = sorted(ids, key=lambda n: (-len(ids[n]), -len(exploited[n]), n))
    return [dict(vendor=names[n].most_common(1)[0][0], count=len(ids[n]), kev=len(exploited[n])) for n in ranked[:limit]]


# --- Briefing -------------------------------------------------------------

def full_name(vendor, product):
    """Viele Datensätze wiederholen den Hersteller im Produktnamen."""
    return product if norm(product).startswith(norm(vendor)) else (vendor + ' ' + product).strip()


def percent(value):
    if value >= .995:
        return 'über 99\u00a0%'  # Eine Prognose ist nie sicher.
    return ('{:.1f}'.format(value * 100) if value < .1 else '{:.0f}'.format(value * 100)).replace('.', ',') + '\u00a0%'


def why(r):
    """Begründung einer Priorität aus den drei getrennten Bewertungen."""
    parts = []
    if r.get('watch') == 'bestaetigt':
        parts.append('Eingesetzte Version ist betroffen')
    elif r.get('watch') == 'moeglich':
        parts.append('Möglicher Treffer in der Watchlist')
    if r['added']:
        parts.append('Ausnutzung von CISA bestätigt' + (', auch durch Ransomware' if r['ransom'] else ''))
    if r['score'] is not None:
        parts.append('CVSS ' + '{:.1f}'.format(r['score']).replace('.', ','))
    if r['epss'] is not None:
        parts.append('EPSS ' + percent(r['epss']))
    return ' · '.join(parts)


def impact(vector):
    """CVSS-3-Vektor in Worten: wie ein Angriff ankommt und was er bewirkt. Ohne verwertbaren Vektor leer."""
    parts = dict(p.split(':', 1) for p in str(vector or '').split('/') if ':' in p)
    if not {'AV', 'PR', 'UI', 'C', 'I', 'A'} <= set(parts):
        return dict(how='', effect='', open=False)
    how = [{'N': 'aus dem Netz', 'A': 'aus dem lokalen Netz', 'L': 'nur lokal', 'P': 'nur mit physischem Zugriff'}.get(parts['AV']),
           {'N': 'ohne Anmeldung', 'L': 'mit einfachem Konto', 'H': 'mit Administratorrechten'}.get(parts['PR']),
           'nur mit Zutun eines Nutzers' if parts['UI'] == 'R' else None]
    effect = [text for key, text in (('C', 'Daten auslesen'), ('I', 'Daten oder System verändern'), ('A', 'System lahmlegen')) if parts[key] == 'H']
    return dict(how=', '.join(filter(None, how)), effect=', '.join(effect) or 'begrenzte Auswirkung', open=parts['AV'] == 'N' and parts['PR'] == 'N' and parts['UI'] == 'N')


def scan_gap(scan):
    """Warum aus dem Abgleich mit Tenable keine Entwarnung folgt. Leer, wenn die Zahlen für sich sprechen."""
    if not scan['catalog']:
        return 'Ausgenutzte Schwachstellen sind noch unbekannt, der CISA-Katalog fehlt.'
    if not scan['cves']:
        return 'Tenable liefert für den gewählten Zeitraum keine CVEs. Bitte den Zugriff des Kontos auf Repositories und den Zeitraum prüfen.'
    return ''


URGENCY = {3: 'Sofort handeln', 2: 'Dringend', 1: 'Einplanen'}


def urgency(hit):
    """Dringlichkeit eines Fundes: bestätigte Ausnutzung vor Prognose und Schwere."""
    return 3 if hit['added'] else 2 if (hit['epss'] or 0) >= .1 or (hit['score'] or 0) >= 9 else 1


def priority(r):
    """Reihenfolge: eigene Betroffenheit, bestätigte Ausnutzung, Prognose, Schwere."""
    own = 3 if r.get('hosts') else {'bestaetigt': 2, 'moeglich': 1}.get(r.get('watch'), 0)
    return (own if r['added'] or (r['score'] or 0) >= 7 or (r['epss'] or 0) >= .1 else 0,
            bool(r['added']), bool(r['ransom']), r['epss'] or 0, r['score'] or 0, r['added'] or r['pub'] or '')


def recommend(r):
    """Empfehlung und Beleg. Es gibt immer eine Quelle, im Zweifel den CVE-Eintrag."""
    by_kind = defaultdict(list)
    for a in r['actions']:
        if a['url']:
            by_kind[a['kind']].append(a)
    # Konkrete Angaben zuerst, dann allgemeine Verweise.
    pick = lambda kind: min(by_kind[kind], key=lambda a: a['text'].startswith('Patch-Verweis'), default=None)
    update, workaround, advisory = pick('update'), pick('workaround'), pick('advisory')
    if any(a['source'] == 'Microsoft' for a in by_kind['update']):
        # Microsoft nennt je Produkt eine andere KB-Nummer, daher der Verweis auf die Übersicht.
        return 'Herstellerupdate prüfen und einspielen', '', 'https://msrc.microsoft.com/update-guide/vulnerability/' + r['id']
    if update:
        return 'Herstellerupdate prüfen und einspielen', '' if update['text'].startswith('Patch-Verweis') else update['text'], update['url']
    if workaround:
        return 'Übergangsmaßnahme umsetzen, ein Update ist nicht dokumentiert', workaround['text'], workaround['url']
    fixed = list(dict.fromkeys(v for p in r['products'] for v in fixed_versions(json.loads(p['data'])['ranges'])))
    if fixed:
        return 'Auf eine nicht betroffene Version aktualisieren', 'Laut CVE-Datensatz korrigiert ab ' + ', '.join(fixed[:4]) + \
            (' (je Produkt und Zweig verschieden)' if len(fixed) > 1 else ''), advisory['url'] if advisory else 'https://www.cve.org/CVERecord?id=' + r['id']
    if advisory:
        return 'Herstellerhinweis auf Updates prüfen', '' if advisory['text'] == 'Herstellerhinweis' else advisory['text'], advisory['url']
    if r['added']:
        return 'CISA-Vorgabe umsetzen', r['action'] or '', 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=' + r['id']
    return 'Kein Update dokumentiert, Eintrag beobachten', '', 'https://nvd.nist.gov/vuln/detail/' + r['id']
