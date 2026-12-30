#!/usr/bin/env python3
"""Einmaliges Auswerten aller CVEs seit 1999 zur Liste bekannter Hersteller (hersteller.json.gz) und zur Statistik (statistik.json.gz).

Lagebild selbst braucht dieses Skript nicht, beide Dateien liegen bei. Zum Auffrischen:
    python3 hersteller.py ORDNER
Fehlende NVD-Jahresdateien (zusammen rund 260 MB) werden in den Ordner geladen und dort beim nächsten Mal wiederverwendet.
"""
import gzip
import json
import re
import sys
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import analysis
import app
import sources

FIRST = 2002  # Diese Jahresdatei enthält auch alle älteren CVEs.
LEAST = 2     # Hersteller mit nur einer CVE sind meist einzelne Bastelprojekte.
MOST = 400    # Produkte je Hersteller, die häufigsten zuerst.
SINCE = 1999   # Seit diesem Jahr gibt es CVE-Nummern. Ältere Lücken wurden nachgetragen und sind zu wenige für einen Verlauf.
NEVER = [{'logitec', 'logitech'}]  # Zwei Firmen, die sich nur in einem Buchstaben unterscheiden.
SHOWN = 10     # Ab so vielen CVEs bekommt ein Hersteller einen eigenen Verlauf.
EMPTY = {'', 'n a', 'na', 'none', 'unknown', 'unspecified', 'various', 'multiple', 'multiple vendors', 'vendor', 'other', 'test'}
# „Produkt vor 3.2“ ist eine Versionsangabe und kein Name.
RANGE = re.compile(r'[<>]|\b(?:before|prior to|through|and earlier|and below|versions?\s+v?\d+\.)', re.I)

norm = analysis.norm.__wrapped__  # ohne Zwischenspeicher, hier kommen Hunderttausende Namen vorbei


compact = analysis.joined


def facts(c):
    score = app.parse_cve({'cve': c})[3]
    level = 4 if score is None else next(i for i, least in enumerate((9, 7, 4, 0)) if score >= least)
    kinds = {d['value'] for w in c.get('weaknesses', []) for d in w['description']}
    return level, 'cisaExploitAdd' in c, sorted(k for k in kinds if re.fullmatch(r'CWE-\d+', k))


def statistics(cves, group, titles):
    """Je Jahr und insgesamt: Schwere, ausgenutzte CVEs, häufigste Hersteller und Schwachstellenarten. Dazu der Verlauf je Hersteller."""
    years = defaultdict(lambda: dict(levels=[0] * 5, kev=0, vendors=Counter(), kinds=Counter()))
    course = defaultdict(Counter)
    for year, pairs, _, _, (level, exploited, kinds) in cves:
        if int(year) < SINCE:
            continue
        keys = {group[v] for v, _ in pairs} & set(titles)
        for part in (years[year], years['alle']):
            part['levels'][level] += 1
            part['kev'] += exploited
            part['vendors'].update(titles[k] for k in sorted(keys))
            part['kinds'].update(kinds)
        for key in keys:
            course[titles[key]][year] += 1
    return dict(jahre={y: dict(levels=p['levels'], kev=p['kev'], vendors=p['vendors'].most_common(12), kinds=p['kinds'].most_common(12)) for y, p in sorted(years.items())},
                verlauf={n: c for n, c in sorted(course.items()) if sum(c.values()) >= SHOWN})


def write(name, data):
    target = Path(__file__).with_name(name)
    target.write_bytes(gzip.compress(json.dumps(data, ensure_ascii=False, separators=(',', ':')).encode(), 9, mtime=0))
    return target.stat().st_size // 1024


def read_year(path):
    """Je CVE: Jahr, genannte Paare (Hersteller, Produkt), ob sie vom Hersteller stammen, die Herstellernamen der NVD
    sowie für die Statistik Stufe der Schwere, Aufnahme in den KEV-Katalog und Schwachstellenarten.
    """
    with gzip.open(path) as stream:
        data = json.load(stream)
    if not data['vulnerabilities'] or len(data['vulnerabilities']) != data['totalResults']:
        raise ValueError('Unvollständige Datei: ' + str(path))
    result = []
    for item in data['vulnerabilities']:
        c = item['cve']
        if c.get('vulnStatus') == 'Rejected':
            continue
        named = {p[:2] for p in sources.affected([d for s in c.get('affected', []) for d in s.get('affectedData', [])]) if norm(p[0])}
        listed = {p[:2] for p in sources.cpe(c.get('configurations'))}
        # Dieselbe Reihenfolge wie beim Abruf in Lagebild: Die Angaben des Herstellers gehen vor.
        result.append((c['published'][:4], sorted(named or listed), bool(named), sorted({v for v, _ in listed}) if named else [], facts(c)))
    return data['timestamp'][:10], result


def same_vendors(cves):
    """Schreibweisen zusammenführen. Ergebnis: Schlüssel -> gemeinsamer Schlüssel."""
    parent, seen, together = {}, Counter(), Counter()

    def root(key):
        while parent.get(key, key) != key:
            key = parent[key]
        return key

    keys = {}
    for _, pairs, _, listed, _ in cves:
        names = {v for v, _ in pairs}
        for name in sorted(names | set(listed)):
            keys.setdefault(name, analysis.vendor_key(name))
        mine, theirs = {keys[n] for n in names}, {keys[n] for n in listed}
        seen.update(sorted(mine | theirs))
        # „Juniper Networks“ und „Juniper“ an derselben CVE sind derselbe Hersteller, ein gemeinsamer Wortanfang allein genügt nicht.
        if len(mine) == 1 and len(theirs) == 1 and mine != theirs:
            together[(*mine, *theirs)] += 1
    spelled = {}
    for key, _ in seen.most_common():
        first = spelled.setdefault(compact(key), key)  # „d link“ und „dlink“
        if first != key:
            parent[key] = first
    for (a, b), count in together.most_common():
        short, long = sorted((compact(a), compact(b)), key=len)
        # Bei sehr kurzen Namen genügt das nicht, sonst wird aus „Sun“ und „Sunnet“ ein Hersteller.
        least = min(seen[a], seen[b]) if len(short) > 3 or min(a, b, key=len) + ' ' in max(a, b, key=len) else max(seen[a], seen[b])
        # Ein einzelner Buchstabe mehr ist kein Namenszusatz: Logitec und Logitech sind zwei Firmen.
        if len(long) == len(short) + 1:
            least = max(seen[a], seen[b]) * 2
        if {short, long} not in NEVER and len(short) >= 3 and long.startswith(short) and count >= 3 and count * 5 >= least:
            a, b = root(a), root(b)
            if a != b:
                a, b = (a, b) if seen[a] >= seen[b] else (b, a)
                parent[b] = a
    return {name: root(key) for name, key in keys.items()}


def readable(name):
    """Reste fremder Kodierung entfernen: „DI-7100G\\+V2“ und „Alarisâ„¢“."""
    name = re.sub(r'\\(.)', r'\1', name)
    if re.search('[ÃÂâ]', name):
        try:
            name = name.encode('cp1252').decode('utf-8')
        except UnicodeError:
            pass
    return '' if '://' in name else name


def without_legal(name):
    """„Fortinet, Inc.“ wird zu „Fortinet“."""
    words = name.split()
    while len(words) > 1 and norm(words[-1]) in analysis.LEGAL:
        words.pop()
    return ' '.join(words).strip(' ,;')


def main(folder):
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    paths = [folder / '{}.json.gz'.format(year) for year in range(FIRST, int(app.window()[1][:4]) + 1)]
    for path in paths:
        if not path.exists():
            print('Lade', path.name, flush=True)
            raw = app.fetch(app.NVD.format(path.name[:4]))
            path.write_bytes(raw)
    with ProcessPoolExecutor(4) as pool:
        years = list(pool.map(read_year, reversed(paths)))
    cves = [c for _, found in years for c in found]
    group = same_vendors(cves)

    # Die NVD schreibt alles klein. Übliche Schreibweisen wie „macOS“ stammen aus den Angaben der Hersteller.
    words, vendors = Counter(), defaultdict(lambda: dict(count=0, last='', names=Counter(), own=Counter(), products=Counter(), spelled=defaultdict(Counter), initials=defaultdict(Counter)))
    for year, pairs, own, *_ in cves:
        if own:
            words.update(sorted({w for pair in pairs for name in pair for w in re.findall(r'\w+', name)}))
        for key in sorted({group[v] for v, _ in pairs}):
            vendor = vendors[key]
            vendor['count'] += 1
            vendor['last'] = max(vendor['last'], year)
        for name in sorted({v for v, _ in pairs}):
            vendors[group[name]]['own' if own else 'names'][name] += 1
        found = set()
        for name, product in pairs:
            product = readable(product)
            initials = re.findall(r'\(([A-Z][\w-]{1,9})\)', product)
            product = analysis.product_core(product)
            if len(product) > 80 or RANGE.search(product):
                continue
            key = analysis.norm_product.__wrapped__(product)
            for prefix in sorted({norm(name), norm(without_legal(name)), group[name]}, key=len, reverse=True):
                if key.startswith(prefix + ' '):  # „VMware ESXi“ von VMware ist „ESXi“.
                    key = key[len(prefix) + 1:]
                    break
            if key not in EMPTY:
                found.add((group[name], key))
                vendors[group[name]]['spelled'][key][(product, own)] += 1
                vendors[group[name]]['initials'][key].update(norm(i) for i in initials)
        for key, product in sorted(found):
            vendors[key]['products'][product] += 1
    usual = {}
    for word, _ in sorted(words.items(), key=lambda w: (w[0] == w[0].lower(), -w[1], w[0])):
        usual.setdefault(word.lower(), word)

    def word_written(word):
        # Reine Typnummern der NVD wie „srx100“ schreiben Hersteller groß.
        return usual.get(word) or (word.upper() if re.fullmatch(r'[a-z]{1,4}\d\w*', word) else word.capitalize())

    def written(name):
        return re.sub(r'\w+', lambda m: word_written(m[0].lower()), name)

    def product_name(spellings, prefixes):
        own = Counter({n: c for (n, o), c in spellings.items() if o and n != n.lower()})
        name = own.most_common(1)[0][0] if own else written(spellings.most_common(1)[0][0][0])
        for prefix in prefixes:
            size = len(prefix.split())
            if norm(name).startswith(prefix + ' ') and norm(' '.join(name.split()[:size])) == prefix:
                return ' '.join(name.split()[size:])
        return name

    result, listed, titles = [], {}, {}
    for key, v in sorted(vendors.items(), key=lambda v: (-v[1]['count'], v[0])):
        if v['count'] < LEAST or key in EMPTY:
            continue
        weight = v['own'] or v['names']
        names = Counter()
        for name, count in weight.items():
            clean = without_legal(readable(name).replace('_', ' '))
            names[clean if name != name.lower() and v['own'] else written(clean)] += count
        names = Counter({n: c for n, c in names.items() if 1 < len(n) <= 80 and norm(n)})
        if not names:
            continue

        def reach(name):
            """Wie viele CVEs dieses Herstellers ein Watchlist-Eintrag mit diesem Namen fände."""
            return sum(c for n, c in weight.items() if analysis.vendor_hit(dict(vendor=name), n, ''))

        name = max((n for n, _ in names.most_common(12)), key=lambda n: (reach(n), n != n.lower(), names[n], n))
        prefixes = sorted({norm(n) for n in (*names, *v['names'])} | {key}, key=len, reverse=True)
        products, shown, initials = [], set(), {}
        for product, count in sorted(v['products'].items(), key=lambda p: (-p[1], p[0])):
            text = product_name(v['spelled'][product], prefixes)
            # „Networks“ von Palo Alto Networks träfe alles dieses Herstellers.
            inside = analysis.has(norm(text), norm(name)) and not norm(name).startswith(norm(text))
            if norm(text) and not inside and norm(text) not in shown and len(products) < 2 * MOST:
                shown.add(norm(text))
                products += [text, count]
                more = [i for i, _ in v['initials'][product].most_common(3) if not analysis.has(i, norm(text))]
                if more:
                    initials[text] = ' '.join(more)
        # Andere Schreibweisen bleiben auffindbar, wenn der angezeigte Name sie nicht schon enthält.
        other = Counter()
        for n, c in (v['own'] + v['names']).items():
            n = norm(without_legal(n))
            if not analysis.has(n, norm(name)) and compact(n) != compact(norm(name)):
                other[n] += c
        same = listed.get(norm(name))
        titles[key] = same[0] if same else name
        if same:  # Derselbe Name aus zwei Gruppen ist für die Auswahl ein Eintrag.
            same[1:3] = same[1] + v['count'], max(same[2], int(v['last']))
            known = {norm(p) for p in same[3][::2]}
            same[5].update({k: v for k, v in initials.items() if norm(k) not in known})
            same[3] += [x for i in range(0, len(products), 2) if norm(products[i]) not in known for x in products[i:i + 2]]
            continue
        listed[norm(name)] = [name, v['count'], int(v['last']), products, [n for n, _ in other.most_common(12)], initials]
        result.append(listed[norm(name)])
    result.sort(key=lambda r: (-r[1], r[0]))
    data = dict(stand=max(day for day, _ in years), cves=len(cves), hersteller=result)
    size = write('hersteller.json.gz', data)
    print('{} Hersteller und {} Produkte aus {} CVEs, Stand {}, {} KB'.format(len(result), sum(len(r[3]) // 2 for r in result), len(cves), data['stand'], size))
    numbers = dict(stand=data['stand'], **statistics(cves, group, titles))
    size = write('statistik.json.gz', numbers)
    print('Statistik über {} CVEs, Verlauf für {} Hersteller, {} KB'.format(sum(numbers['jahre']['alle']['levels']), len(numbers['verlauf']), size))


if __name__ == '__main__':
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])
