"""Parser für die Datenquellen. Reine Funktionen: Rohdaten hinein, einfache Python-Werte heraus.

Alle Texte stammen aus fremden Quellen. HTML wird entfernt, Adressen werden nur als https ohne
.onion übernommen. Leak-Seiten, Magnet-Links und Screenshots werden nie ausgelesen.
"""
import csv
import datetime as dt
import gzip
import hashlib
import html
import io
import json
import re
import xml.etree.ElementTree as ET
from email.utils import parsedate_to_datetime
from urllib.parse import quote, urlparse

MAX_UNPACKED = 250000000
CVE = re.compile(r'CVE-\d{4}-\d{4,}', re.I)
SEVERITY = {'critical': 'kritisch', 'kritisch': 'kritisch', 'high': 'hoch', 'hoch': 'hoch', 'important': 'hoch',
            'medium': 'mittel', 'moderate': 'mittel', 'mittel': 'mittel', 'low': 'niedrig', 'niedrig': 'niedrig'}
EMPTY = re.compile(r'^(?:n/?a|none|unknown|-)?\.?$', re.I)
NO_FIX = re.compile(r'\bno (?:\w+ )?(?:fix|patch|update|solution|workaround)|not (?:yet |currently )?(?:available|fixed|patched)|'
                    r'will not (?:be )?(?:fix|patch|release)|end[- ]of[- ](?:life|support)|unsupported|discontinued', re.I)


def text(value, limit=600):
    value = html.unescape(str(value or ''))
    value = re.sub(r'<(?:script|style)\b.*?</(?:script|style)\s*>', ' ', value, flags=re.I | re.S)
    for _ in range(2):  # Manche Feeds kodieren HTML doppelt.
        value = html.unescape(re.sub(r'</?[a-zA-Z!][^>]*>', ' ', value))
    value = ' '.join(value.split())
    return value if len(value) <= limit else value[:limit - 1].rstrip() + '…'


def _is_onion(host):
    """Auch „x.onion.“ und Tor-Gateways wie „x.onion.ws“ führen auf Leak-Seiten."""
    return 'onion' in host.rstrip('.').split('.')


def https(url):
    url = str(url or '').strip()
    try:
        parsed = urlparse(url)
        host, _ = parsed.hostname or '', parsed.port
    except ValueError:
        return ''
    if parsed.scheme != 'https' or not re.fullmatch(r'[a-z0-9_.-]+', host) or _is_onion(host) or re.search(r'[\s<>"]', url):
        return ''
    return url


def gunzip(raw):
    """Entpacken mit Obergrenze, damit eine manipulierte Datei nicht den Speicher füllt."""
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:
        data = stream.read(MAX_UNPACKED + 1)
    if len(data) > MAX_UNPACKED:
        raise ValueError('Entpackte Datei ist zu groß')
    return data


def cves(*values):
    return sorted({m.upper() for v in values for m in CVE.findall(str(v or ''))})


def iso(value):
    """Zeitangaben der Quellen auf UTC im Format JJJJ-MM-TTTHH:MM:SSZ bringen."""
    value = str(value).strip()
    parsed = None
    if re.match(r'\d{4}-\d\d-\d\d', value):
        clean = re.sub(r'(\.\d{1,6})\d*', lambda m: m[1].ljust(7, '0'), value.replace('Z', '+00:00').replace(' ', 'T', 1))
        parsed = dt.datetime.fromisoformat(clean)
    else:
        parsed = parsedate_to_datetime(re.sub(r'\bCES?T$', lambda m: '+0100' if m[0] == 'CET' else '+0200', value))
    if parsed is None:
        raise ValueError('Unlesbares Datum: ' + value[:40])
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    return parsed.astimezone(dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def rss(raw):
    raw = raw.encode() if isinstance(raw, str) else raw
    if b'\0' in raw or re.search(rb'<!(?:DOCTYPE|ENTITY)', raw, re.I):
        raise ValueError('RSS-Feed mit nicht erlaubter Dokumentdefinition')
    items = ET.fromstring(raw).findall('./channel/item')
    if not items:
        raise ValueError('Keine RSS-Einträge')
    return items


# --- CVE-Datensätze -------------------------------------------------------

def _versions(entry):
    """Versionsangaben kompakt als [Version, kleiner als, kleiner gleich, Status]. Git-Commits sind nicht vergleichbar."""
    rows, complete = [], True
    for v in entry.get('versions') or []:
        if v.get('versionType') == 'git':
            complete = False
            continue
        start, state = str(v.get('version', ''))[:80], v.get('status', 'affected')
        # Statuswechsel innerhalb eines Bereichs in einzelne Abschnitte zerlegen.
        for change in v.get('changes') or []:
            at = str(change.get('at', ''))[:80]
            rows.append([start, at, '', state])
            start, state = at, change.get('status', 'unknown')
        rows.append([start, str(v.get('lessThan') or '')[:80], str(v.get('lessThanOrEqual') or '')[:80], state])
    if len(rows) > 80:
        rows, complete = rows[:80], False
    return rows, complete


def affected(entries):
    """Einträge aus CVE List V5 oder dem NVD-Feld „affected“ vereinheitlichen."""
    result, only_git = [], []
    for e in entries or []:
        vendor, product = text(e.get('vendor'), 100), text(e.get('product'), 160)
        if not product or product.lower() in ('n/a', 'unknown', 'unspecified'):
            continue
        if vendor.lower() in ('n/a', 'unknown', 'unspecified', '[unknown]'):
            vendor = ''
        rows, complete = _versions(e)
        entry = (vendor, product, json.dumps({'default': e.get('defaultStatus', 'unknown'), 'ranges': rows, 'complete': complete}, ensure_ascii=False))
        (only_git if not rows and not complete else result).append(entry)
    # Der Linux-Kernel führt jedes Produkt doppelt, einmal nur mit Commits. Diese Zeile trägt nichts bei.
    named = {r[:2] for r in result}
    return result + [e for e in only_git if e[:2] not in named]


def cpe(configurations):
    """NVD-CPE-Bereiche in dieselbe Form bringen. Nur als verwundbar markierte Produkte zählen."""
    grouped = {}
    for config in configurations or []:
        for node in config.get('nodes', []):
            for match in node.get('cpeMatch', []):
                if not match.get('vulnerable'):
                    continue
                parts = re.split(r'(?<!\\):', match['criteria'])
                vendor, product, version = (re.sub(r'\\(.)', r'\1', p) for p in parts[3:6])
                low, after = match.get('versionStartIncluding') or '', match.get('versionStartExcluding') or ''
                under, upto = match.get('versionEndExcluding', ''), match.get('versionEndIncluding', '')
                key = (vendor.replace('_', ' ').title(), product.replace('_', ' '))
                if after:
                    end = ', < ' + under if under else ', <= ' + upto if upto else ''
                    row = ['> ' + after + end, '', '', 'affected']
                elif under or upto:
                    row = [low or '0', under, upto, 'affected']
                elif low:
                    row = [low, '', '*', 'affected']
                else:
                    row = ['*' if version in '*-' else version, '', '', 'affected']
                grouped.setdefault(key, []).append(row)
    return [(v, p, json.dumps({'default': 'unknown', 'ranges': rows[:80], 'complete': False}))
            for (v, p), rows in grouped.items()]


def nvd_details(c):
    """Zusatzangaben eines NVD-Datensatzes: Produkte, Maßnahmen und Hinweise auf Ausnutzung."""
    products = affected([d for s in c.get('affected', []) for d in s.get('affectedData', [])])
    products = products or cpe(c.get('configurations'))
    actions, flags = [], []
    for ref in c.get('references', []):
        url, tags = https(ref.get('url')), ref.get('tags', [])
        if not url:
            continue
        if 'Patch' in tags:
            actions.append(('update', 'Patch-Verweis der NVD', url))
        elif 'Mitigation' in tags:
            actions.append(('workaround', 'Übergangsmaßnahme laut NVD-Verweis', url))
        elif 'Vendor Advisory' in tags:
            actions.append(('advisory', 'Herstellerhinweis', url))
    for s in c.get('metrics', {}).get('ssvcV203', []):
        if any(o.get('exploitation') == 'active' for o in s.get('ssvcData', {}).get('options', [])):
            flags.append(('exploited', 'CISA stuft die Ausnutzung als aktiv ein (SSVC)',
                          'https://nvd.nist.gov/vuln/detail/' + c['id']))
    return products, actions[:12], flags


def cna_details(key, a):
    """Zusatzangaben aus dem CNA-Teil eines CVE-List-Datensatzes."""
    record = 'https://www.cve.org/CVERecord?id=' + key
    actions, flags = [], []
    english = lambda field: [text(x.get('value'), 400) for x in a.get(field) or [] if str(x.get('lang', 'en')).startswith('en')]
    for value in english('solutions'):
        if not EMPTY.match(value):
            actions.append(('note' if NO_FIX.search(value) else 'update', value, record))
    for value in english('workarounds'):
        if not EMPTY.match(value) and not NO_FIX.search(value):
            actions.append(('workaround', value, record))
    for ref in a.get('references', []):
        url, tags = https(ref.get('url')), ref.get('tags', [])
        if url and 'patch' in tags:
            actions.append(('update', 'Patch-Verweis im CVE-Datensatz', url))
        elif url and 'vendor-advisory' in tags:
            actions.append(('advisory', 'Herstellerhinweis', url))
    if 'x_known-exploited-vulnerability' in (a.get('tags') or []) or any(
            re.search(r'exploited in the wild|actively exploited', v, re.I) and not re.search(r'\bnot\b|\bno\b', v, re.I)
            for v in english('exploits')):
        flags.append(('exploited', 'Hersteller meldet Ausnutzung im CVE-Datensatz', record))
    return affected(a.get('affected')), actions[:12], flags


def epss(raw, wanted):
    """EPSS-Tagesdatei lesen und nur die gewünschten CVEs behalten."""
    lines = io.StringIO(gunzip(raw).decode())
    head = lines.readline()
    found = re.search(r'model_version:([^,]+),score_date:(\d{4}-\d\d-\d\d)', head)
    if not found:
        raise ValueError('EPSS-Datei ohne Bewertungsdatum')
    reader = csv.DictReader(lines)
    if reader.fieldnames != ['cve', 'epss', 'percentile']:
        raise ValueError('Unerwarteter Aufbau der EPSS-Datei')
    rows, total = [], 0
    for r in reader:
        total += 1
        if r['cve'] in wanted:
            score, percentile = float(r['epss']), float(r['percentile'])
            if not (0 <= score <= 1 and 0 <= percentile <= 1):
                raise ValueError('Ungültiger EPSS-Wert')
            rows.append((r['cve'], score, percentile))
    if total < 1000:
        raise ValueError('Unvollständige EPSS-Datei')
    return found[2], found[1], rows


# --- Sicherheitshinweise --------------------------------------------------

def advisory(key, source, title, url, published, updated, severity, ids, summary='', actions=()):
    return dict(id=key, source=source, title=text(title, 300), url=url, published=published, updated=updated,
                severity=SEVERITY.get(str(severity).lower(), ''), cves=ids, summary=text(summary, 600), actions=list(actions))


def bsi(raw):
    result = []
    for item in rss(raw):
        title, link = item.findtext('title', '').strip(), https(item.findtext('link'))
        key = re.search(r'WID-SEC-\d{4}-\d+', link)
        if not key:
            continue
        when = iso(item.findtext('pubDate'))
        clean = re.sub(r'^(?:\[[^\]]*\]\s*)+', '', title)
        entry = advisory(key[0], 'BSI / CERT-Bund', clean, link, when, when, item.findtext('category', ''),
                         cves(title), item.findtext('description', ''))
        entry['unpatched'] = '[UNGEPATCHT]' in title
        result.append(entry)
    return result


def bsi_csaf_url(key):
    year, number = key.split('-')[2:]
    return 'https://wid.cert-bund.de/.well-known/csaf/white/{0}/wid-sec-w-{0}-{1}.json'.format(year, number)


def csaf(raw):
    """CVE-Liste und Herstellermaßnahmen aus einem CSAF-Dokument lesen."""
    vulnerabilities = json.loads(raw).get('vulnerabilities', [])
    ids = sorted({v['cve'].upper() for v in vulnerabilities if CVE.fullmatch(v.get('cve') or '')})
    fixes = []
    for v in vulnerabilities:
        for r in v.get('remediations', []):
            detail = text(r.get('details'), 400)
            if CVE.fullmatch(v.get('cve') or '') and detail and r.get('category') in ('vendor_fix', 'mitigation', 'workaround'):
                kind = 'update' if r['category'] == 'vendor_fix' else 'workaround'
                fixes.append((v['cve'].upper(), 'note' if NO_FIX.search(detail) else kind, detail, https(r.get('url'))))
    return ids, fixes


def cert_eu(raw):
    result = []
    for item in rss(raw):
        title, link = item.findtext('title', '').strip(), https(item.findtext('link'))
        key = re.match(r'\d{4}-\d+', title)
        if not key or not link:
            continue
        when = iso(item.findtext('pubDate'))
        level = 'kritisch' if re.search('critical', title, re.I) else 'hoch' if re.search('high', title, re.I) else ''
        summary = item.findtext('description', '')
        result.append(advisory('CERT-EU ' + key[0], 'CERT-EU', title.split(':', 1)[-1], link, when, when, level,
                               cves(title, summary), summary))
    return result


def cert_at(raw):
    result = []
    for item in rss(raw):
        title, link = item.findtext('title', '').strip(), https(item.findtext('link'))
        month = re.search(r'/warnungen/(\d{4})/(\d+)/', link)
        if not month:
            continue
        when, summary = iso(item.findtext('pubDate')), item.findtext('description', '')
        # Der Feed enthält keine Kennung. Sie entsteht aus der Adresse, die bei Aktualisierungen gleich bleibt.
        key = 'CERT.at {}-{:0>2}-{}'.format(month[1], month[2], hashlib.sha256(link.encode()).hexdigest()[:6])
        result.append(advisory(key, 'CERT.at', title, link, when, when, 'kritisch' if re.search('kritisch', title, re.I) else '',
                               cves(title, summary), summary))
    if not result:
        raise ValueError('Leere Antwort von CERT.at')
    return result


def cert_at_daily(raw):
    """Neuester Tagesbericht mit den ersten Überschriften."""
    for item in rss(raw):
        link = https(item.findtext('link'))
        if link:
            heads = [text(t, 140) for t in re.findall(r'<h3[^>]*>(.*?)</h3>', item.findtext('description', ''), re.S | re.I)]
            return dict(day=iso(item.findtext('pubDate'))[:10], url=link, titles=[t for t in heads if t][:3])
    return None


def breaches(raw):
    """Öffentlicher Katalog von Have I Been Pwned. Er nennt betroffene Dienste, keine Personen."""
    result = []
    for b in json.loads(raw):
        if not re.fullmatch(r'[\w.-]+', b['Name']):
            continue
        kind = next((label for field, label in (('IsStealerLog', 'Daten aus Schadsoftware'), ('IsMalware', 'Daten aus Schadsoftware'),
                                                ('IsSpamList', 'Spam-Verteiler')) if b.get(field)), '')
        status = 'erfunden' if b.get('IsFabricated') else 'bestätigt' if b.get('IsVerified') else 'nicht bestätigt'
        result.append(dict(id=b['Name'], title=text(b.get('Title') or b['Name'], 160), domain=text(b.get('Domain'), 100), happened=str(b['BreachDate'])[:10],
                           added=iso(b['AddedDate']), accounts=int(b['PwnCount']), data=[text(d, 80) for d in b.get('DataClasses') or []][:30],
                           status=status, kind=kind, summary=text(b.get('Description'), 600), url='https://haveibeenpwned.com/Breach/'+b['Name']))
    if len(result) < 100:
        raise ValueError('Unvollständiger Katalog von Have I Been Pwned')
    return result


def cisco(raw):
    result = []
    for item in rss(raw):
        link = https(item.findtext('guid') or item.findtext('link'))
        body = html.unescape(item.findtext('description', ''))
        if not link:
            continue
        rating = re.search(r'Security Impact Rating:\s*(\w+)', body)
        ids = re.search(r'<br\s*/?>\s*CVE:\s*([\w,\- ]+)', body)
        when = iso(item.findtext('pubDate').strip())
        summary = re.split(r'<br\s*/?>\s*Security Impact Rating', body)[0]
        result.append(advisory(link.split('?')[0].rsplit('/', 1)[-1], 'Cisco', item.findtext('title', ''), link.split('?')[0],
                               when, when, rating[1] if rating else '', cves(ids[1]) if ids else [], summary))
    return result


def fortinet(raw):
    result = []
    for item in rss(raw):
        link, body = https(item.findtext('link')), item.findtext('description', '')
        key = re.search(r'FG-IR-\d{2}-\d+', link)
        if not key:
            continue
        score = re.search(r'CVSSv3 Score:\s*</strong>\s*([\d.]+)', body)
        revised = re.search(r'Revised on (\d{4}-\d\d-\d\d)', body)
        published = iso(item.findtext('pubDate'))
        value = float(score[1]) if score else 0
        level = 'kritisch' if value >= 9 else 'hoch' if value >= 7 else 'mittel' if value >= 4 else 'niedrig' if value else ''
        plain = re.sub(r'^\s*CVSSv3 Score:\s*[\d.]+', '', text(body, 5000))
        # Der Feed verliert Zeilenumbrüche. Aneinandergehängte IP-Adressen wären irreführend.
        plain = re.split(r'with the following indicators|Revised on', plain)[0]
        entry = advisory(key[0], 'Fortinet', item.findtext('title', ''), link, published,
                         iso(revised[1]) if revised else published, level, cves(item.findtext('title'), plain), plain)
        entry['csaf'] = https(item.findtext('{https://fortiguard.fortinet.com/rss/ns/csaf}link'))
        entry['exploited'] = bool(re.search(r'(?:under|been) active(?:ly)? exploit|exploited in the wild', plain, re.I))
        result.append(entry)
    return result


def github(raw):
    result = []
    for a in json.loads(raw):
        if a.get('withdrawn_at'):
            continue
        ids = cves(a.get('cve_id'))
        packages, fixes = [], []
        for v in a.get('vulnerabilities') or []:
            name = '{} ({})'.format(v['package']['name'], v['package']['ecosystem'])
            fixed = v.get('first_patched_version')
            packages.append('{} {}'.format(name, v.get('vulnerable_version_range') or ''))
            if fixed:
                fixes += [(i, 'update', '{}: korrigiert ab {}'.format(name, fixed), https(a['html_url'])) for i in ids]
        result.append(advisory(a['ghsa_id'], 'GitHub Advisories', a['summary'], https(a['html_url']), iso(a['published_at']),
                               iso(a['updated_at']), a.get('severity'), ids, 'Betroffen: ' + '; '.join(packages[:8]) if packages else '',
                               fixes))
    return result


def msrc_index(raw):
    """Monatsdokumente nach Erstveröffentlichung, neueste zuerst. Kennungen wie „Dec-2026“ sind Sonderausgaben."""
    rows = [(d['InitialReleaseDate'][:10], d['CurrentReleaseDate'], d['ID']) for d in json.loads(raw)['value']
            if re.fullmatch(r'\d{4}-[A-Z][a-z]{2}', d['ID'])]
    return sorted(rows, reverse=True)


def msrc(raw):
    """Eigene CVEs von Microsoft mit Updates und Ausnutzungshinweisen. Linux- und Chromium-Einträge bleiben außen vor."""
    doc = json.loads(raw)
    names = {p['ProductID']: text(p['Value'], 120) for p in doc.get('ProductTree', {}).get('FullProductName', [])}
    result = []
    for v in doc.get('Vulnerability', []):
        key = v.get('CVE') or ''
        if not CVE.fullmatch(key) or not any(n.get('Type') == 8 and n.get('Value') == 'Microsoft' for n in v.get('Notes', [])):
            continue
        guide = 'https://msrc.microsoft.com/update-guide/vulnerability/' + key
        fixes, flags = {}, []
        for r in v.get('Remediations', []):
            label = str(r.get('Description', {}).get('Value') or '').strip()
            if r.get('Type') != 2 or not label:
                continue
            label = 'KB' + label if label.isdigit() else label
            entry = fixes.setdefault(label, [https(r.get('URL')) or guide, set(), set()])
            entry[1].update(names.get(p, '') for p in r.get('ProductID') or [])
            build = str(r.get('FixedBuild') or '')
            if re.match(r'\d', build):
                entry[2].add(build)
        actions = []
        for label, (url, products, builds) in list(fixes.items())[:12]:
            products = sorted(filter(None, products))
            value = label + (': ' + ', '.join(products[:3]) if products else '')
            value += ' und {} weitere'.format(len(products) - 3) if len(products) > 3 else ''
            value += ' (Build {})'.format(', '.join(sorted(builds)[:2])) if builds else ''
            actions.append(('update', value, url))
        for t in v.get('Threats', []):
            value = str(t.get('Description', {}).get('Value') or '')
            if t.get('Type') == 1 and 'Exploited:Yes' in value:
                flags.append(('zeroday', 'Microsoft meldet Ausnutzung bereits bei Veröffentlichung', guide))
            if t.get('Type') == 1 and 'Publicly Disclosed:Yes' in value:
                flags.append(('disclosed', 'Laut Microsoft vor dem Update öffentlich bekannt', guide))
        revisions = [r['Date'] for r in v.get('RevisionHistory', []) if r.get('Date')]
        result.append(dict(id=key, title=text((v.get('Title') or {}).get('Value'), 200), actions=actions, flags=flags,
                           revised=max(revisions) if revisions else ''))
    if not result:
        raise ValueError('Microsoft-Dokument ohne auswertbare Einträge')
    return result


# --- Ransomware -----------------------------------------------------------

SECTORS = {'Healthcare': 'Gesundheitswesen', 'Manufacturing': 'Industrie', 'Government & Defense': 'Behörden',
           'Financial Services': 'Finanzwesen', 'Energy & Utilities': 'Energie', 'Education': 'Bildung',
           'Retail & E-Commerce': 'Handel', 'Technology': 'IT und Telekommunikation', 'Transportation': 'Verkehr und Logistik',
           'Professional Services': 'Dienstleistungen', 'Hospitality': 'Gastgewerbe',
           'Agriculture and Food Production': 'Landwirtschaft und Lebensmittel', 'Other': 'Sonstige'}
ISO2 = dict(p.split(':') for p in (
    'AF:AFG AO:AGO AL:ALB AE:ARE AR:ARG AM:ARM AQ:ATA TF:ATF AU:AUS AT:AUT AZ:AZE BI:BDI BE:BEL BJ:BEN BF:BFA BD:BGD BG:BGR '
    'BS:BHS BA:BIH BY:BLR BZ:BLZ BO:BOL BR:BRA BN:BRN BT:BTN BW:BWA CF:CAF CA:CAN CH:CHE CL:CHL CN:CHN CI:CIV CM:CMR CD:COD '
    'CG:COG CO:COL CR:CRI CU:CUB CY:CYP CZ:CZE DE:DEU DJ:DJI DK:DNK DO:DOM DZ:DZA EC:ECU EG:EGY ER:ERI ES:ESP EE:EST ET:ETH '
    'FI:FIN FJ:FJI FK:FLK FR:FRA GA:GAB GB:GBR UK:GBR GE:GEO GH:GHA GN:GIN GM:GMB GW:GNB GQ:GNQ GR:GRC GL:GRL GT:GTM GY:GUY '
    'HN:HND HR:HRV HT:HTI HU:HUN ID:IDN IN:IND IE:IRL IR:IRN IQ:IRQ IS:ISL IL:ISR IT:ITA JM:JAM JO:JOR JP:JPN KZ:KAZ KE:KEN '
    'KG:KGZ KH:KHM KR:KOR KW:KWT LA:LAO LB:LBN LR:LBR LY:LBY LK:LKA LS:LSO LT:LTU LU:LUX LV:LVA MA:MAR MD:MDA MG:MDG MX:MEX '
    'MK:MKD ML:MLI MM:MMR ME:MNE MN:MNG MZ:MOZ MR:MRT MW:MWI MY:MYS NA:NAM NC:NCL NE:NER NG:NGA NI:NIC NL:NLD NO:NOR NP:NPL '
    'NZ:NZL OM:OMN PK:PAK PA:PAN PE:PER PH:PHL PG:PNG PL:POL PR:PRI KP:PRK PT:PRT PY:PRY QA:QAT RO:ROU RU:RUS RW:RWA EH:SAH '
    'SA:SAU SD:SDN SS:SDS SN:SEN SB:SLB SL:SLE SV:SLV SO:SOM RS:SRB SR:SUR SK:SVK SI:SVN SE:SWE SZ:SWZ SY:SYR TD:TCD TG:TGO '
    'TH:THA TJ:TJK TM:TKM TL:TLS TT:TTO TN:TUN TR:TUR TW:TWN TZ:TZA UG:UGA UA:UKR UY:URY US:USA UZ:UZB VE:VEN VN:VNM VU:VUT '
    'YE:YEM ZA:ZAF ZM:ZMB ZW:ZWE PS:PSX XK:KOS SG:SGP').split())


def domain(value):
    host = re.sub(r'^(?:https?://)?(?:www\d?\.)?', '', str(value or '').strip().lower()).split('/')[0].split(':')[0]
    return host if re.fullmatch(r'(?:[a-z0-9-]+\.)+[a-z]{2,}', host) and not _is_onion(host) else ''


def ransomware_live(raw):
    data = json.loads(raw)
    if not isinstance(data, list):
        raise ValueError('Unerwartete Antwort von ransomware.live')
    result = []
    for r in data:
        url, victim = https(r.get('url')), text(r.get('victim'), 160)
        if not url or not victim or urlparse(url).hostname != 'www.ransomware.live':
            continue
        press = r.get('press') if isinstance(r.get('press'), dict) else {}
        code = (r.get('country') or '').upper()
        result.append(dict(id=url, source='ransomware.live', victim=victim, domain=domain(r.get('domain')) or domain(victim),
                           grp=text(r.get('group'), 60).lower(), sector=SECTORS.get(r.get('activity'), 'Unbekannt'),
                           country=ISO2.get(code, code if len(code) == 2 else ''), discovered=iso(r['discovered']), url=url,
                           period=str(r.get('attackdate') or '')[:7],
                           press=https(press.get('source'))))
    return result


def ransomlook(raw):
    result = []
    for r in json.loads(raw):
        victim, group = text(r.get('post_title'), 160), text(r.get('group_name'), 60).lower()
        if not victim or not group or r.get('private'):
            continue
        site = re.search(r'Website:\s*(\S+)', str(r.get('description') or ''))
        result.append(dict(id='ransomlook:{}:{}'.format(group, victim.lower()), source='RansomLook', victim=victim,
                           domain=domain(site[1] if site else '') or domain(victim), grp=group, sector='Unbekannt', country='',
                           discovered=iso(r['discovered']), url='https://www.ransomlook.io/group/' + quote(group, safe=''), press='', period=''))
    if not result:
        raise ValueError('Leere Antwort von RansomLook')
    return result
