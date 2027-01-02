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


def whole(value):
    """Halbe Zeichen entfernen, etwa aus einem mitten im Emoji gekürzten Text. Sie ließen sich nicht speichern."""
    return re.sub('[\ud800-\udfff]', '', str(value or ''))


def text(value, limit=600):
    value = whole(html.unescape(str(value or '')))
    # Gesucht wird nur bis zum letzten schließenden Zeichen. So bleibt der Aufwand auch bei kaputten Texten klein.
    end = max((m.end() for m in re.finditer(r'</(?:script|style)\s*>', value, re.I)), default=0)
    value = re.sub(r'<(?:script|style)\b.*?</(?:script|style)\s*>', ' ', value[:end], flags=re.I | re.S) + value[end:]
    for _ in range(2):  # Manche Feeds kodieren HTML doppelt.
        end = value.rfind('>') + 1
        value = html.unescape(re.sub(r'</?[a-zA-Z!][^>]*>', ' ', value[:end]) + value[end:])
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
    if parsed.scheme != 'https' or not re.fullmatch(r'[a-z0-9_.-]+', host) or _is_onion(host) or re.search('[\\s<>"\ud800-\udfff]', url):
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


class Entries(list):
    """Gelesene Einträge, in bad die Fehler der übersprungenen."""


def each(items, read, old=False):
    """Einträge einzeln lesen, damit ein unlesbarer nicht die ganze Quelle aufhält. None steht für einen Eintrag, der hier nicht zählt.

    Ab der Hälfte ist es ein Fehler, dann hat sich wohl das Format geändert. Übergangenes zählt dabei nicht mit, sonst fiele das nicht auf.
    Mit old zählt es: In der CVE List sind es Datensätze, die gelesen wurden und nur zu alt sind.
    """
    found, bad, fine = Entries(), [], 0
    for item in items:
        try:
            entry = read(item)
        except Exception as exc:
            bad.append(exc)
        else:
            if entry is not None:
                found.append(entry)
            fine += old or entry is not None
    if bad and len(bad) >= fine:
        raise ValueError('Zu viele Einträge nicht lesbar: {} von {}'.format(len(bad), len(bad)+fine)) from bad[0]
    found.bad = bad
    return found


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
        entry = (vendor, product, whole(json.dumps({'default': e.get('defaultStatus', 'unknown'), 'ranges': rows, 'complete': complete}, ensure_ascii=False)))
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
                parts = re.split(r'(?<!\\):', whole(match['criteria']))
                vendor, product, version, update = (re.sub(r'\\(.)', r'\1', p) for p in parts[3:7])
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
                    # „16.0:beta1“ meint nur die Beta. Mit dem Zusatz gilt die fertige 16.0 nicht als bestätigt betroffen.
                    row = [('*' if version in '*-' else version) + ('' if update in '*-' else ' ' + update.replace('_', ' ')), '', '', 'affected']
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
    def read(item):
        title, link = item.findtext('title', '').strip(), https(item.findtext('link'))
        key = re.search(r'WID-SEC-\d{4}-\d+', link)
        if not key:
            return None
        when = iso(item.findtext('pubDate'))
        clean = re.sub(r'^(?:\[[^\]]*\]\s*)+', '', title)
        entry = advisory(key[0], 'BSI / CERT-Bund', clean, link, when, when, item.findtext('category', ''),
                         cves(title), item.findtext('description', ''))
        entry['unpatched'] = '[UNGEPATCHT]' in title
        return entry
    return each(rss(raw), read)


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
    def read(item):
        title, link = item.findtext('title', '').strip(), https(item.findtext('link'))
        key = re.match(r'\d{4}-\d+', title)
        if not key or not link.startswith('https://cert.europa.eu/'):
            return None
        when = iso(item.findtext('pubDate'))
        level = 'kritisch' if re.search('critical', title, re.I) else 'hoch' if re.search('high', title, re.I) else ''
        summary = item.findtext('description', '')
        return advisory('CERT-EU ' + key[0], 'CERT-EU', title.split(':', 1)[-1], link, when, when, level,
                        cves(title, summary), summary)
    return each(rss(raw), read)


def cert_at(raw):
    def read(item):
        title, link = item.findtext('title', '').strip(), https(item.findtext('link'))
        month = re.search(r'/warnungen/(\d{4})/(\d+)/', link)
        if not month:
            return None
        when, summary = iso(item.findtext('pubDate')), item.findtext('description', '')
        # Der Feed enthält keine Kennung. Sie entsteht aus der Adresse, die bei Aktualisierungen gleich bleibt.
        key = 'CERT.at {}-{:0>2}-{}'.format(month[1], month[2], hashlib.sha256(link.encode()).hexdigest()[:6])
        return advisory(key, 'CERT.at', title, link, when, when, 'kritisch' if re.search('kritisch', title, re.I) else '',
                        cves(title, summary), summary)
    result = each(rss(raw), read)
    if not result:
        raise ValueError('Leere Antwort von CERT.at')
    return result


# --- Empfehlungen von NIST und BSI ----------------------------------------
# Für beide gibt es keinen Feed mit diesen Meldungen. Gelesen werden nur Überschrift, Tag und Adresse aus den Übersichtsseiten.

ENGLISH_MONTHS = ('January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December')


def listing(raw, start, read):
    """Eine Übersichtsseite in ihre Einträge zerlegen. Ohne einen einzigen lesbaren hat sich wohl der Aufbau geändert."""
    page = raw.decode('utf-8', 'replace') if isinstance(raw, bytes) else raw
    found = each([part[:5000] for part in page.split(start)[1:]], read)
    if not found:
        raise ValueError('Keine Meldungen auf der Übersichtsseite gefunden')
    return found


def nist_news(raw):
    def read(part):
        head = re.search(r'<a\s[^>]*href="(/News/\d{4}/[\w.-]+)"[^>]*>([^<]+)</a>', part)
        when = re.search(r'id="news-date-\d+"[^>]*>\s*([A-Z][a-z]+) (\d{1,2}), (\d{4})\s*<', part)
        if not head or not when:
            raise ValueError('Meldung ohne Überschrift oder Datum')
        day = dt.date(int(when[3]), ENGLISH_MONTHS.index(when[1])+1, int(when[2])).isoformat()
        return dict(url='https://csrc.nist.gov'+head[1], title=text(head[2], 300), day=day)
    return listing(raw, '<div class="news-list-item"', read)


def bsi_news(raw):
    def read(part):
        when = re.search(r'<td[^>]*>\s*(\d\d)\.(\d\d)\.(\d{4})\s*</td>', part)
        if not when:
            return None  # Kopfzeile oder eine andere Tabelle
        head = re.search(r'<a\s[^>]*href="([^"]+)"[^>]*>([^<]+)</a>', part)
        url = https(html.unescape(head[1])) if head else ''
        if not url.startswith('https://www.bsi.bund.de/'):
            raise ValueError('Meldung ohne Adresse beim BSI')
        return dict(url=url, title=text(head[2], 300), day=dt.date(int(when[3]), int(when[2]), int(when[1])).isoformat())
    return listing(raw, '<tr', read)


# --- Weitere Behörden und Hersteller --------------------------------------

EXPLOITED = re.compile(r"actively exploited|under active exploitation|exploited in the wild|activement exploit|exploitation active", re.I)


def exploited(ids, *values):
    """CVEs, zu denen ein Satz ausdrücklich aktive Ausnutzung meldet. Nennt der Satz keine, zählt er nur bei einem Hinweis mit einer einzigen CVE.

    CERT-FR führt bestätigte Fälle auch als Tabellenzeile „Exploitation | Datum | Beleg“.
    """
    found = set()
    # Umbrochene Sätze gehören zusammen, Tabellenzeilen und Absätze nicht.
    lines = [text(line, 20000) for v in values for line in re.sub(r'\r?\n(?!\s*(?:[|*#-]|\n))', ' ', str(v or '')[:200000]).splitlines()]
    for sentence in (s for line in lines for s in re.split(r'(?<=[.!?])\s', line)):
        negated = re.search(r"\b(?:not|no|pas|aucune)\b(?:(?!\b(?:and|but|et|mais)\b)[^.]){0,40}exploit", sentence, re.I)
        if EXPLOITED.search(sentence) and not negated or re.match(r'\|?\s*Exploitation\s*\|[^|]*\b\d{4}\b', sentence):
            found |= set(cves(sentence)) & set(ids) or (set(ids) if len(ids) == 1 else set())
    return sorted(found)


def aws(raw):
    """Nur Titel, Nummern und Link. Die Nutzungsbedingungen von AWS erlauben keine Übernahme der Texte."""
    def read(item):
        title = item.findtext('title', '').strip()
        key = re.search(r'/security-bulletins/(?:rss/)?(\d{4}-\d+)-aws', item.findtext('link', ''))
        if key:
            # Die Adresse entsteht aus der Nummer, damit ein veränderter Feed nicht auf fremde Seiten führt.
            when = iso(item.findtext('pubDate'))
            return advisory('AWS-' + key[1], 'AWS', title, 'https://aws.amazon.com/security/security-bulletins/{}-aws/'.format(key[1]), when, when, '',
                            # Der Text nennt mitunter fremde CVEs zur Abgrenzung.
                            cves(title) or cves(item.findtext('description')))
    return each(rss(raw), read)


def nhs(raw):
    def read(item):
        title, link = item.findtext('title', '').strip(), https(item.findtext('link'))
        key = re.match(r'(CC-\d+)\s*[-–]\s*', title)
        if not key or not link.startswith('https://digital.nhs.uk/'):
            return None
        when, body = iso(item.findtext('pubDate')), item.findtext('description', '')
        # Der Feed nennt die Zusammenfassung zweimal, davor die Stufe und danach das Datum.
        parts = [text(p) for p in re.split(r'</?p>', body[:20000])]
        # pubDate bleibt bei Änderungen stehen, der Tag der Änderung steht nur im Text.
        changed = re.search(r'Updated:\s*(\d{1,2}) ([A-Z][a-z]{2})[a-z]* (\d{4})', ' '.join(parts))
        months = 'JanFebMarAprMayJunJulAugSepOctNovDec'
        day = '{}-{:02d}-{:0>2}T00:00:00Z'.format(changed[3], months.index(changed[2])//3+1, changed[1]) if changed and changed[2] in months else ''
        parts = [p for p in dict.fromkeys(parts) if p and not re.match(r'(?:Severity|Updated):', p)]
        entry = advisory(key[1], 'NHS England', title[key.end():], link, when, max(when, day), item.findtext('category', ''), cves(title, *parts), ' '.join(parts))
        # In Überschriften steht oft nur „Exploited Vulnerability“, das ist dort eine Feststellung.
        entry['exploited'] = entry['cves'] if len(entry['cves']) == 1 and re.search(r'\bexploited (?:[\w-]+ )?vulnerabilit', title, re.I) else exploited(entry['cves'], title, *parts)
        return entry
    return each(rss(raw), read)


# Die Überschriften von CERT-FR folgen festen Mustern. Was nicht passt, bleibt französisch.
FR_RISKS = {'Exécution de code arbitraire à distance': 'Ausführen von Schadcode aus der Ferne', 'Exécution de code arbitraire': 'Ausführen von Schadcode', 'Contournement de la politique de sécurité': 'Umgehen von Schutzmaßnahmen',
            'Atteinte à la confidentialité des données': 'Einsicht in vertrauliche Daten', "Atteinte à l'intégrité des données": 'Verändern von Daten', 'Élévation de privilèges': 'Erlangen höherer Rechte',
            'Déni de service à distance': 'Ausfall aus der Ferne', 'Déni de service': 'Ausfall', 'Injection de code indirecte à distance (XSS)': 'Einschleusen von Skripten (XSS)', 'Injection SQL (SQLi)': 'Einschleusen von Datenbankbefehlen (SQLi)',
            'Falsification de requêtes côté serveur (SSRF)': 'Gefälschte Anfragen des Servers (SSRF)', 'Injection de requêtes illégitimes par rebond (CSRF)': 'Untergeschobene Anfragen (CSRF)'}


def french_title(title):
    title = re.sub(r'^(?:\[[^\]]*\]\s*)+|\s*\(\d{1,2}(?:er)? [^\W\d]+ \d{4}\)$', '', ' '.join(str(title or '').split()))
    found = re.fullmatch(r'(Multiples vulnérabilités|Vulnérabilité) dans (.+)', title)
    if not found:
        return title
    what, where = ('Mehrere Schwachstellen' if found[1].startswith('M') else 'Schwachstelle'), found[2]
    kernel, products = re.match(r"le noyau Linux(?: (?:de |d['’])(?=\w))?", where), re.match(r'les produits ', where)
    if kernel:
        rest = where[kernel.end():].strip()
        place = 'im Linux-Kernel' + (' von ' if kernel[0] != 'le noyau Linux' else ' ') * bool(rest) + rest
    elif products:
        place = 'in Produkten von ' + where[products.end():]
    elif re.match(r"(?:le|la|les|un|une|des|certains|plusieurs) |l['’]", where):
        return title
    else:
        place = 'in ' + where
    return what + ' ' + re.sub(r' et ', ' und ', place)


def cert_fr(raw):
    def read(item):
        key = re.search(r'CERTFR-\d{4}-(AVI|ALE)-\d+', item.findtext('link', ''))
        if key:
            when, title = iso(item.findtext('pubDate')), item.findtext('title', '')
            link = 'https://www.cert.cyber.gouv.fr/{}/{}/'.format('alerte' if key[1] == 'ALE' else 'avis', key[0])
            # Eine „Alerte“ warnt vor unmittelbarer Gefahr. Gewöhnliche Hinweise tragen keine Stufe.
            return advisory(key[0], 'CERT-FR', french_title(title), link, when, when, 'kritisch' if key[1] == 'ALE' else '', cves(title, item.findtext('description')), item.findtext('description', ''))
    return each(rss(raw), read)


def cert_fr_detail(entry, raw):
    """CVEs, betroffene Produkte und Folgen aus dem Einzeldokument."""
    data = json.loads(raw)
    entry['cves'] = sorted({*entry['cves'], *cves(*(c.get('name') for c in data.get('cves') or []))})
    products = []
    for a in data.get('affected_systems') or []:
        product = a.get('product') or {}
        name, vendor = text(product.get('name'), 80), text((product.get('vendor') or {}).get('name'), 60)
        products.append(name if not vendor or name.lower().startswith(vendor.lower()) else (vendor + ' ' + name).strip())
    products = [p for p in dict.fromkeys(re.sub(r'\s*\bN/A$', '', p).replace(' et ', ' und ') for p in products) if p]
    risks = [FR_RISKS[r['description']] for r in data.get('risks') or [] if r.get('description') in FR_RISKS]
    entry['summary'] = text('. '.join(filter(None, ('Betroffen: ' + ', '.join(products[:8]) + (' und weitere' if len(products) > 8 else '') if products else '', 'Mögliche Folgen: ' + ', '.join(risks) if risks else ''))), 600) or entry['summary']
    # Der Feed behält bei Nachträgen das erste Datum.
    entry['updated'] = max([entry['updated'], *(iso(r['revision_date']) for r in data.get('revisions') or [] if r.get('revision_date'))])
    if entry['severity']:  # Nur Warnungen, sie werden irgendwann geschlossen.
        entry['severity'] = 'hoch' if data.get('closed_at') else 'kritisch'
    entry['exploited'] = exploited(entry['cves'], data.get('summary'), data.get('content'))


def cert_vde(raw):
    def read(item):
        key = re.search(r'VDE-\d{4}-\d+', item.findtext('link', ''))
        if key:
            when, title, body = iso(item.findtext('pubDate')), item.findtext('title', ''), re.sub(r'^\s*\[VDE-[\d-]+\]\s*', '', item.findtext('description', ''))
            return advisory(key[0], 'CERT@VDE', title, 'https://certvde.com/de/advisories/{}/'.format(key[0]), when, when, '', cves(title, body), body)
    return each(rss(raw), read)


def cert_vde_document(page):
    """Adresse des CSAF-Dokuments auf der Seite des Hinweises. Es liegt je Hersteller auf einer eigenen Unterseite von certvde.com."""
    found = re.search(r'https://[a-z0-9-]+\.csaf-tp\.certvde\.com/\.well-known/csaf/white/\d{4}/vde-[\d-]+\.json', page.decode('utf-8', 'replace'))
    return found[0] if found else ''


def csaf_rating(raw):
    """Stufe und Erstveröffentlichung eines CSAF-Dokuments. Als Stufe gilt die Angabe des Herausgebers, sonst der höchste CVSS-Wert."""
    data = json.loads(raw)
    first = ((data.get('document') or {}).get('tracking') or {}).get('initial_release_date')
    named = SEVERITY.get(str(((data.get('document') or {}).get('aggregate_severity') or {}).get('text', '')).lower())
    values = [(s.get(k) or {}).get('baseScore') or 0 for v in data.get('vulnerabilities') or [] for s in v.get('scores') or [] for k in ('cvss_v4', 'cvss_v3')]
    top = max(values, default=0)
    return named or ('kritisch' if top >= 9 else 'hoch' if top >= 7 else 'mittel' if top >= 4 else 'niedrig' if top else ''), iso(first) if first else ''


def cert_at_daily(raw):
    """Der neueste lesbare Tagesbericht mit den ersten Überschriften. Ältere braucht niemand, auch ihre Fehler nicht."""
    def read(item):
        link = https(item.findtext('link'))
        if not link:
            return None
        heads = [text(t, 140) for t in re.findall(r'<h3[^>]*>(.*?)</h3>', item.findtext('description', ''), re.S | re.I)]
        return dict(day=iso(item.findtext('pubDate'))[:10], url=link, titles=[t for t in heads if t][:3])
    found, bad = Entries(), []
    for item in rss(raw):
        try:
            found += filter(None, [read(item)])
        except Exception as exc:
            bad.append(exc)
        if found:
            break
    if bad and not found:
        raise ValueError('Zu viele Einträge nicht lesbar: {0} von {0}'.format(len(bad))) from bad[0]
    found.bad = bad
    return found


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
    def read(item):
        link = https(item.findtext('guid') or item.findtext('link'))
        body = html.unescape(item.findtext('description', ''))
        if not link:
            return None
        rating = re.search(r'Security Impact Rating:\s*(\w+)', body)
        ids = re.search(r'<br\s*/?>\s*CVE:\s*([\w,\- ]+)', body)
        when = iso(item.findtext('pubDate').strip())
        summary = re.split(r'<br\s*/?>\s*Security Impact Rating', body)[0]
        return advisory(link.split('?')[0].rsplit('/', 1)[-1], 'Cisco', item.findtext('title', ''), link.split('?')[0],
                        when, when, rating[1] if rating else '', cves(ids[1]) if ids else [], summary)
    return each(rss(raw), read)


def fortinet(raw):
    def read(item):
        link, body = https(item.findtext('link')), item.findtext('description', '')
        key = re.search(r'FG-IR-\d{2}-\d+', link)
        if not key:
            return None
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
        return entry
    return each(rss(raw), read)


def github(raw):
    def read(a):
        if a.get('withdrawn_at'):
            return None
        ids = cves(a.get('cve_id'))
        packages, fixes = [], []
        for v in a.get('vulnerabilities') or []:
            name = whole('{} ({})'.format(v['package']['name'], v['package']['ecosystem']))
            fixed = whole(v.get('first_patched_version'))
            packages.append('{} {}'.format(name, v.get('vulnerable_version_range') or ''))
            if fixed:
                fixes += [(i, 'update', '{}: korrigiert ab {}'.format(name, fixed), https(a['html_url'])) for i in ids]
        return advisory(a['ghsa_id'], 'GitHub Advisories', a['summary'], https(a['html_url']), iso(a['published_at']),
                        iso(a['updated_at']), a.get('severity'), ids, 'Betroffen: ' + '; '.join(packages[:8]) if packages else '',
                        fixes)
    return each(json.loads(raw), read)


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
            label = whole(r.get('Description', {}).get('Value')).strip()
            if r.get('Type') != 2 or not label:
                continue
            label = 'KB' + label if label.isdigit() else label
            entry = fixes.setdefault(label, [https(r.get('URL')) or guide, set(), set()])
            entry[1].update(names.get(p, '') for p in r.get('ProductID') or [])
            build = whole(r.get('FixedBuild'))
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
    try:
        host = host.encode('idna').decode()  # „bäder.de“ wie in eigene.domain(), sonst passen beide nicht zusammen
    except UnicodeError:
        return ''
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
