"""Lesender Zugriff auf ein eigenes Tenable Security Center (früher Tenable.sc) über dessen REST-Schnittstelle.

Es werden nur zwei Pfade benutzt: /rest/currentUser prüft die Anmeldung, /rest/analysis liest Ergebnisse. Lagebild ändert dort nichts.
Die Schlüssel gehen erst über die Leitung, nachdem das Zertifikat des Servers geprüft ist.
"""
import hashlib
import http.client
import io
import json
import re
import socket
import ssl
import time
from urllib.parse import urlsplit

import ki
import sources

NAME = 'tenable'
DEFAULTS = dict(enabled=False, url='', access='', secret='', days=30, pin='')
DAYS = (7, 30, 90, 365)
PAGE, MAX_PAGES, MAX_ANSWER = 1000, 300, 60000000
CUT = 'Nur die ersten '  # Daran erkennt app.log_risks eine gekürzte Liste.
BATCH, DETAIL_PAGE, MAX_DETAIL_PAGES = 50, 500, 400


class TenableError(ValueError):
    """Fehler mit einer Meldung, die so in der Oberfläche stehen darf."""


class Cancelled(Exception):
    """Die Verbindung wurde während des Abgleichs geändert oder gelöscht."""


class UnknownCertificate(TenableError):
    """Keine bekannte Stelle hat das Zertifikat ausgestellt. Erst nach Bestätigung des Fingerabdrucks geht es weiter."""

    def __init__(self, fingerprint):
        super().__init__('Das Zertifikat des Servers ist nicht bestätigt')
        self.fingerprint = fingerprint


# --- Einstellungen --------------------------------------------------------

def load(path):
    return ki.load(path, NAME, DEFAULTS)


def save(path, settings):
    ki.save(path, settings, NAME)


def ready(settings):
    return bool(settings['enabled'] and settings['url'] and settings['access'] and settings['secret'])


def update(old, data):
    """Neue Einstellungen aus dem Formular. Leere Schlüsselfelder lassen die gespeicherten Schlüssel unverändert."""
    new = dict(old)
    if type(data.get('enabled')) is not bool or type(data.get('days')) is not int or data['days'] not in DAYS:
        raise ValueError('Ungültige Eingabe')
    new.update(enabled=data['enabled'], days=data['days'])
    for field, limit in (('url', 300), ('access', 200), ('secret', 200), ('pin', 64)):
        value = data.get(field, '')
        if not isinstance(value, str) or len(value) > limit:
            raise ValueError('Ungültige Eingabe')
        if field == 'url' or value.strip():
            new[field] = value.strip()
    if new['url']:
        new['url'] = re.sub(r'/rest$', '', ki.check_url(new['url']))
        if not new['url'].startswith('https://'):
            raise ValueError('Tenable Security Center ist nur über https erreichbar')
    for field in ('access', 'secret'):
        if not re.fullmatch(r'[A-Za-z0-9_-]*', new[field]):
            raise ValueError('Die Schlüssel enthalten ungültige Zeichen')
    if not re.fullmatch(r'(?:[0-9a-f]{64})?', new['pin']):
        raise ValueError('Ungültiger Fingerabdruck')
    if ki.origin(old['url']) != ki.origin(new['url']):
        if (old['access'] or old['secret']) and not (data.get('access', '').strip() and data.get('secret', '').strip()):
            # Sonst bekäme ein anderer Server die alten Schlüssel zu sehen.
            raise ValueError('Die Adresse gehört zu einem anderen Server. Bitte beide Schlüssel neu eingeben')
        new['pin'] = data.get('pin', '').strip()
    if new['enabled'] and not ready(new):
        raise ValueError('Zum Einschalten werden Adresse und beide Schlüssel gebraucht')
    return new


# --- Verbindung -----------------------------------------------------------

class Connection(http.client.HTTPSConnection):
    """Prüft das Zertifikat vor der ersten Anfrage: gegen die bekannten Stellen oder gegen den bestätigten Fingerabdruck."""

    def __init__(self, url, pin, timeout):
        parts, context = urlsplit(url), ssl.create_default_context()
        if pin is not None:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        super().__init__(parts.hostname, parts.port or 443, timeout=timeout, context=context)
        self.pin = pin

    def connect(self):
        super().connect()
        self.fingerprint = hashlib.sha256(self.sock.getpeercert(True)).hexdigest()
        if self.pin and self.fingerprint != self.pin:
            self.close()
            raise UnknownCertificate(self.fingerprint)


def explain(exc):
    if isinstance(exc, socket.gaierror):
        return 'Server nicht gefunden'
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return 'Zeitüberschreitung'
    if isinstance(exc, ssl.SSLError):
        return 'TLS-Fehler'
    return 'Keine Verbindung' if isinstance(exc, OSError) else 'Unverständliche Antwort'


def fingerprint(url):
    """Ruft nur das Zertifikat ab. Es wird keine Anfrage gestellt und kein Schlüssel gesendet."""
    connection = Connection(url, '', 15)
    try:
        connection.connect()
        return connection.fingerprint
    except (OSError, http.client.HTTPException) as exc:
        raise TenableError(explain(exc)) from None
    finally:
        connection.close()


def request(settings, path, body=None, timeout=90):
    connection = Connection(settings['url'], settings['pin'] or None, timeout)
    headers = {'x-apikey': 'accesskey={}; secretkey={};'.format(settings['access'], settings['secret']), 'Accept': 'application/json'}
    if body is not None:
        body = json.dumps(body)
        headers['Content-Type'] = 'application/json'
    try:
        connection.request('GET' if body is None else 'POST', urlsplit(settings['url']).path + '/rest/' + path, body, headers)
        response = connection.getresponse()
        raw, end = io.BytesIO(), time.monotonic() + 300
        for data in iter(lambda: response.read1(65536), b''):
            raw.write(data)
            if raw.tell() > MAX_ANSWER:
                raise TenableError('Antwort zu groß')
            if time.monotonic() > end:
                raise TenableError('Zeitüberschreitung')
        return answer(response.status, raw.getvalue(), (settings['access'], settings['secret']))
    except ssl.SSLCertVerificationError:
        raise UnknownCertificate(fingerprint(settings['url'])) from None
    except (OSError, http.client.HTTPException) as exc:
        raise TenableError(explain(exc)) from None
    finally:
        connection.close()


def answer(code, raw, keys=()):
    try:
        data = json.loads(raw)
    except ValueError:
        data = None
    if 300 <= code < 400:
        raise TenableError('Der Server leitet weiter. Bitte die endgültige Adresse eintragen')
    if not isinstance(data, dict) or 'error_code' not in data:
        raise TenableError('Unter dieser Adresse antwortet kein Tenable Security Center (HTTP {})'.format(code))
    if code != 200 or data['error_code']:
        detail = data.get('error_msg') if isinstance(data.get('error_msg'), str) else ''
        for key in filter(None, keys):
            detail = detail.replace(key, '…')
        # Tenable meldet falsche Schlüssel, abgeschaltete API-Schlüssel und fehlende Rechte alle mit 400 oder 403.
        reason = 'Anfrage abgelehnt. Bitte Schlüssel, Rechte und die Freigabe von API-Schlüsseln im Security Center prüfen' if code in (400, 401, 403) else 'HTTP {}'.format(code)
        raise TenableError(': '.join(filter(None, (reason, sources.text(detail[:2000], 200)))))
    return data.get('response')


# --- Abfragen -------------------------------------------------------------

def check(settings):
    """Anmeldung prüfen. Administratoren gehören zu keiner Organisation und sehen deshalb keine Ergebnisse."""
    user = request(settings, 'currentUser', timeout=20)
    organization = user.get('organization') if isinstance(user, dict) else None
    if isinstance(organization, dict) and str(organization.get('id')) in ('0', '-1'):
        raise TenableError('Dieses Konto gehört zu keiner Organisation und sieht keine Scan-Ergebnisse. Bitte ein Konto der Organisation verwenden')


def analysis(settings, tool, start, end, *filters):
    filters = [dict(filterName=name, operator='=', value=value) for name, value in (('lastSeen', '0:{}'.format(settings['days'])), *filters)]
    result = request(settings, 'analysis', dict(type='vuln', sourceType='cumulative', query=dict(
        type='vuln', tool=tool, startOffset=start, endOffset=end, filters=filters)))
    if not isinstance(result, dict) or not isinstance(result.get('results'), list):
        raise TenableError('Die Antwort hat ein unbekanntes Format')
    return result['results'], number(result.get('totalRecords'))


def number(value):
    return int(value) if re.fullmatch(r'\d{1,12}', str(value)) else 0


def level(value):
    return min(4, number(value.get('id'))) if isinstance(value, dict) else 0


def findings(settings, progress=lambda text: None):
    """Alle gefundenen CVEs ab Schweregrad niedrig: {CVE: (Schweregrad, Funde, Systeme)} und ein Hinweis, falls etwas fehlt."""
    found, total = {}, 0
    for page in range(MAX_PAGES):
        rows, records = analysis(settings, 'sumcve', page * PAGE, (page + 1) * PAGE, ('severity', '1,2,3,4'))
        total, before = max(total, records), len(found)
        for r in rows:
            key = str(r.get('cveID', '')).strip().upper()
            if sources.CVE.fullmatch(key):
                found[key] = (level(r.get('severity')), number(r.get('total')), number(r.get('hostTotal')))
        progress('{} CVEs gelesen'.format(len(found)))
        if len(rows) < PAGE or len(found) == before:  # Wiederholt der Server eine Seite, ist hier Schluss.
            return found, ''
    return found, CUT + '{} von {} CVEs gelesen'.format(MAX_PAGES * PAGE, total)


def details(settings, wanted, progress=lambda text: None):
    """Betroffene Systeme zu den genannten CVEs, die dringendsten zuerst: Systeme, Prüfungen, Funde je (System, Prüfung) und ein Hinweis bei Lücken.

    Ein Fund nennt oft Hunderte CVEs, etwa ein fehlendes Windows-Update. Deshalb zuerst die passenden Prüfungen ermitteln
    und danach jeden Fund genau einmal lesen. Der CVE-Filter sucht unscharf, maßgeblich ist das CVE-Feld des Fundes.
    """
    order, keep = {}, set(wanted)
    for start in range(0, len(wanted), BATCH):
        for page in range(MAX_PAGES):
            rows, _ = analysis(settings, 'sumid', page * PAGE, (page + 1) * PAGE, ('cveID', ','.join(wanted[start:start + BATCH])), ('severity', '1,2,3,4'))
            for r in rows:
                order.setdefault(number(r.get('pluginID')))
            progress('{} Prüfungen gelesen'.format(len(order)))
            if len(rows) < PAGE:
                break
    order.pop(0, None)
    order, systems, plugins, hits, pages = list(order), {}, {}, {}, 0
    for start in range(0, len(order), BATCH):
        for page in range(MAX_DETAIL_PAGES):
            if pages >= MAX_DETAIL_PAGES:
                return systems, plugins, hits, 'Sehr viele Funde: Zu {} von {} Prüfungen fehlen Systeme, gelesen wurden die dringendsten'.format(len(order) - start, len(order))
            rows, _ = analysis(settings, 'vulndetails', page * DETAIL_PAGE, (page + 1) * DETAIL_PAGE,
                               ('pluginID', ','.join(map(str, order[start:start + BATCH]))), ('severity', '1,2,3,4'))
            pages += 1
            for r in rows:
                add_row(systems, plugins, hits, r, keep)
            progress('{} Systeme gelesen'.format(len(systems)))
            if len(rows) < DETAIL_PAGE:
                break
    return systems, plugins, hits, ''


def add_row(systems, plugins, hits, r, keep):
    # Einzelne Ersatzzeichen aus defekten Texten kann die Datenbank nicht speichern.
    clean = lambda value, limit: sources.text(value, limit).encode('utf-8', 'replace').decode() if isinstance(value, (str, int, float)) else ''
    field = lambda name, limit: clean(r.get(name), limit)
    plugin = number(field('pluginID', 12))
    if plugin not in plugins:
        plugins[plugin] = dict(cves=sorted(keep.intersection(sources.cves(r.get('cve')))), name=field('pluginName', 200) or field('name', 200), solution=field('solution', 400),
                               vector=field('cvssV3Vector', 80), score=decimal(r.get('cvssV3BaseScore')))
    if not plugins[plugin]['cves']:
        return
    repository = r.get('repository') if isinstance(r.get('repository'), dict) else {}
    name, ip, uuid = field('dnsName', 200) or field('netbiosName', 200), field('ip', 60), field('hostUUID', 80) or field('uuid', 80)
    # Dieselbe Adresse kann in zwei Repositories für verschiedene Systeme stehen.
    key = hashlib.sha256(json.dumps([str(repository.get('id')), uuid or [ip, name.lower()]]).encode()).hexdigest()[:20]
    seen, first = number(field('lastSeen', 20)), number(field('firstSeen', 20))
    old = systems.get(key)
    if not old or seen >= old['seen']:
        systems[key] = dict(id=key, name=name, ip=ip, os=field('operatingSystem', 120), repository=clean(repository.get('name'), 80), acr=decimal(r.get('acrScore')), seen=seen)
    severity, port, before, last = hits.get((key, plugin), (0, number(field('port', 6)), 0, 0))
    hits[key, plugin] = (max(severity, level(r.get('severity'))), port, min(filter(None, (before, first)), default=0), max(last, seen))


def decimal(value):
    return float(value) if re.fullmatch(r'\d{1,2}(?:\.\d{1,3})?', str(value)) else None
