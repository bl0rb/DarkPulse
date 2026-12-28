import io
import os
import re
import signal
import time
import zipfile
import datetime as dt
import gzip
import hashlib
import hmac
import html
import base64
import json
import secrets
import sqlite3
import subprocess
import sys
import threading
import webbrowser
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from functools import lru_cache
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs, quote

import analysis
import entra
import ki
import pdf
import sources
import tenable

ROOT = Path(__file__).resolve().parent
DB = Path(os.environ.get('LAGEBILD_DATA') or ROOT) / 'aktuell.sqlite'
KEV = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'
NVD = 'https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{}.json.gz'
NVD_API = ('https://services.nvd.nist.gov/rest/json/cves/2.0?pubStartDate={}T00:00:00.000Z&pubEndDate={}T23:59:59.000Z'
           '&resultsPerPage=2000&startIndex={}')
RELEASE = 'https://api.github.com/repos/CVEProject/cvelistV5/releases/latest'
DAY_ZIP = 'https://github.com/CVEProject/cvelistV5/releases/download/cve_{0}_at_end_of_day/{0}_delta_CVEs_at_end_of_day.zip'
EPSS = 'https://epss.empiricalsecurity.com/epss_scores-current.csv.gz'
BSI = 'https://wid.cert-bund.de/content/public/securityAdvisory/rss'
CERT_EU = 'https://cert.europa.eu/publications/security-advisories-rss'
CERT_AT = 'https://www.cert.at/cert-at.de.warnings.rss_2.0.xml'
CERT_AT_DAILY = 'https://www.cert.at/cert-at.de.daily.rss_2.0.xml'
BREACHES = 'https://haveibeenpwned.com/api/v3/breaches'
CISCO = 'https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml'
FORTINET = 'https://filestore.fortinet.com/fortiguard/rss/ir.xml'
MSRC = 'https://api.msrc.microsoft.com/cvrf/v3.0/'
GITHUB = 'https://api.github.com/advisories?type=reviewed&per_page=100&sort=published&direction=desc&published={}..{}'
RANSOMWARE_LIVE = 'https://api.ransomware.live/v2/victims/{:04}/{:02}'
RANSOMLOOK = 'https://www.ransomlook.io/api/last/30'
status = {'job': '', 'errors': {}, 'notes': {}}
lock = threading.Lock()


# So lange gilt eine Meldung nach dem ersten Abruf als neu oder geändert, in Minuten.
NEW_FOR = 24*60


# --- Datenbank ------------------------------------------------------------

@contextmanager
def database():
    """Eine Transaktion: Bei Fehlern bleibt der alte Stand vollständig erhalten."""
    db = sqlite3.connect(DB, timeout=30)
    try:
        with db:
            yield db
    finally:
        db.close()


def init():
    with database() as db:
        # Lesen und Schreiben blockieren sich so nicht gegenseitig. Beim Beenden verschwinden die Nebendateien wieder.
        db.execute('PRAGMA journal_mode=WAL')
        db.executescript("""
        CREATE TABLE IF NOT EXISTS n(id TEXT PRIMARY KEY, pub TEXT, modified TEXT, score REAL, description TEXT);
        CREATE TABLE IF NOT EXISTS k(id TEXT PRIMARY KEY, added TEXT, product TEXT, title TEXT, summary TEXT, action TEXT, ransom INTEGER);
        CREATE TABLE IF NOT EXISTS feeds(name TEXT PRIMARY KEY, stamp TEXT);
        CREATE TABLE IF NOT EXISTS reports(title TEXT PRIMARY KEY,day TEXT,url TEXT,source TEXT,topic TEXT);
        CREATE VIEW IF NOT EXISTS combined AS
        SELECT n.id,pub,score,description,added,product,title,summary,action,ransom FROM n LEFT JOIN k USING(id)
        UNION ALL SELECT k.id,NULL,NULL,NULL,added,product,title,summary,action,ransom FROM k LEFT JOIN n USING(id) WHERE n.id IS NULL;

        CREATE TABLE IF NOT EXISTS epss(id TEXT PRIMARY KEY, epss REAL, percentile REAL, previous REAL, epss_day TEXT);
        CREATE TABLE IF NOT EXISTS names(id TEXT PRIMARY KEY, name TEXT);
        CREATE TABLE IF NOT EXISTS affected(cve TEXT, vendor TEXT, product TEXT, data TEXT);
        CREATE INDEX IF NOT EXISTS affected_cve ON affected(cve);
        CREATE TABLE IF NOT EXISTS actions(cve TEXT, source TEXT, kind TEXT, text TEXT, url TEXT, ref TEXT);
        CREATE INDEX IF NOT EXISTS actions_cve ON actions(cve,kind);
        CREATE TABLE IF NOT EXISTS flags(cve TEXT, source TEXT, kind TEXT, text TEXT, url TEXT, ref TEXT);
        CREATE INDEX IF NOT EXISTS flags_cve ON flags(cve);
        CREATE TABLE IF NOT EXISTS advisories(id TEXT PRIMARY KEY, source TEXT, title TEXT, url TEXT, published TEXT, updated TEXT,
            severity TEXT, summary TEXT, unpatched INTEGER, detail INTEGER);
        CREATE TABLE IF NOT EXISTS links(kind TEXT, ref TEXT, cve TEXT, PRIMARY KEY(kind,ref,cve));
        CREATE INDEX IF NOT EXISTS links_cve ON links(cve);
        CREATE TABLE IF NOT EXISTS report_meta(title TEXT PRIMARY KEY, published TEXT, sector TEXT);
        CREATE TABLE IF NOT EXISTS claims(id TEXT PRIMARY KEY, source TEXT, victim TEXT, domain TEXT, grp TEXT, sector TEXT, country TEXT,
            discovered TEXT, url TEXT, press TEXT, period TEXT);
        CREATE TABLE IF NOT EXISTS breaches(id TEXT PRIMARY KEY, title TEXT, domain TEXT, happened TEXT, added TEXT, accounts INTEGER, data TEXT,
            status TEXT, kind TEXT, summary TEXT, url TEXT);
        CREATE TABLE IF NOT EXISTS rejected(id TEXT PRIMARY KEY, day TEXT);
        CREATE TABLE IF NOT EXISTS seen(source TEXT, id TEXT, hash TEXT, first_seen TEXT, last_seen TEXT, state TEXT, since TEXT, PRIMARY KEY(source,id));
        CREATE INDEX IF NOT EXISTS seen_state ON seen(state,id);
        CREATE TABLE IF NOT EXISTS fetches(source TEXT PRIMARY KEY, ok TEXT, previous TEXT, tried TEXT, error TEXT);
        CREATE TABLE IF NOT EXISTS watch(id INTEGER PRIMARY KEY, vendor TEXT COLLATE NOCASE, product TEXT COLLATE NOCASE,
            version TEXT COLLATE NOCASE, created TEXT, UNIQUE(vendor,product,version));
        CREATE TABLE IF NOT EXISTS matches(watch INTEGER, kind TEXT, ref TEXT, status TEXT, reason TEXT, PRIMARY KEY(kind,ref,watch));
        CREATE TABLE IF NOT EXISTS briefings(created TEXT PRIMARY KEY, data TEXT);
        CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT);
        CREATE TABLE IF NOT EXISTS catalog(id TEXT PRIMARY KEY, added TEXT, product TEXT, title TEXT, action TEXT, ransom INTEGER);
        CREATE TABLE IF NOT EXISTS scan(cve TEXT PRIMARY KEY, severity INTEGER, findings INTEGER, hosts INTEGER);
        CREATE TABLE IF NOT EXISTS systems(id TEXT PRIMARY KEY, name TEXT, ip TEXT, os TEXT, repository TEXT, acr REAL, seen INTEGER);
        CREATE TABLE IF NOT EXISTS hits(system TEXT, plugin INTEGER, severity INTEGER, port INTEGER, first INTEGER, seen INTEGER, PRIMARY KEY(system,plugin)) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS plugins(id INTEGER PRIMARY KEY, name TEXT, solution TEXT, vector TEXT, score REAL);
        CREATE TABLE IF NOT EXISTS plugin_cves(plugin INTEGER, cve TEXT, PRIMARY KEY(plugin,cve)) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS people(mail TEXT PRIMARY KEY, role TEXT, state TEXT, oid TEXT UNIQUE, name TEXT, guest INTEGER, invited TEXT, invited_by TEXT, seen TEXT);
        CREATE TABLE IF NOT EXISTS sessions(hash TEXT PRIMARY KEY, mail TEXT, oid TEXT, created TEXT, expires TEXT);
        CREATE TABLE IF NOT EXISTS summaries(part TEXT PRIMARY KEY, text TEXT, model TEXT, created TEXT, checked TEXT, hash TEXT);
        """)
        if 'oid' not in {r[1] for r in db.execute('PRAGMA table_info(sessions)')}:
            db.executescript('DROP TABLE sessions; CREATE TABLE sessions(hash TEXT PRIMARY KEY, mail TEXT, oid TEXT, created TEXT, expires TEXT)')
        if 'since' not in {r[1] for r in db.execute('PRAGMA table_info(seen)')}:
            db.execute('ALTER TABLE seen ADD COLUMN since TEXT')
            db.execute("UPDATE seen SET since=last_seen WHERE state<>''")


def now(minutes=0):
    return (dt.datetime.now(dt.timezone.utc)+dt.timedelta(minutes=minutes)).strftime('%Y-%m-%dT%H:%M:%SZ')


def window():
    today = dt.datetime.now(dt.timezone.utc).date()
    return (today-dt.timedelta(days=29)).isoformat(), today.isoformat()


def digest(*values):
    return hashlib.sha256(json.dumps(values, ensure_ascii=False, sort_keys=True).encode()).hexdigest()[:20]


def get_meta(db, key):
    row = db.execute('SELECT value FROM meta WHERE key=?', (key,)).fetchone()
    return row[0] if row else None


def set_meta(db, key, value):
    db.execute('INSERT OR REPLACE INTO meta VALUES(?,?)', (key, value))


def track(db, source, items, known=frozenset()):
    """Vergleichsstand je Quelle fortschreiben. Läuft in derselben Transaktion wie das Speichern.

    Neu und geändert bleiben 24 Stunden stehen, siehe prune. Sonst wäre bei einem Abruf alle 15 Minuten kaum je etwas neu.

    Der erste Abruf legt nur den Vergleichsstand an. known enthält Einträge, die eine andere Quelle schon erfasst hat.
    """
    stamp = now()
    before = db.execute('SELECT ok FROM fetches WHERE source=?', (source,)).fetchone()
    first = not before or not before[0]
    old = dict(db.execute('SELECT id,hash FROM seen WHERE source=?', (source,)))
    # Abgelaufenes zuerst löschen, damit eine Änderung danach als solche auffällt.
    db.execute("UPDATE seen SET state='' WHERE source=? AND state<>'' AND since<?", (source, now(-NEW_FOR)))
    # Eine neue Meldung bleibt neu, auch wenn sie innerhalb der Frist noch einmal geändert wird.
    db.executemany("""INSERT INTO seen(source,id,hash,first_seen,last_seen,state,since) VALUES(?,?,?,?,?,?,?) ON CONFLICT(source,id) DO UPDATE SET
        hash=excluded.hash,last_seen=excluded.last_seen,
        since=CASE WHEN excluded.state<>'' AND seen.state<>'new' THEN excluded.since ELSE seen.since END,
        state=CASE WHEN excluded.state<>'' AND seen.state<>'new' THEN excluded.state ELSE seen.state END""", (
        (source, key, mark, stamp, stamp, '' if first else 'changed' if key in old and old[key] != mark else
         'new' if key not in old and key not in known else '', stamp) for key, mark in items.items()))
    db.execute("""INSERT INTO fetches VALUES(?,?,NULL,?,NULL) ON CONFLICT(source) DO UPDATE SET
        previous=ok,ok=excluded.ok,tried=excluded.tried,error=NULL""", (source, stamp, stamp))


# --- Zwischenspeicher für aufwendige Auswertungen -------------------------

cache, cache_lock, generation = {}, threading.RLock(), 0


def changed():
    global generation
    with cache_lock:
        generation += 1
        cache.clear()


def cached(name, build, *args):
    key = (name, str(DB), window(), *args)
    with cache_lock:
        if key not in cache:
            cache[key] = build(*args)
        return cache[key]


# --- Abruf ----------------------------------------------------------------

class FetchError(RuntimeError):
    def __init__(self, message, code=None):
        super().__init__(message)
        self.code = code


CURL = {6: 'Server nicht gefunden', 7: 'Keine Verbindung', 28: 'Zeitüberschreitung', 35: 'TLS-Fehler', 60: 'Zertifikat ungültig',
        63: 'Antwort zu groß'}


MAX_RESPONSE = 100000000
stopping = threading.Event()


def fetch(url, compressed=False, accept=None):
    if stopping.is_set():
        raise FetchError('Abgebrochen, das Programm wird beendet')
    command = ['curl','-q','-fsSL','--proto','=https','--max-time','120','--max-filesize','75000000',
               '--retry','2','--retry-delay','3','--retry-max-time','60']
    command += ['--compressed'] if compressed else []
    command += ['-H','Accept: '+accept] if accept else []
    # --max-filesize zählt nur übertragene Bytes, daher hier zusätzlich eine Grenze für entpackte Daten.
    with subprocess.Popen(command+[url], stdout=subprocess.PIPE, stderr=subprocess.PIPE) as done:
        data = done.stdout.read(MAX_RESPONSE+1)
        if len(data) > MAX_RESPONSE:
            done.kill()
            raise FetchError('Antwort zu groß bei '+(urlparse(url).hostname or ''))
        errors = done.stderr.read().decode(errors='replace')
    if done.returncode:
        found = re.search(r'returned error: (\d{3})', errors)
        code = int(found[1]) if found else None
        reason = {403:'Zugriff abgelehnt',404:'nicht gefunden',429:'Abruflimit erreicht'}.get(code, '') if code else ''
        message = 'HTTP {}{}'.format(code, ' ('+reason+')' if reason else '') if code else CURL.get(done.returncode, 'curl-Fehler {}'.format(done.returncode))
        raise FetchError(message+' bei '+(urlparse(url).hostname or ''), code)
    return data


def parse_cve(item):
    c = item['cve']
    metrics = c.get('metrics', {})
    score = None
    for v in ('V40', 'V31', 'V30', 'V2'):
        entries = metrics.get('cvssMetric' + v, [])
        if entries:
            score = next((e for e in entries if e.get('type') == 'Primary'), entries[0])['cvssData']['baseScore']
            break
    desc = next((d['value'] for d in c['descriptions'] if d['lang'] == 'en'), '')
    return c['id'], c['published'][:10], c['lastModified'], score, desc


def nvd_record(item):
    """Datensatz sofort auf das Nötige verkleinern, damit 30 Tage in den Speicher passen."""
    return (parse_cve(item), item['cve'].get('vulnStatus') == 'Rejected') + sources.nvd_details(item['cve'])


def store_details(db, source, records):
    """records: (CVE, Produkte, Maßnahmen, Hinweise). Produktlisten werden nur durch gefüllte ersetzt."""
    records = list(records)
    ids = [(r[0],) for r in records]
    db.executemany('DELETE FROM affected WHERE cve=?', ((r[0],) for r in records if r[1]))
    db.executemany('INSERT INTO affected VALUES(?,?,?,?)', ((r[0],)+p for r in records for p in r[1]))
    for table, index in (('actions', 2), ('flags', 3)):
        db.executemany(f'DELETE FROM {table} WHERE source=? AND cve=?', ((source,)+i for i in ids))
        db.executemany(f"INSERT INTO {table} VALUES(?,?,?,?,?,'')", ((r[0], source)+tuple(a) for r in records for a in r[index]))


def tracked_ids(db):
    """Bekannte CVEs und die Auswahl, für die Änderungen gemeldet werden."""
    return {r[0] for r in db.execute('SELECT id FROM n UNION SELECT id FROM k')}, {r[0] for r in db.execute('SELECT id FROM k')}


def ingest(name, raw, extra=()):
    kev = name == 'CISA'
    data = json.loads(raw if kev else sources.gunzip(raw))
    items = data['vulnerabilities']
    if not items or len(items) != data['count' if kev else 'totalResults']:
        raise ValueError('Unvollständiger Feed')
    stamp = data['dateReleased' if kev else 'timestamp']
    start, end = window()
    if kev:
        with database() as db:
            # Für den Abgleich mit Tenable zählt der ganze Katalog, auch alte Lücken werden weiter ausgenutzt.
            db.execute('DELETE FROM catalog')
            db.executemany('INSERT OR REPLACE INTO catalog VALUES(?,?,?,?,?,?)', (
                (c['cveID'], c['dateAdded'], c['vendorProject']+' '+c['product'], c['vulnerabilityName'], c['requiredAction'],
                 c['knownRansomwareCampaignUse']=='Known') for c in items))
            db.execute('DELETE FROM k')
            db.executemany('INSERT INTO k VALUES(?,?,?,?,?,?,?)', (
                (c['cveID'], c['dateAdded'], c['vendorProject']+' '+c['product'],
                 c['vulnerabilityName'], c['shortDescription'], c['requiredAction'],
                 c['knownRansomwareCampaignUse']=='Known') for c in items if start <= c['dateAdded'] <= end))
            track(db, name, {c['cveID']: digest(c['requiredAction'], c['knownRansomwareCampaignUse'])
                             for c in items if start <= c['dateAdded'] <= end})
            db.execute('INSERT OR REPLACE INTO feeds VALUES(?,?)',(name,stamp))
        return
    records = {}
    for r in [*extra, *map(nvd_record, items)]:
        if r[0][0] not in records or records[r[0][0]][0][2] <= r[0][2]:
            records[r[0][0]] = r
    with database() as db:
        known, exploited = tracked_ids(db)
        stored = dict(db.execute('SELECT id,modified FROM n'))
        # Die CVE List zieht Einträge oft Tage vor der NVD zurück.
        rejected = {r[0] for r in db.execute('SELECT id FROM rejected')}
        # Der Änderungsfeed enthält auch alte CVEs. Gespeichert wird nur, was ins Zeitfenster oder zum KEV-Katalog gehört.
        fresh = [r for key, r in records.items() if key in stored and stored[key] <= r[0][2] or
                 key not in stored and key not in rejected and (start <= r[0][1] <= end or key in exploited)]
        # Maßgeblich für das Datum ist der zuerst gespeicherte Wert, danach die CVE List. Sonst sprängen Einträge zwischen Tagen.
        db.executemany("""INSERT INTO n VALUES(?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET
            modified=excluded.modified,score=coalesce(excluded.score,n.score),description=excluded.description""", (r[0] for r in fresh if not r[1]))
        db.executemany('DELETE FROM n WHERE id=?', ((r[0][0],) for r in fresh if r[1]))
        store_details(db, 'NVD', ((r[0][0],)+r[2:] for r in fresh if not r[1]))
        track(db, name, {r[0][0]: digest(r[0][3], r[0][4], r[2]) for r in fresh if not r[1]}, known)
        db.execute('INSERT OR REPLACE INTO feeds VALUES(?,?)',(name,stamp))


def needs_backfill():
    """Der Änderungsfeed der NVD reicht acht Tage zurück. Nach längerer Pause fehlen sonst Einträge."""
    with database() as db:
        if not get_meta(db, 'nvd_complete'):
            return True
        row = db.execute("SELECT ok FROM fetches WHERE source='modified'").fetchone()
    limit = (dt.datetime.now(dt.timezone.utc)-dt.timedelta(days=7)).strftime('%Y-%m-%dT%H:%M:%SZ')
    return not row or not row[0] or row[0] < limit


def backfill():
    start, end = window()
    records, index, total = [], 0, 1
    while index < total:
        if index:
            time.sleep(6)  # Ohne Schlüssel sind fünf Anfragen je 30 Sekunden erlaubt.
        page = json.loads(fetch(NVD_API.format(start, end, index), compressed=True))
        total, items = page['totalResults'], page['vulnerabilities']
        if not items:
            raise ValueError('Unvollständige Antwort der NVD-Schnittstelle')
        records += map(nvd_record, items)
        index += len(items)
        status['detail'] = '{} von {} CVEs nachgeladen'.format(index, total)
    return records


def nvd():
    complete = needs_backfill()
    extra = backfill() if complete else ()
    ingest('modified', fetch(NVD.format('modified')), extra)
    if complete:
        with database() as db:
            set_meta(db, 'nvd_complete', now())


def cve_record(c):
    """CVE-List-Datensatz: None für unwichtige, sonst (CVE, Zeile oder None bei Ablehnung, Titel, Produkte, Maßnahmen, Hinweise)."""
    m = c['cveMetadata']
    key, (start, end) = m['cveId'], window()
    if m['state'] == 'REJECTED':
        return key, None, '', [], [], []
    if m['state'] != 'PUBLISHED' or not start <= m.get('datePublished', '')[:10] <= end:
        return None
    a = c['containers']['cna']
    desc = next((d['value'] for d in a.get('descriptions', []) if d['lang'].startswith('en')), '')
    metrics = a.get('metrics', [])+[x for extra in c['containers'].get('adp', []) for x in extra.get('metrics', [])]
    score = next((metric[v]['baseScore'] for v in ('cvssV4_0','cvssV3_1','cvssV3_0')
                  for metric in metrics if v in metric), None)
    row = (key, m['datePublished'][:10], m['dateUpdated'], score, desc)
    return (key, row, sources.text(a.get('title'), 200))+sources.cna_details(key, a)


def read_archive(raw):
    records = {}
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        for entry in archive.infolist():
            if not re.fullmatch(r'(.*/)?CVE-\d{4}-\d+\.json', entry.filename):
                continue
            if entry.file_size > 8000000:
                raise ValueError('CVE-Datensatz zu groß')
            record = cve_record(json.loads(archive.read(entry)))
            if record:
                records[record[0]] = record
    return records


def missing_days():
    """Tagesarchive seit dem letzten vollständig gelesenen Tag, höchstens das Zeitfenster."""
    start, end = window()
    with database() as db:
        done = get_meta(db, 'cvelist_day') or ''
    day, last = dt.date.fromisoformat(start), dt.date.fromisoformat(end)
    return [d for d in ((day+dt.timedelta(days=i)).isoformat() for i in range((last-day).days)) if d > done]


def delta():
    release = json.loads(fetch(RELEASE))
    url = next(a['browser_download_url'] for a in release['assets'] if '_delta_CVEs_' in a['name'])
    if not url.startswith('https://github.com/CVEProject/cvelistV5/releases/download/'):
        raise ValueError('Ungültige Release-Adresse')
    days, records, complete = missing_days(), {}, ''

    def load(day):
        try:
            return read_archive(fetch(DAY_ZIP.format(day)))
        except FetchError as exc:
            # Das Archiv des Vortags erscheint erst nach Mitternacht. Ein ausgefallener älterer Tag darf den Rest nicht aufhalten.
            if exc.code == 404:
                return None
            raise

    with ThreadPoolExecutor(4) as pool:
        for i, (day, found) in enumerate(zip(days, pool.map(load, days)), 1):
            status['detail'] = 'Tagesarchiv {} von {}'.format(i, len(days))
            if found is None and day != days[-1]:
                status['notes']['CVE List'] = 'Der Anbieter hat für den {} kein Tagesarchiv, einzelne Angaben können fehlen'.format(day)
            if found is not None or day != days[-1]:
                records.update(found or {})
                complete = day
    records.update(read_archive(fetch(url)))
    accepted = [r for r in records.values() if r[1]]
    with database() as db:
        known, _ = tracked_ids(db)
        db.executemany('DELETE FROM n WHERE id=?', ((r[0],) for r in records.values() if not r[1]))
        db.executemany('INSERT OR REPLACE INTO rejected VALUES(?,?)', ((r[0], window()[1]) for r in records.values() if not r[1]))
        db.executemany('DELETE FROM rejected WHERE id=?', ((r[0],) for r in accepted))
        db.executemany("""INSERT INTO n VALUES(?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET
            pub=excluded.pub,score=coalesce(n.score,excluded.score)""", (r[1] for r in accepted))
        db.executemany('INSERT OR REPLACE INTO names VALUES(?,?)', ((r[0], r[2]) for r in accepted if r[2]))
        store_details(db, 'CVE List', ((r[0],)+r[3:] for r in accepted))
        track(db, 'CVE List', {r[0]: digest(r[1][3], r[1][4], r[3], r[4]) for r in accepted}, known)
        if complete:
            set_meta(db, 'cvelist_day', complete)
        db.execute('INSERT OR REPLACE INTO feeds VALUES(?,?)', ('CVE List', release['published_at']))


def epss():
    with database() as db:
        wanted = tracked_ids(db)[0]
    day, model, rows = sources.epss(fetch(EPSS), wanted)
    with database() as db:
        same_model = get_meta(db, 'epss_model') == model
        old = {r[0]: r[1:] for r in db.execute('SELECT id,epss,previous,epss_day FROM epss')}

        def previous(key):
            if key not in old or not same_model:
                return None  # Werte verschiedener Modellversionen sind nicht vergleichbar.
            return old[key][1] if old[key][2] == day else old[key][0]

        db.execute('DELETE FROM epss')
        db.executemany('INSERT INTO epss VALUES(?,?,?,?,?)', ((k, s, p, previous(k), day) for k, s, p in rows))
        set_meta(db, 'epss_model', model)
        track(db, 'FIRST EPSS', {})
        db.execute('INSERT OR REPLACE INTO feeds VALUES(?,?)', ('FIRST EPSS', day))


def msrc():
    start = window()[0]
    earliest = (dt.date.fromisoformat(start)-dt.timedelta(days=31)).isoformat()
    documents = [d for d in sources.msrc_index(fetch(MSRC+'updates', True, 'application/json')) if d[0] >= earliest]
    if not documents:
        raise ValueError('Kein Monatsdokument im Zeitraum')
    mark = digest(documents)
    with database() as db:
        unchanged = get_meta(db, 'msrc') == mark
    entries = {}
    if not unchanged:
        for _, _, key in reversed(documents):
            status['detail'] = 'Monatsdokument '+key
            entries.update({e['id']: dict(e, document=key) for e in sources.msrc(fetch(MSRC+'cvrf/'+key, True, 'application/json'))})
    with database() as db:
        if not unchanged:
            store_details(db, 'Microsoft', ((e['id'], [], e['actions'], e['flags']) for e in entries.values()))
            db.executemany('INSERT OR IGNORE INTO names VALUES(?,?)', ((e['id'], e['title']) for e in entries.values() if e['title']))
            for table in ('actions', 'flags'):
                db.executemany(f"UPDATE {table} SET ref=? WHERE source='Microsoft' AND cve=?", ((e['document'], e['id']) for e in entries.values()))
            set_meta(db, 'msrc', mark)
            set_meta(db, 'msrc_documents', json.dumps([d[2] for d in documents]))
        known, _ = tracked_ids(db)
        track(db, 'Microsoft', {e['id']: digest(e['revised'], e['actions']) for e in entries.values() if e['id'] in known}, known)
        db.execute('INSERT OR REPLACE INTO feeds VALUES(?,?)', ('Microsoft', max(d[1] for d in documents)))


def store_advisories(source, entries, withdrawn=()):
    start, end = window()
    entries = [e for e in entries if start <= e['updated'][:10] <= end]
    with database() as db:
        first_published = dict(db.execute('SELECT id,published FROM advisories WHERE source=?', (source,)))
        db.executemany('INSERT OR REPLACE INTO advisories VALUES(?,?,?,?,?,?,?,?,?,?)', (
            (e['id'], source, e['title'], e['url'], min(e['published'], first_published.get(e['id'], e['published'])), e['updated'],
             e['severity'], e['summary'], bool(e.get('unpatched')), e.get('detail', 1)) for e in entries))
        # Bereits früher geladene Details bleiben stehen, solange der Hinweis unverändert ist oder das Laden scheitert.
        loaded = [e for e in entries if not e.get('keep') and e.get('detail', 1)]
        gone = [(e['id'],) for e in loaded]+[(key,) for key in withdrawn]
        db.executemany("DELETE FROM links WHERE kind='advisory' AND ref=?", gone)
        for table in ('actions', 'flags'):
            db.executemany(f'DELETE FROM {table} WHERE ref=?', gone)
        db.executemany('DELETE FROM advisories WHERE id=?', ((key,) for key in withdrawn))
        db.executemany('DELETE FROM seen WHERE source=? AND id=?', ((source, key) for key in withdrawn))
        db.executemany("INSERT OR IGNORE INTO links VALUES('advisory',?,?)", ((e['id'], c) for e in entries for c in e['cves']))
        for e in loaded:
            db.executemany('INSERT INTO actions VALUES(?,?,?,?,?,?)',
                           ((cve, source, kind, value, url or e['url'], e['id']) for cve, kind, value, url in e['actions']))
            if e.get('exploited'):
                db.executemany("INSERT INTO flags VALUES(?,?,'exploited',?,?,?)",
                               ((cve, source, source+' meldet aktive Ausnutzung', e['url'], e['id']) for cve in e['cves']))
        track(db, source, {e['id']: digest(e['title'], e['severity'], e['updated']) for e in entries})
        db.execute('INSERT OR REPLACE INTO feeds VALUES(?,?)', (source, max((e['updated'] for e in entries), default=now())))


def load_details(source, entries, address, apply, limit=260):
    """Einzeldokumente nur für neue oder geänderte Hinweise laden. Was offen bleibt, wird gemeldet und später nachgeholt."""
    start, end = window()
    with database() as db:
        done = {r[0]: r[1] for r in db.execute('SELECT id,updated FROM advisories WHERE source=? AND detail=1', (source,))}
    todo = []
    for e in entries:
        if not start <= e['updated'][:10] <= end:
            continue
        if done.get(e['id']) == e['updated']:
            e['keep'] = True
        elif address(e):
            e['detail'] = 0
            todo.append(e)
    order = {'kritisch': 0, 'hoch': 1, 'mittel': 2, 'niedrig': 3}
    todo.sort(key=lambda e: order.get(e['severity'], 4))
    batch = todo[:limit]

    def load(e):
        try:
            apply(e, fetch(address(e), compressed=True))
            e['detail'] = 1
        except (FetchError, ValueError, KeyError) as exc:
            print(source, e['id'], exc, flush=True)

    with ThreadPoolExecutor(6) as pool:
        for i, _ in enumerate(pool.map(load, batch), 1):
            status['detail'] = 'Einzelhinweis {} von {}'.format(i, len(batch))
    missing = sum(not e['detail'] for e in todo)
    if missing:
        status['notes'][source] = '{} Hinweise noch ohne CVE-Zuordnung, werden beim nächsten Abruf nachgeladen'.format(missing)
    return entries


def apply_csaf(entry, raw):
    ids, fixes = sources.csaf(raw)
    entry['cves'], entry['actions'] = sorted({*entry['cves'], *ids}), fixes


def apply_cert_eu(entry, raw):
    entry['cves'] = sorted({*entry['cves'], *sources.cves(json.loads(raw).get('content_markdown'))})


def bsi():
    store_advisories('BSI / CERT-Bund', load_details('BSI / CERT-Bund', sources.bsi(fetch(BSI, True)),
                                                     lambda e: sources.bsi_csaf_url(e['id']), apply_csaf))


def cert_eu():
    store_advisories('CERT-EU', load_details('CERT-EU', sources.cert_eu(fetch(CERT_EU, True)),
                                             lambda e: e['url'].rstrip('/')+'/json', apply_cert_eu))


def cert_at():
    entries, daily = sources.cert_at(fetch(CERT_AT, True)), sources.cert_at_daily(fetch(CERT_AT_DAILY, True))
    store_advisories('CERT.at', entries)
    with database() as db:
        set_meta(db, 'cert_at_daily', json.dumps(daily, ensure_ascii=False))


def breaches():
    """Maßgeblich ist die Aufnahme in den Katalog. Der Vorfall selbst kann Jahre zurückliegen und steht getrennt dabei."""
    start, end = window()
    entries = [b for b in sources.breaches(fetch(BREACHES, True)) if start <= b['added'][:10] <= end]
    fields = ('id', 'title', 'domain', 'happened', 'added', 'accounts', 'data', 'status', 'kind', 'summary', 'url')
    with database() as db:
        db.execute('DELETE FROM breaches')
        db.executemany('INSERT INTO breaches VALUES('+','.join('?'*len(fields))+')',
                       ([', '.join(b[f]) if f == 'data' else b[f] for f in fields] for b in entries))
        track(db, 'Have I Been Pwned', {b['id']: digest(b['accounts'], b['data'], b['status']) for b in entries})
        db.execute('INSERT OR REPLACE INTO feeds VALUES(?,?)', ('Have I Been Pwned', max((b['added'] for b in entries), default=now())))


def fortinet():
    store_advisories('Fortinet', load_details('Fortinet', sources.fortinet(fetch(FORTINET, True)),
                                              lambda e: e['csaf'] if e['csaf'].startswith('https://filestore.fortinet.com/') else '', apply_csaf))


def cisco():
    store_advisories('Cisco', sources.cisco(fetch(CISCO, True)))


def github():
    start, end = window()
    until, entries, withdrawn, limit = end+'T23:59:59Z', {}, set(), 15
    for page in range(1, limit+1):
        raw = json.loads(fetch(GITHUB.format(start, until), True, 'application/vnd.github+json'))
        entries.update({e['id']: e for e in sources.github(json.dumps(raw))})
        withdrawn |= {a['ghsa_id'] for a in raw if a.get('withdrawn_at')}
        status['detail'] = '{} Hinweise gelesen'.format(len(entries))
        if len(raw) < 100 or raw[-1]['published_at'] == until:
            break
        until = raw[-1]['published_at']
    else:
        status['notes']['GitHub Advisories'] = 'Nur die neuesten {} Hinweise geladen'.format(len(entries))
    # Maßgeblich ist hier die Veröffentlichung. Spätere Änderungen verschieben den Eintrag nicht aus dem Fenster.
    store_advisories('GitHub Advisories', entries.values(), withdrawn)


def store_claims(source, entries, periods=()):
    start, end = window()
    entries = {e['id']: e for e in entries if start <= e['discovered'][:10] <= end}
    fields = ('id', 'source', 'victim', 'domain', 'grp', 'sector', 'country', 'discovered', 'url', 'press', 'period')
    with database() as db:
        # Nur ersetzen, was die Antwort abdeckt. Fälle mit älterem Angriffsmonat bleiben, bis sie das Fenster verlassen.
        if periods:
            db.executemany('DELETE FROM claims WHERE source=? AND period=?', ((source, p) for p in periods))
        else:
            db.execute('DELETE FROM claims WHERE source=?', (source,))
        db.executemany('INSERT OR REPLACE INTO claims VALUES(?,?,?,?,?,?,?,?,?,?,?)', (tuple(e[f] for f in fields) for e in entries.values()))
        track(db, source, {k: digest(e['victim'], e['sector'], e['country'], e['press']) for k, e in entries.items()})
        db.execute('INSERT OR REPLACE INTO feeds VALUES(?,?)', (source, max((e['discovered'] for e in entries.values()), default=now())))


def ransomware_live():
    start, end = (dt.date.fromisoformat(d) for d in window())
    # Die Monatsdateien richten sich nach dem Angriffsdatum. Spät entdeckte Fälle stehen daher im Monat vor dem Fenster.
    first = start.replace(day=1)-dt.timedelta(days=1)
    months, day = [], first.replace(day=1)
    while day <= end:
        months.append((day.year, day.month))
        day = (day+dt.timedelta(days=32)).replace(day=1)
    entries = []
    for i, (year, month) in enumerate(months):
        if i:
            time.sleep(3)
        try:
            entries += sources.ransomware_live(fetch(RANSOMWARE_LIVE.format(year, month), True))
        except FetchError as exc:
            # Am Monatsanfang gibt es noch keine Datei.
            if exc.code != 404 or (year, month) != (end.year, end.month) or end.day > 3:
                raise
    if not entries:
        raise ValueError('Leere Antwort von ransomware.live')
    store_claims('ransomware.live', entries, ['{:04}-{:02}'.format(*m) for m in months])


def ransomlook():
    store_claims('RansomLook', sources.ransomlook(fetch(RANSOMLOOK, True)))


RSS = {
    'BleepingComputer': 'https://www.bleepingcomputer.com/feed/',
    'The Hacker News': 'https://feeds.feedburner.com/TheHackersNews',
    'Google News': 'https://news.google.com/rss/search?q=%28%22cyberattack%22+OR+%22data+breach%22+OR+%22ransomware+attack%22%29+when%3A30d&hl=en-US&gl=US&ceid=US:en',
    'SANS ISC': 'https://isc.sans.edu/rssfeed.xml',
    'CERT-EU Analysen': 'https://cert.europa.eu/publications/threat-intelligence-rss'
}
MORE = {'CERT-EU Analysen': ['https://cert.europa.eu/publications/security-guidance-rss']}
# Fachbeiträge dieser Quellen erscheinen auch ohne passendes Schlagwort, dann unter diesem Thema.
ANALYSIS, ANALYSES = 'Analyse', {'SANS ISC','CERT-EU Analysen'}
TOPICS = [
    ('Ransomware', r'ransomware'),
    ('Datenabfluss', r'breach|stolen data|data theft|data leak|steals? data'),
    ('Ausnutzung', r'actively exploited|exploited in|exploitation in the wild|zero-days?\b|0-days?\b'),
    ('Angriff', r'cyber.?attack|attacks? on|hit by|hackers? (hit|target|steal)|hacked|compromised|ddos'),
    ('Kampagne', r'phishing campaign|malware campaign|espionage campaign')
]


def reports(name, *feeds):
    start, end = window()
    rows = []
    for item in (i for raw in feeds for i in sources.rss(raw)):
        title = html.unescape(item.findtext('title','')).strip()
        url = item.findtext('link','').strip()
        parsed = urlparse(url)
        if parsed.scheme != 'https' or parsed.hostname != urlparse(RSS[name]).hostname and not (
                name == 'The Hacker News' and parsed.hostname == 'thehackernews.com'):
            continue
        published = sources.iso(item.findtext('pubDate'))
        day = published[:10]
        source = item.findtext('source',name)
        title = title.removesuffix(' - '+source)
        if name == 'SANS ISC':
            if title.startswith('ISC Stormcast'):
                continue  # Podcast ohne eigenen Inhalt in der Überschrift
            title = re.sub(r',?\s*\([A-Z][a-z]{2}, [A-Z][a-z]{2} \d+\w*\)$','',title)
        topic = next((t for t,p in TOPICS if re.search(p,title,re.I)),ANALYSIS if name in ANALYSES else None)
        if topic and start <= day <= end:
            rows.append((title,day,url,source,topic,published,
                         sources.cves(title,item.findtext('description'))))
    with database() as db:
        known = {r[0] for r in db.execute('SELECT title FROM reports')}
        db.executemany('INSERT OR REPLACE INTO reports VALUES(?,?,?,?,?)',(r[:5] for r in rows))
        db.executemany('INSERT OR REPLACE INTO report_meta VALUES(?,?,?)',((r[0],r[5],analysis.sector(r[0])) for r in rows))
        db.executemany("INSERT OR IGNORE INTO links VALUES('report',?,?)",((r[0],c) for r in rows for c in r[6]))
        track(db, name, {r[0]: '' for r in rows}, known)
        db.execute('INSERT OR REPLACE INTO feeds VALUES(?,?)',(name,end))


def prune():
    start, end = window()
    with database() as db:
        for table,col in [('k','added'),('reports','day')]:
            db.execute(f'DELETE FROM {table} WHERE {col} NOT BETWEEN ? AND ?',(start,end))
        db.execute('DELETE FROM n WHERE pub NOT BETWEEN ? AND ? AND id NOT IN (SELECT id FROM k)',(start,end))
        db.execute('DELETE FROM advisories WHERE substr(updated,1,10) NOT BETWEEN ? AND ?',(start,end))
        db.execute('DELETE FROM claims WHERE substr(discovered,1,10) NOT BETWEEN ? AND ?',(start,end))
        db.execute('DELETE FROM breaches WHERE substr(added,1,10) NOT BETWEEN ? AND ?',(start,end))
        db.execute('DELETE FROM report_meta WHERE title NOT IN (SELECT title FROM reports)')
        db.execute("""DELETE FROM links WHERE kind='report' AND ref NOT IN (SELECT title FROM reports)
                      OR kind='advisory' AND ref NOT IN (SELECT id FROM advisories)""")
        for table,col in [('affected','cve'),('epss','id'),('names','id')]:
            db.execute(f'DELETE FROM {table} WHERE {col} NOT IN (SELECT id FROM n UNION SELECT id FROM k)')
        for table in ('actions','flags'):
            # Angaben aus Hinweisen bleiben, solange es den Hinweis gibt, auch wenn die CVE erst später eintrifft.
            db.execute(f"DELETE FROM {table} WHERE ref<>'' AND source<>'Microsoft' AND ref NOT IN (SELECT id FROM advisories)")
            db.execute(f"DELETE FROM {table} WHERE ref='' AND cve NOT IN (SELECT id FROM n UNION SELECT id FROM k)")
            # Microsoft-Dokumente werden nur bei Änderungen neu gelesen. Aus alten Monaten bleibt, was noch sichtbar ist.
            db.execute(f"""DELETE FROM {table} WHERE source='Microsoft' AND cve NOT IN (SELECT id FROM n UNION SELECT id FROM k)
                AND ref NOT IN (SELECT value FROM json_each((SELECT value FROM meta WHERE key='msrc_documents')))""")
        old = (dt.date.fromisoformat(end)-dt.timedelta(days=60)).isoformat()
        db.execute('DELETE FROM seen WHERE last_seen<?',(old,))
        db.execute('DELETE FROM rejected WHERE day<?',(old,))
        db.execute("UPDATE seen SET state='' WHERE state<>'' AND since<?",(now(-NEW_FOR),))
        db.execute("""UPDATE seen SET state='' WHERE state<>'' AND id NOT IN (SELECT id FROM n UNION SELECT id FROM k UNION SELECT id FROM advisories
                      UNION SELECT title FROM reports UNION SELECT id FROM claims UNION SELECT id FROM breaches)""")
        db.execute('DELETE FROM briefings WHERE created<?',(start,))
    changed()


# --- Abgleich mit der Watchlist -------------------------------------------

# Änderungen an der Watchlist und die Auswertung nach dem Abruf laufen nie gleichzeitig, sonst überschriebe die ältere die neuere.
watch_lock = threading.RLock()
evaluated = None


def evaluate():
    global evaluated
    with watch_lock:
        prune()
        refresh_matches()
        save_briefing()
        evaluated = window()
        status['evaluated'] = now()  # Daran erkennt eine offene Seite, dass sie neu laden muss.


def evaluate_new_day():
    """Ohne täglichen Abruf bliebe sonst Altes jenseits der 30 Tage in den Kennzahlen."""
    if evaluated and evaluated != window() and not status['job']:
        with watch_lock:
            if evaluated != window():
                evaluate()


def refresh_matches():
    with database() as db:
        db.row_factory = sqlite3.Row
        entries = [dict(r) for r in db.execute('SELECT * FROM watch ORDER BY id')]
        rows = []
        if entries:
            structured = defaultdict(list)
            for r in db.execute('SELECT cve,vendor,product,data FROM affected'):
                structured[r['cve']].append((r['vendor'], r['product'], r['data']))
            texts = {r['id']: ' '.join(filter(None, (r['product'], r['title'], r['name'], r['description'])))
                     for r in db.execute('SELECT c.id,product,title,description,name FROM combined c LEFT JOIN names USING(id)')}
            advisories = [(r['id'], ' '.join((r['source'], r['title'], r['summary']))) for r in db.execute('SELECT id,source,title,summary FROM advisories')]
            linked = defaultdict(list)
            for r in db.execute("SELECT ref,cve FROM links WHERE kind='advisory'"):
                linked[r['ref']].append(r['cve'])
            titles = [r['title'] for r in db.execute('SELECT title FROM reports')]
            for w in entries:
                found = {}
                for cve, products in structured.items():
                    result = analysis.combine(list(filter(None, (analysis.match_product(w, *p) for p in products))))
                    if result:
                        found[cve] = result
                for cve, value in texts.items():
                    # Bei strukturierten Angaben zählt der Text nur, wenn wenigstens der Hersteller übereinstimmt.
                    if cve not in found and (cve not in structured or any(analysis.vendor_hit(w, p[0], p[1]) for p in structured[cve])) \
                            and analysis.match_text(w, value):
                        found[cve] = ('moeglich', 'Nennung im Text, das Produkt fehlt in den Versionsangaben')
                rows += [(w['id'], 'cve', cve, *result) for cve, result in found.items()]
                for key, value in advisories:
                    hits = [(found[c][0], c) for c in linked[key] if c in found]
                    state = next((s for s in ('bestaetigt', 'moeglich') if any(h[0] == s for h in hits)), None)
                    if state:
                        rows.append((w['id'], 'advisory', key, state, 'Enthält '+next(c for s, c in hits if s == state)))
                    elif not hits and analysis.match_text(w, value):
                        rows.append((w['id'], 'advisory', key, 'moeglich', 'Nennung im Hinweis'))
                rows += [(w['id'], 'report', t, 'moeglich', 'Nennung in der Überschrift') for t in titles if analysis.match_text(w, t)]
        db.execute('DELETE FROM matches')
        db.executemany('INSERT INTO matches VALUES(?,?,?,?,?)', rows)
    changed()


def watch_add(data):
    values = []
    for field, limit in (('vendor', 80), ('product', 80), ('version', 40)):
        value = data.get(field, '')
        if not isinstance(value, str) or len(value) > limit or re.search(r'[\x00-\x1f\x7f]', value):
            raise ValueError('Ungültige Eingabe')
        values.append(' '.join(value.split()))
    if not analysis.norm(values[0]):
        raise ValueError('Bitte einen Hersteller angeben')
    if values[1] and not analysis.norm(values[1]):
        raise ValueError('Der Produktname ist nicht auswertbar')
    if values[2] and not values[1]:
        raise ValueError('Eine Version braucht auch ein Produkt')
    with watch_lock:
        with database() as db:
            if db.execute('SELECT count(*) FROM watch').fetchone()[0] >= 100:
                raise ValueError('Die Watchlist ist auf 100 Einträge begrenzt')
            try:
                db.execute('INSERT INTO watch(vendor,product,version,created) VALUES(?,?,?,?)', (*values, now()))
            except sqlite3.IntegrityError:
                raise ValueError('Dieser Eintrag ist bereits vorhanden')
        refresh_matches()
        save_briefing()


def watch_delete(data):
    if type(data.get('id')) is not int:
        raise ValueError('Ungültiger Eintrag')
    with watch_lock:
        with database() as db:
            db.execute('DELETE FROM watch WHERE id=?', (data['id'],))
        refresh_matches()
        save_briefing()


# --- Ablauf „Alles aktualisieren“ -----------------------------------------

HANDLERS = {'modified': nvd, 'Microsoft': msrc, 'GitHub Advisories': github, 'Cisco': cisco, 'Fortinet': fortinet,
            'BSI / CERT-Bund': bsi, 'CERT-EU': cert_eu, 'CERT.at': cert_at,
            'Have I Been Pwned': breaches, 'FIRST EPSS': epss, 'ransomware.live': ransomware_live, 'RansomLook': ransomlook}
SOURCES = ['CISA','modified','CVE List','Microsoft','GitHub Advisories','Cisco','Fortinet','BSI / CERT-Bund','CERT-EU','CERT.at','FIRST EPSS',
           'ransomware.live','RansomLook','Have I Been Pwned',*RSS]
# Diese Anbieter begrenzen Abrufe. Innerhalb der Frist gilt der letzte Stand als aktuell.
COOLDOWN = {'ransomware.live': 30, 'RansomLook': 30, 'GitHub Advisories': 15}


# Der automatische Abruf richtet sich nach dem Rhythmus der Anbieter. Häufiger gäbe es dort nichts Neues, nur unnötige Last.
# Abgezogen werden zwei Minuten Spielraum. Bei ransomware.live sind sie aufgeschlagen, weil 30 Minuten dort Pflicht sind.
PACE = {'GitHub Advisories': 15, 'ransomware.live': 32, 'RansomLook': 30, 'CISA': 60, 'modified': 120, 'CVE List': 60, 'Microsoft': 120, 'Cisco': 60, 'Fortinet': 60, 'BSI / CERT-Bund': 30, 'CERT-EU': 60,
        'CERT.at': 60, 'Have I Been Pwned': 60, 'CERT-EU Analysen': 240, 'SANS ISC': 30, 'FIRST EPSS': 240}


def cooling(name, limits=COOLDOWN):
    if name not in limits:
        return False
    with database() as db:
        row = db.execute('SELECT ok FROM fetches WHERE source=?', (name,)).fetchone()
    return bool(row and row[0] and row[0] > now(-limits[name]))


def start_sync(auto=False):
    if not lock.acquire(False):
        return False
    # Der automatische Abruf überspringt Quellen. Deren Fehler und Hinweise gelten weiter.
    kept = {k: {n: v for n, v in status.get(k, {}).items() if auto and n in (*SOURCES, SCAN)} for k in ('errors', 'notes')}
    status.update(job='Start', detail='', step=0, **kept)
    threading.Thread(target=sync, args=(auto,), daemon=True).start()
    return True


def interval():
    """Minuten zwischen zwei automatischen Abrufen, 0 schaltet sie ab."""
    value = os.environ.get('LAGEBILD_INTERVAL') or '15'
    if not value.isdigit() or 0 < int(value) < 15:
        raise SystemExit('LAGEBILD_INTERVAL muss 0 oder mindestens 15 sein')
    return int(value)


def next_sync():
    if not status.get('interval'):
        return None
    with database() as db:
        last = get_meta(db, 'sync_started')
    return last and (dt.datetime.fromisoformat(last.replace('Z','+00:00'))+dt.timedelta(minutes=status['interval'])).strftime('%Y-%m-%dT%H:%M:%SZ')


def scheduler():
    """Vergleicht mit der Uhrzeit, damit nach dem Ruhezustand des Rechners sofort aktualisiert wird."""
    checked = now()
    while not stopping.wait(10):
        try:
            if status['job']:
                continue
            if status['interval'] and (next_sync() or '') <= now():
                start_sync(True)
            elif not status['interval'] and checked <= now(-60):
                checked = now()
                evaluate()  # Ohne Abruf laufen sonst die 24 Stunden für neue Meldungen nicht ab.
        except Exception as exc:
            print('Zeitplan',repr(exc),flush=True)


def sync(auto=False):
    try:
        with database() as db:
            set_meta(db, 'sync_started', now())
        for i,name in enumerate(SOURCES,1):
            status.update(job=name, step=i, detail='')
            try:
                # Etwas Spielraum, sonst fiele jeder zweite Abruf wegen weniger Sekunden aus.
                if auto and cooling(name, {k: v-2 for k, v in PACE.items()}) and not (name=='CISA' and no_catalog()):
                    continue
                for kind in ('errors', 'notes'):
                    status.setdefault(kind, {}).pop(name, None)
                if not auto and cooling(name):
                    status['notes'][name] = 'Noch aktuell, der Anbieter erlaubt höchstens einen Abruf in {} Minuten'.format(COOLDOWN[name])
                elif name in RSS:
                    reports(name,*map(fetch,[RSS[name],*MORE.get(name,[])]))
                elif name=='CVE List':
                    delta()
                elif name in HANDLERS:
                    HANDLERS[name]()
                else:
                    ingest(name,fetch(KEV))
                status['errors'].pop(name,None)
            except Exception as exc:
                status['errors'][name] = str(exc)
                print(name,exc,flush=True)
                with database() as db:
                    db.execute("""INSERT INTO fetches VALUES(?,NULL,NULL,?,?) ON CONFLICT(source) DO UPDATE SET
                        tried=excluded.tried,error=excluded.error""", (name, now(), str(exc)[:300]))
            changed()
        if tenable.ready(tenable.load(DB.parent)) and not (auto and cooling(SCAN, {SCAN: 58}) and not scan_outdated()):
            scan_fetch()
        status.update(job='Auswertung', detail='')
        evaluate()
    except Exception as exc:
        status['errors']['Datenbank'] = str(exc)
        print('Datenbank',exc,flush=True)
    finally:
        finish()
    start_ai()


def finish():
    status['finished'] = dt.datetime.now(dt.timezone.utc).isoformat()
    status['job'] = ''
    lock.release()


# --- Abgleich mit dem eigenen Tenable Security Center ---------------------

SCAN = 'Tenable'
scan_guard, scan_waiting = threading.RLock(), threading.Lock()


def no_catalog():
    with database() as db:
        return not db.execute('SELECT 1 FROM catalog LIMIT 1').fetchone()


def relevant(db, found):
    """Zu diesen gefundenen CVEs liest Lagebild die Systeme ein, die dringendsten zuerst: alle bestätigt ausgenutzten,
    dazu die schweren oder wahrscheinlich ausgenutzten der letzten 30 Tage. Fehlt der NVD-Wert noch, zählt die Einstufung von Tenable.
    """
    rows = db.execute("""SELECT id,catalog.added,catalog.ransom,epss,score FROM (SELECT id FROM catalog UNION SELECT id FROM n)
                         LEFT JOIN catalog USING(id) LEFT JOIN epss USING(id) LEFT JOIN n USING(id)""")
    chosen = [r for r in map(tuple, rows) if r[0] in found and (r[1] or (r[3] or 0)>=.1 or (r[4] or 0)>=7 or r[4] is None and found[r[0]]>=3)]
    return [r[0] for r in sorted(chosen, key=lambda r: (bool(r[1]), bool(r[2]), r[1] or '', r[3] or 0, r[4] or 0, r[0]), reverse=True)]


def scan_outdated():
    """Ist seit dem letzten Abgleich eine gefundene CVE dringend geworden, fehlen ihre Systeme noch."""
    with database() as db:
        checked = set(json.loads(get_meta(db, 'scan_checked') or '[]'))
        return not checked.issuperset(relevant(db, dict(db.execute('SELECT cve,severity FROM scan').fetchall())))


def scan_fetch():
    """Zuerst alle gefundenen CVEs mit Anzahl, dann die betroffenen Systeme zu denen, die nach Lagebild dringend sind."""
    settings = tenable.load(DB.parent)
    status.update(job=SCAN, detail='')

    def progress(text):
        status['detail'] = text
        if tenable.load(DB.parent) != settings:
            raise tenable.Cancelled  # Mit alten Schlüsseln geht keine weitere Anfrage hinaus.

    try:
        if no_catalog():
            try:
                ingest('CISA', fetch(KEV))
            except Exception as exc:
                print('CISA',exc,flush=True)  # Die Oberfläche weist auf den fehlenden Katalog hin.
        found, note = tenable.findings(settings, progress)
        with database() as db:
            wanted = relevant(db, {cve: values[0] for cve, values in found.items()})
        systems, plugins, hits, missing = tenable.details(settings, wanted, progress)
        with scan_guard:
            progress('')
            with database() as db:
                scan_clear(db)
                db.executemany('INSERT INTO systems VALUES(?,?,?,?,?,?,?)', ([s[f] for f in ('id','name','ip','os','repository','acr','seen')] for s in systems.values()))
                used = {key: p for key, p in plugins.items() if p['cves']}
                db.executemany('INSERT INTO plugins VALUES(?,?,?,?,?)', ((key, p['name'], p['solution'], p['vector'], p['score']) for key, p in used.items()))
                db.executemany('INSERT INTO plugin_cves VALUES(?,?)', ((key, cve) for key, p in used.items() for cve in p['cves']))
                db.executemany('INSERT INTO hits VALUES(?,?,?,?,?,?)', ((*key, *values) for key, values in hits.items()))
                db.executemany('INSERT INTO scan VALUES(?,?,?,?)', ((key, *values) for key, values in found.items()))
                set_meta(db, 'scan_checked', json.dumps(wanted))
                set_meta(db, 'scan_note', '. '.join(filter(None, (note, missing))))
                db.execute('INSERT OR REPLACE INTO fetches VALUES(?,?,NULL,?,NULL)', (SCAN, now(), now()))
            status.setdefault('errors', {}).pop(SCAN, None)
    except tenable.Cancelled:
        return
    except Exception as exc:
        # Der letzte gültige Stand bleibt stehen und wird mit seinem Datum angezeigt.
        message = str(exc) if isinstance(exc, tenable.TenableError) else 'Interner Fehler, Einzelheiten stehen im Protokoll'
        if isinstance(exc, tenable.UnknownCertificate):
            message = 'Das Zertifikat des Servers hat sich geändert. Bitte unter „Tenable“ die Verbindung neu prüfen und speichern'
        with scan_guard:
            if tenable.load(DB.parent) != settings:
                return
            status.setdefault('errors', {})[SCAN] = message
            print(SCAN,message if isinstance(exc, tenable.TenableError) else repr(exc),flush=True)
            with database() as db:
                db.execute("""INSERT INTO fetches VALUES(?,NULL,NULL,?,?) ON CONFLICT(source) DO UPDATE SET
                    tried=excluded.tried,error=excluded.error""", (SCAN, now(), message[:300]))
    changed()


def scan_worker():
    with lock_when_free():
        try:
            if tenable.ready(tenable.load(DB.parent)):
                scan_fetch()
            status.update(job='Auswertung', detail='')
            evaluate()
        except Exception as exc:
            status['errors']['Datenbank'] = str(exc)
            print('Datenbank',exc,flush=True)


@contextmanager
def lock_when_free():
    """Wartet auf einen laufenden Abruf. Mehrere Aufträge in dieser Zeit werden zu einem zusammengefasst."""
    lock.acquire()
    scan_waiting.release()
    status.update(job=SCAN, step=0, detail='')
    try:
        yield
    finally:
        finish()


def start_scan(data=None):
    if data is not None and not tenable.ready(tenable.load(DB.parent)):
        raise ValueError('Die Verbindung zu Tenable ist nicht eingerichtet oder ausgeschaltet')
    if scan_waiting.acquire(False):
        threading.Thread(target=scan_worker, daemon=True).start()


def scan_save(data):
    """Speichert erst, wenn die Anmeldung gelingt. Ein unbekanntes Zertifikat geht zur Bestätigung an die Oberfläche."""
    with scan_guard:
        old = tenable.load(DB.parent)
        new = dict(tenable.DEFAULTS) if data.get('forget') is True else tenable.update(old, data)
    if new['enabled']:
        try:
            tenable.check(new)
        except tenable.UnknownCertificate as exc:
            return dict(ok=False, fingerprint=exc.fingerprint, changed=bool(new['pin']))
    with scan_guard:
        if data.get('forget') is not True and tenable.load(DB.parent) != old:
            raise ValueError('Die Einstellungen wurden inzwischen geändert. Bitte noch einmal speichern')
        tenable.save(DB.parent, new)
        # Ergebnisse eines anderen Servers oder einer abgeschalteten Verbindung sind keine Aussage über den jetzigen Stand.
        if not new['enabled'] or tenable.ki.origin(old['url']) != tenable.ki.origin(new['url']):
            with database() as db:
                scan_clear(db)
                db.execute('DELETE FROM fetches WHERE source=?', (SCAN,))
            status.setdefault('errors', {}).pop(SCAN, None)
            changed()
    start_scan()


def load_systems():
    """Betroffene Systeme als Kurzfassung mit ihrem dringendsten Fund. Einzelne Funde entstehen erst beim Öffnen, sonst reichte der Speicher
    bei großen Beständen nicht: Ein fehlendes Windows-Update zählt für Hunderte CVEs.
    """
    with database() as db:
        db.row_factory = sqlite3.Row
        cves = {r['cve']: dict(r) for r in db.execute("""SELECT cve,n.score score,epss,catalog.added added,coalesce(catalog.ransom,0) ransom,
            coalesce(catalog.title,name,substr(n.description,1,200)) title,cve IN (SELECT id FROM combined) known FROM (SELECT DISTINCT cve FROM plugin_cves)
            LEFT JOIN n ON n.id=cve LEFT JOIN names ON names.id=cve LEFT JOIN epss ON epss.id=cve LEFT JOIN catalog ON catalog.id=cve""")}
        plugins = {r['id']: dict(r, cves=[], **analysis.impact(r['vector'])) for r in db.execute('SELECT * FROM plugins')}
        for r in db.execute('SELECT plugin,cve FROM plugin_cves'):
            plugins[r['plugin']]['cves'].append(r['cve'])
        systems = {r['id']: dict(r, checks=[]) for r in db.execute('SELECT * FROM systems')}
        for r in db.execute('SELECT system,plugin,severity,port,first,seen FROM hits WHERE plugin IN (SELECT plugin FROM plugin_cves)'):
            systems[r[0]]['checks'].append(tuple(r)[1:])
    data, known = dict(cves=cves, plugins=plugins), {}
    systems = {key: s for key, s in systems.items() if s['checks']}
    for s in systems.values():
        # Gleich gepatchte Systeme haben dieselben Funde. Die Kennzahlen werden je Kombination nur einmal gerechnet.
        key = tuple(sorted(c[:2] for c in s['checks']))
        if key not in known:
            hits = system_hits(data, s['checks'])
            known[key] = dict(level=hits[0]['level'], exploited=sum(bool(h['added']) for h in hits), ransom=sum(bool(h['ransom']) for h in hits),
                              critical=sum((h['score'] or 0)>=9 for h in hits), open=sum(h['open'] for h in hits), total=len(hits)), hits[0]['cve']
        summary, worst = known[key]
        s.update(summary, worst=system_hits(data, s['checks'], worst)[0])
    data['systems'] = sorted(systems.values(), key=lambda s: (-s['level'], not s['ransom'], -(s['acr'] or 0), -s['exploited'], -s['critical'], -s['total'], s['name'] or s['ip']))
    return data


def system_hits(data, checks, only=None):
    """Funde eines Systems je CVE, der dringendste zuerst. Bei mehreren Prüfungen zur selben CVE zählt die schwerste."""
    best = {}
    for check in checks:
        plugin = data['plugins'][check[0]]
        rank = (check[1], plugin['score'] or 0, check[0])
        for cve in [only] if only else plugin['cves']:
            if (not only or cve in plugin['cves']) and (cve not in best or rank>best[cve][0]):
                best[cve] = rank, check, plugin
    hits = []
    for cve, (_, (key, severity, port, first, seen), plugin) in best.items():
        hit = dict(data['cves'][cve], severity=severity, port=port, first=first, seen=seen, plugin=key, plugin_name=plugin['name'], solution=plugin['solution'],
                   how=plugin['how'], effect=plugin['effect'], open=plugin['open'])
        if hit['score'] is None:
            hit['score'] = plugin['score']
        hit.update(title=hit['title'] or plugin['name'], level=analysis.urgency(hit))
        hits.append(hit)
    return sorted(hits, key=lambda h: (h['level'], bool(h['ransom']), h['open'], h['epss'] or 0, h['score'] or 0, h['cve']), reverse=True)


def scan_systems(params):
    offset, q, cve = max(0,int(params.get('page',0)))*30, params.get('q','')[:100].casefold().strip(), params.get('cve','').upper()
    level = int(params.get('level') or 0)
    if level not in (0,1,2,3) or cve and not sources.CVE.fullmatch(cve):
        raise ValueError('Unbekannter Filter')
    if sources.CVE.fullmatch(q):
        q, cve = '', q.upper()  # Als Textsuche träfe die Kennung auch längere Nummern.
    data = cached('systems', load_systems)
    texts = {c for c, info in data['cves'].items() if q in (c+' '+(info['title'] or '')).casefold()} if q else ()
    # Prüfungen, die zur Suche passen. So muss nicht jedes System alle seine CVEs durchgehen.
    fitting = {key for key, p in data['plugins'].items() if (cve in p['cves'] if cve else q in p['name'].casefold() or not texts.isdisjoint(p['cves']))} if cve or q else ()
    chosen = [s for s in data['systems'] if (not level or s['level']==level) and (not cve or any(c[0] in fitting for c in s['checks'])) and
              (not q or any(q in str(s[f] or '').casefold() for f in ('name','ip','os','repository')) or any(c[0] in fitting for c in s['checks']))]
    reported = None
    if cve:
        with database() as db:
            row = db.execute('SELECT hosts FROM scan WHERE cve=?', (cve,)).fetchone()
        reported = row[0] if row else 0
    return dict(total=len(chosen), cve=cve, reported=reported, rows=[
        dict(short(s), worst=system_hits(data, s['checks'], cve)[0]) if cve else short(s) for s in chosen[offset:offset+30]])


def short(system):
    return {k: v for k, v in system.items() if k!='checks'}


def scan_system(params):
    key, data = params['id'], cached('systems', load_systems)
    found = next((s for s in data['systems'] if s['id']==key), None)
    if not found:
        raise LookupError('Dieses System ist im aktuellen Stand nicht mehr enthalten')
    return dict(short(found), hits=system_hits(data, found['checks'])[:300])


def scan_clear(db):
    for table in ('scan','systems','hits','plugins','plugin_cves'):
        db.execute('DELETE FROM '+table)
    db.execute("DELETE FROM meta WHERE key IN ('scan_checked','scan_note')")


def scan_overview(db):
    """Treffer für die Oberfläche: betroffene Systeme, der ganze KEV-Katalog und die CVEs im Zeitfenster."""
    systems = cached('systems', load_systems)['systems']
    fetched = db.execute('SELECT ok,tried,error FROM fetches WHERE source=?', (SCAN,)).fetchone()
    exploited = rows_of(db, """SELECT cve id,severity,findings,scan.hosts,added,product,title,action,ransom,cve IN (SELECT id FROM combined) known,cve IN (SELECT cve FROM plugin_cves) listed
        FROM scan JOIN catalog ON catalog.id=cve ORDER BY ransom DESC,scan.hosts DESC,added DESC""")
    recent = rows_of(db, """SELECT c.id,severity,findings,scan.hosts,score,epss,added,pub,coalesce(title,name,substr(description,1,200)) title,cve IN (SELECT cve FROM plugin_cves) listed
        FROM scan JOIN combined c ON c.id=cve LEFT JOIN epss ON epss.id=c.id LEFT JOIN names ON names.id=c.id
        ORDER BY added IS NOT NULL DESC,coalesce(epss,0)>=.1 DESC,score DESC,scan.hosts DESC""")
    return dict(ok=fetched['ok'] if fetched else None, tried=fetched['tried'] if fetched else None, error=fetched['error'] if fetched else None,
                cves=db.execute('SELECT count(*) FROM scan').fetchone()[0], exploited_total=len(exploited), ransom=sum(bool(r['ransom']) for r in exploited),
                recent_total=len(recent), critical=sum((r['score'] or 0)>=9 for r in recent), exploited=exploited[:200], recent=recent[:100],
                systems=len(systems), levels=[sum(s['level']==n for s in systems) for n in (1,2,3)], hit_ransom=sum(bool(s['ransom']) for s in systems),
                hit_open=sum(bool(s['open']) for s in systems), top=[short(s) for s in systems[:5]], note=get_meta(db, 'scan_note') or '',
                catalog=bool(db.execute('SELECT 1 FROM catalog LIMIT 1').fetchone()))


def scan_state():
    """Für die Oberfläche. Von den Schlüsseln erfährt sie nur, ob sie gespeichert sind."""
    settings = tenable.load(DB.parent)
    return dict(active=tenable.ready(settings), enabled=settings['enabled'], url=settings['url'], days=settings['days'], key=bool(settings['access'] or settings['secret']),
                fingerprint=settings['pin'])


# --- Länder ---------------------------------------------------------------

WORLD = json.loads((ROOT/'world.json').read_text(encoding='utf-8'))
ALIASES = {
    'USA':['US','U.S.','USA','United States','American'],
    'GBR':['UK','U.K.','Britain','British','England','Scotland','United Kingdom'],
    'AUS':['Australian'],'CAN':['Canadian'],'DEU':['German'],'FRA':['French'],
    'IND':['Indian'],'JPN':['Japanese'],'CHN':['China','Chinese'],'ISR':['Israeli'],
    'UKR':['Ukrainian'],'RUS':['Russian','Russia'],'LTU':['Lithuanian'],
    'CZE':['Czech'],'POL':['Polish'],'ESP':['Spanish'],'ITA':['Italian'],
    'MYS':['Malaysian'],'NLD':['Dutch'],'KOR':['South Korea','South Korean'],
    'BRA':['Brazilian'],'IRN':['Iranian'],'NZL':['New Zealand'],
    'PRK':['North Korea','North Korean','DPRK'],'VNM':['Vietnamese'],'BLR':['Belarusian']
}
PATTERNS = {code:re.compile(r'(?<!\w)(?:'+'|'.join(re.escape(n) for n in
            [data[1]]+ALIASES.get(code,[]))+r')(?!\w)')
            for code,data in WORLD.items()}


@lru_cache(maxsize=4096)
def mentions(title):
    return [code for code,pattern in PATTERNS.items() if pattern.search(title)]


@lru_cache(maxsize=4096)
def origins(title):
    return analysis.origins(title, PATTERNS)


# --- Abfragen für die Oberfläche ------------------------------------------

def rows_of(db, statement, args=()):
    return [dict(r) for r in db.execute(statement, args)]


def load_incidents():
    with database() as db:
        db.row_factory = sqlite3.Row
        claims = rows_of(db, 'SELECT c.*,(SELECT state FROM seen s WHERE s.source=c.source AND s.id=c.id) state FROM claims c')
        # Fachbeiträge nennen oft Produkte und Hersteller. Sie belegen keinen Vorfall bei einer Organisation dieses Namens.
        news = rows_of(db, "SELECT r.*,coalesce(sector,'Unbekannt') sector,(SELECT max(state) FROM seen s WHERE s.id=r.title AND s.source IN ("
                       +in_list(RSS)+")) state FROM reports r LEFT JOIN report_meta USING(title) WHERE topic<>'"+ANALYSIS+"'")
    for r in news:
        r['codes'], r['origins'] = mentions(r['title']), origins(r['title'])
    excluded = {w for names in ALIASES.values() for n in names for w in analysis.norm(n).split()}
    excluded |= {w for data in WORLD.values() for w in analysis.norm(data[1]).split()}
    return analysis.bundle(claims, news, excluded)


def incidents():
    return cached('incidents', load_incidents)


def period(params):
    """Zeitfenster aus der Auswahl. „to“ ist der Zeitregler und liegt immer innerhalb der letzten 30 Tage.

    „day“ wählt genau einen Tag: heute, gestern oder ein Datum. Der Tagesverlauf umfasst dann trotzdem das ganze Fenster.
    """
    start, end = window()
    day = params.get('day','')
    if day:
        if day in ('heute','gestern'):
            day = (dt.date.fromisoformat(end)-dt.timedelta(days=day=='gestern')).isoformat()
        day = dt.date.fromisoformat(day).isoformat()
        if not start <= day <= end:
            raise ValueError('Dieser Tag liegt außerhalb der letzten 30 Tage')
        return day, end, day
    days = int(params.get('days','30'))
    if days in (7,14):
        start = (dt.date.fromisoformat(end)-dt.timedelta(days=days-1)).isoformat()
    until = params.get('to') or end
    dt.date.fromisoformat(until)
    return start, end, min(end, max(start, until))


MATCHED = "SELECT ref FROM matches WHERE kind='{}' AND status IN ({})"
STATES = {'all': "'bestaetigt','moeglich'", 'confirmed': "'bestaetigt'", 'possible': "'moeglich'", 'excluded': "'nicht'"}
# Der ungünstigste Befund über alle Watchlist-Einträge zählt.
BEST = """(SELECT status FROM matches m WHERE m.kind='{0}' AND m.ref={1} ORDER BY CASE status
    WHEN 'bestaetigt' THEN 0 WHEN 'moeglich' THEN 1 ELSE 2 END LIMIT 1)"""
CVE_SOURCES = ('CISA','modified','CVE List','Microsoft')
STATE = "(SELECT max(state) FROM seen WHERE id={} AND state<>'' AND source IN ({}))"


def matched(kind, value):
    """Teilabfrage für Treffer der Watchlist. Ein Eintrag gilt nur dann als möglich, wenn kein anderer ihn bestätigt."""
    clause = MATCHED.format(kind, STATES[value])
    if value == 'possible':
        clause += ' AND ref NOT IN ('+MATCHED.format(kind, STATES['confirmed'])+')'
    if value == 'excluded':
        clause += ' AND ref NOT IN ('+MATCHED.format(kind, STATES['all'])+')'
    return clause


def in_list(values):
    return ','.join("'"+v+"'" for v in values)


def query(params):
    snapshot = dict(status, errors=status['errors'].copy(), notes=status.get('notes', {}).copy())
    start,end,until = period(params)
    # Der Tagesverlauf zeigt bei einem einzelnen Tag das ganze Fenster, damit der Tag einzuordnen ist.
    shown = window() if params.get('day') else (start,until)
    kind = params.get('filter','all')
    offset = max(0,int(params.get('page',0)))*30
    q = '%'+params.get('q','')[:100]+'%'
    state = {'':'','new':"='new'",'changed':"='changed'",'any':"<>''"}[params.get('state','')]
    watch = params.get('watch','')
    if watch and watch not in STATES:
        raise ValueError('Unbekannter Filter')
    if kind not in ('all','kev','critical','ransom','news','advisory'):
        raise ValueError('Unbekannter Filter')
    cases = incidents()  # Vor der eigenen Transaktion laden, damit nie zwei Verbindungen verschachtelt sind.
    with database() as db:
        db.row_factory = sqlite3.Row
        db.execute('BEGIN')
        feeds = dict(db.execute('SELECT name,stamp FROM feeds').fetchall())
        base = """ FROM combined c LEFT JOIN epss USING(id) LEFT JOIN names USING(id) WHERE coalesce(added,pub) BETWEEN ? AND ?
                  AND (id LIKE ? OR product LIKE ? OR title LIKE ? OR description LIKE ? OR summary LIKE ? OR name LIKE ?
                       OR id IN (SELECT cve FROM affected WHERE vendor LIKE ? OR product LIKE ? OR vendor||' '||product LIKE ?))"""
        args = [start,until]+[q]*9
        # Alle Filter gelten immer für ihre Gruppe, damit jede Kachel die Zahl zeigt, die ein Klick darauf liefert.
        base += {'':'','9':' AND score>=9','7':' AND score>=7','4':' AND score>=4',
                 'none':' AND score IS NULL'}[params.get('score','')]
        base += {'':'','yes':' AND added IS NOT NULL','no':' AND added IS NULL'}[params.get('kev','')]
        base += {'':'','50':' AND epss>=.5','10':' AND epss>=.1','1':' AND epss>=.01','none':' AND epss IS NULL'}[params.get('epss','')]
        has = ' AND id IN (SELECT cve FROM actions WHERE kind={})'
        base += {'':'','update':has.format("'update'"),'workaround':has.format("'workaround'"),
                 'none':has.replace(' IN ',' NOT IN ').format("'update'")}[params.get('patch','')]
        if watch:
            base += ' AND id IN ('+matched('cve', watch)+')'
        base += {'':'','found':' AND id IN (SELECT cve FROM scan)'}[params.get('scan','')]
        if state:
            base += ' AND id IN (SELECT id FROM seen WHERE state'+state+' AND source IN ('+in_list(CVE_SOURCES)+'))'
        if params.get('vendor'):
            key = analysis.vendor_key(params['vendor'][:100])
            names = [r[0] for r in db.execute('SELECT DISTINCT vendor FROM affected') if analysis.vendor_key(r[0])==key]
            base += ' AND id IN (SELECT cve FROM affected WHERE vendor IN ('+','.join('?'*len(names))+'))'
            args += names
        counts = db.execute('SELECT count(*),sum(added IS NOT NULL),sum(score>=9),sum(ransom)'+base,args).fetchone()
        counts = [x or 0 for x in counts]
        publishers = [r[0] for r in db.execute('SELECT DISTINCT source FROM reports WHERE day BETWEEN ? AND ? ORDER BY source COLLATE NOCASE',(start,until))]
        news = """ FROM reports LEFT JOIN report_meta USING(title) WHERE day BETWEEN ? AND ? AND (title LIKE ? OR source LIKE ? OR topic LIKE ?)"""
        values=[*shown,*args[2:5]]
        if kind=='news' and params.get('source'):
            news+=' AND source=?'
            values.append(params['source'])
        if watch and watch!='excluded':
            news += ' AND title IN ('+matched('report', watch)+')'
        if state:
            news += ' AND title IN (SELECT id FROM seen WHERE state'+state+' AND source IN ('+in_list(RSS)+'))'
        country=params.get('country','')
        layer=params.get('layer') or 'mention'
        located={'mention':mentions,'origin':origins,'incident':mentions}
        articles,topics,sectors,news_daily,around=[],Counter(),Counter(),Counter(),Counter()
        topic,sector=params.get('topic',''),params.get('sector','')
        # „!Analyse“ blendet ein Thema aus, hier die Fachbeiträge ohne Vorfall.
        on_topic=lambda r: not topic or (r['topic']!=topic[1:] if topic.startswith('!') else r['topic']==topic)
        for r in db.execute("SELECT reports.*,published,coalesce(sector,'Unbekannt') sector,"+BEST.format('report','title')+' watch,'
                            +STATE.format('title',in_list(RSS))+' state'+news+' ORDER BY day DESC,published DESC,title',values):
            codes=located[layer](r['title'])
            # Für die Karte beim Aufschlüsseln: alle Länder, auch wenn gerade eines gewählt ist.
            if start<=r['day']<=until and on_topic(r) and (not sector or r['sector']==sector):
                around.update(codes)
            if country and country not in codes and not (country=='none' and not codes):
                continue
            if on_topic(r) and (not sector or r['sector']==sector):
                news_daily[r['day']]+=1
            if not start<=r['day']<=until:
                continue
            # Jede Verteilung ignoriert ihren eigenen Filter, damit die übrigen Werte wählbar bleiben.
            topics[r['topic']]+=not sector or r['sector']==sector
            sectors[r['sector']]+=on_topic(r)
            if on_topic(r) and (not sector or r['sector']==sector):
                articles.append(dict(r,codes=mentions(r['title']),origins=origins(r['title']),place=codes))
        if layer=='incident':
            # Nur Orte, die eine Quelle ausdrücklich angibt. Aus Überschriften abgeleitete Länder zählen hier nicht.
            locations=Counter(i['country'] for i in cases if i['status']!='behauptet' and i['country_origin']=='Angabe der Quelle' and start<=i['day']<=until)
        else:
            locations=Counter(code for r in articles for code in r['place'])
        counts.append(len(articles))
        advisory = """ FROM advisories WHERE substr(updated,1,10) BETWEEN ? AND ? AND (id LIKE ? OR title LIKE ? OR summary LIKE ? OR source LIKE ?
                      OR id IN (SELECT ref FROM links WHERE kind='advisory' AND cve LIKE ?))"""
        advisory_args=[start,until]+[q]*5
        for field in ('severity',)+(('source',) if kind=='advisory' else ()):
            if params.get(field):
                advisory+=' AND '+field+'=?'
                advisory_args.append(params[field])
        if watch and watch!='excluded':
            advisory += ' AND id IN ('+matched('advisory', watch)+')'
        if state:
            advisory += ' AND id IN (SELECT id FROM seen WHERE state'+state+' AND source=advisories.source)'
        advisory_count = db.execute('SELECT count(*)'+advisory,advisory_args).fetchone()[0]
        filters = {'all':'1','kev':'added IS NOT NULL','critical':'score>=9','ransom':'ransom=1','news':None}
        assessed = db.execute('SELECT max(epss_day) FROM epss').fetchone()[0]
        if kind=='news':
            total = len(articles)
            daily = news_daily
            rows = articles[offset:offset+30]
        elif kind=='advisory':
            total = advisory_count
            daily = dict(db.execute('SELECT substr(updated,1,10),count(*)'+advisory+' GROUP BY 1',[*shown,*advisory_args[2:]]).fetchall())
            rows = rows_of(db,'SELECT *,'+BEST.format('advisory','id')+' watch,(SELECT max(state) FROM seen WHERE seen.id=advisories.id AND '
                           'seen.source=advisories.source) state'+advisory+' ORDER BY updated DESC,id LIMIT 30 OFFSET ?',advisory_args+[offset])
            for r in rows:
                r['cves']=[x[0] for x in db.execute("SELECT cve FROM links WHERE kind='advisory' AND ref=? ORDER BY cve",(r['id'],))]
        else:
            total = counts[list(filters).index(kind)]
            daily = dict(db.execute('SELECT coalesce(added,pub),count(*)'+base+
                                    ' AND '+filters[kind]+' GROUP BY 1',[*shown,*args[2:]]).fetchall())
            order = {'':'','score':'score DESC,','epss':'epss DESC,'}[params.get('sort','')]
            rows = rows_of(db,'SELECT c.*,name,epss,percentile,epss_day,'+BEST.format('cve','c.id')+' watch,'+STATE.format('c.id',in_list(CVE_SOURCES))+
                " state,(SELECT min(CASE kind WHEN 'update' THEN 1 WHEN 'workaround' THEN 2 ELSE 3 END) FROM actions WHERE cve=c.id) patch,(SELECT hosts FROM scan WHERE cve=c.id) hosts"+
                base+' AND '+filters[kind]+' ORDER BY '+order+
                'coalesce(added,pub) DESC, added IS NOT NULL DESC, score DESC,id LIMIT 30 OFFSET ?',args+[offset])
        result = dict(total=total,rows=rows,locations=locations,around=around,located=sum(bool(r['place']) for r in articles),publishers=publishers,
                      counts=counts,advisory_count=advisory_count,feeds=feeds,start=shown[0],end=end,to=until,day=start if params.get('day') else None,daily=daily,topics=dict(topics.most_common()),
                      sectors=dict(sectors.most_common()),all_sectors=analysis.SECTORS,epss_day=assessed,sources=SOURCES,next=next_sync(),ai=ai_progress(),**snapshot)
    if country and country!='none':
        near=[i for i in cases if i['country']==country and start<=i['day']<=until]
        titles={r['title']:r['day'] for r in cached('news',load_news) if start<=r['day']<=until}
        result['country_info']=dict(mentions=sum(country in mentions(t) for t in titles),origins=sum(country in origins(t) for t in titles),
            reported=sum(i['status']!='behauptet' for i in near),claimed=sum(i['status']=='behauptet' for i in near),
            daily=Counter(day for t,day in titles.items() if country in mentions(t)),
            incident_daily=Counter(i['day'] for i in near))
    return result


def load_news():
    with database() as db:
        db.row_factory = sqlite3.Row
        return rows_of(db,'SELECT title,day FROM reports')


def ransomware(params):
    """Ransomware-Radar: gebündelte Vorfälle mit Filtern nach Gruppe, Branche, Land und Belegstatus."""
    start, end, until = period(params)
    offset = max(0,int(params.get('page',0)))*30
    q = analysis.norm(params.get('q','')[:100])
    shown = window() if params.get('day') else (start,until)
    every = [i for i in incidents() if shown[0]<=i['day']<=shown[1]]
    pool = [i for i in every if start<=i['day']<=until]
    facets = dict(groups=Counter(g for i in pool for g in i['groups']).most_common(), sectors=Counter(i['sector'] for i in pool).most_common(),
                  countries=Counter(i['country'] for i in pool if i['country']).most_common())
    group, sector, country, state, news = (params.get(k,'') for k in ('group','sector','country','status','state'))
    if news not in ('','new','changed','any') or state not in ('','behauptet','berichtet','bestaetigt','belegt'):
        raise ValueError('Unbekannter Filter')
    anywhere = [i for i in every if (not group or group in i['groups']) and (not sector or sector==i['sector']) and (not state or state==i['status'] or state=='belegt' and i['status']!='behauptet') and
                (not news or news==i['state'] or news=='any' and i['state']) and
                (not q or q in analysis.norm(' '.join([i['victim'],*i['groups'],*(r['title'] for r in i['reports'])])))]
    matching = [i for i in anywhere if not country or country==i['country'] or country=='none' and not i['country']]
    chosen = [i for i in matching if start<=i['day']<=until]
    return dict(total=len(chosen),rows=chosen[offset:offset+30],start=shown[0],end=end,to=until,day=start if params.get('day') else None,
                locations=Counter(i['country'] for i in chosen if i['country']),located=sum(bool(i['country']) for i in chosen),
                daily=Counter(i['day'] for i in matching),daily_reported=Counter(i['day'] for i in matching if i['status']!='behauptet'),
                around=Counter(i['country'] for i in anywhere if i['country'] and start<=i['day']<=until),statuses=Counter(i['status'] for i in chosen),
                groups=Counter(g for i in chosen for g in i['groups']).most_common(12),
                sectors=Counter(i['sector'] for i in chosen).most_common(),sources=sum(len(i['sources'])+len(i['reports']) for i in chosen),facets=facets)


def cve_rows(db, condition, args=()):
    """CVEs samt EPSS, Watchlist-Befund und Maßnahmen für Briefing und Auswertung."""
    rows = rows_of(db, 'SELECT c.*,name,epss,percentile,previous,epss_day,(SELECT hosts FROM scan WHERE cve=c.id) hosts,'+BEST.format('cve','c.id')+
                   ' watch FROM combined c LEFT JOIN epss USING(id) LEFT JOIN names USING(id) WHERE '+condition, args)
    for r in rows:
        r['actions'] = rows_of(db, 'SELECT kind,text,url,source FROM actions WHERE cve=?', (r['id'],))
        # Verknüpfte Hinweise sind ein Beleg, auch wenn sie keine Einzelmaßnahme nennen. Hersteller stehen vor Behörden.
        r['actions'] += rows_of(db, """SELECT 'advisory' kind,title text,url,source FROM advisories WHERE id IN
            (SELECT ref FROM links WHERE kind='advisory' AND cve=?) ORDER BY source NOT IN ('Cisco','Fortinet'),updated DESC""", (r['id'],))
        r['products'] = rows_of(db, 'SELECT vendor,product,data FROM affected WHERE cve=?', (r['id'],))
    return rows


def label(r):
    return r['title'] or r['name'] or sources.text(r['description'], 160) or r['id']


def fresh_sources(db):
    """Quellen, deren letzter erfolgreicher Abruf höchstens drei Tage her ist."""
    limit = (dt.datetime.now(dt.timezone.utc)-dt.timedelta(days=3)).strftime('%Y-%m-%dT%H:%M:%SZ')
    return {r[0] for r in db.execute('SELECT source FROM fetches WHERE ok>?', (limit,))}


def threat_facts(db):
    start, end = window()
    week = (dt.date.fromisoformat(end)-dt.timedelta(days=6)).isoformat()
    one = lambda statement, *args: db.execute(statement, args).fetchone()[0]
    pair = lambda table, column, extra='': (one(f'SELECT count(*) FROM {table} WHERE {column}>=?{extra}', week),
                                            one(f'SELECT count(*) FROM {table} WHERE {column}>=? AND {column}<?{extra}', start, week))
    fresh = fresh_sources(db)
    relevant = [i for i in incidents()]
    watch = {}
    for name, condition in (('kev', 'ref IN (SELECT id FROM k)'), ('critical', 'ref IN (SELECT id FROM n WHERE score>=9)')):
        for state, clause in (('confirmed', matched('cve','confirmed')), ('possible', matched('cve','possible'))):
            watch[name+'_'+state] = one('SELECT count(DISTINCT ref) FROM ('+clause+') WHERE '+condition)
    return dict(kev7=one('SELECT count(*) FROM k WHERE added>=?', week), epss10=one('SELECT count(*) FROM epss WHERE epss>=.1'),
                critical=pair('n','pub',' AND score>=9'), news=pair('reports','day'," AND topic IN ('Angriff','Ausnutzung')"),
                ransom=(sum(i['day']>=week for i in relevant), sum(start<=i['day']<week for i in relevant)),
                fresh=dict(kev='CISA' in fresh, epss='FIRST EPSS' in fresh, critical='modified' in fresh,
                           news='Google News' in fresh, ransom=bool(fresh & {'ransomware.live','RansomLook'})),
                scan_kev=one('SELECT count(*) FROM scan WHERE hosts>0 AND cve IN (SELECT id FROM k)'),
                watch=dict(entries=one('SELECT count(*) FROM watch'), **watch))


def watch_metrics(db):
    """Vier Kennzahlen der Watchlist. Mögliche und bestätigte Treffer werden getrennt gezählt."""
    result = {}
    everything = matched('cve','all')
    for name, condition in (('critical','id IN (SELECT id FROM n WHERE score>=9)'), ('kev','id IN (SELECT id FROM k)'),
                            ('updates',"id IN (SELECT cve FROM actions WHERE kind='update')")):
        ids = [r[0] for r in db.execute(f'SELECT DISTINCT ref AS id FROM ({everything}) JOIN combined ON combined.id=ref WHERE {condition}')]
        marks = ','.join('?'*len(ids)) if len(ids) < 900 else None
        confirmed = {r[0] for r in db.execute(matched('cve','confirmed'))}
        no_version = {r[0] for r in db.execute("SELECT ref FROM matches WHERE kind='cve' AND reason LIKE 'Keine Version%' OR reason LIKE 'Nur der Hersteller%'")}
        result[name] = dict(total=len(ids), confirmed=len(confirmed & set(ids)), no_version=len((no_version-confirmed) & set(ids)))
    new = changes(db, True, 0)
    result['new'] = dict(total=new['total'], confirmed=new['confirmed'], no_version=0)
    return result


KINDS = [('cve', CVE_SOURCES), ('advisory', ('GitHub Advisories','Cisco','Fortinet','BSI / CERT-Bund','CERT-EU','CERT.at')), ('report', tuple(RSS)),
         ('claim', ('ransomware.live','RansomLook')), ('breach', ('Have I Been Pwned',))]


def changes(db, only_watch, limit=200):
    """Neue und geänderte Meldungen der letzten 24 Stunden, ohne Doppelzählung über Quellen hinweg."""
    found = {}
    for kind, names in KINDS:
        best = BEST.format(kind, 's.id')
        for r in db.execute(f"SELECT id,source,state,{best} watch FROM seen s WHERE state<>'' AND source IN ({in_list(names)})"):
            if only_watch and r['watch'] not in ('bestaetigt','moeglich'):
                continue
            item = found.setdefault((kind, r['id']), dict(kind=kind, id=r['id'], state=r['state'], watch=r['watch'], sources=[]))
            item['sources'].append(r['source'])
            item['state'] = max(item['state'], r['state'])
    items = [i for i in found.values() if i['state']=='new']
    shown = list(found.values())
    details = {}
    if limit:
        for r in db.execute('SELECT c.id,coalesce(added,pub) day,coalesce(title,name,substr(description,1,200)) title,score,epss,added FROM combined c '
                            'LEFT JOIN names USING(id) LEFT JOIN epss USING(id)'):
            details['cve', r['id']] = dict(r)
        for r in db.execute('SELECT id,updated day,title,url,severity FROM advisories'):
            details['advisory', r['id']] = dict(r)
        for r in db.execute('SELECT title id,coalesce(published,day) day,title,url FROM reports LEFT JOIN report_meta USING(title)'):
            details['report', r['id']] = dict(r)
        for r in db.execute("SELECT id,discovered day,victim||' · '||grp title,url FROM claims"):
            details['claim', r['id']] = dict(r)
        for r in db.execute('SELECT id,added day,title,url FROM breaches'):
            details['breach', r['id']] = dict(r)
        shown = [dict(i, **details[i['kind'], i['id']]) for i in shown if (i['kind'], i['id']) in details]
        order = {'cve': 3, 'advisory': 2, 'report': 1, 'breach': 1, 'claim': 0}
        shown.sort(key=lambda i: ({'bestaetigt': 2, 'moeglich': 1}.get(i['watch'], 0), i['state']=='new', bool(i.get('added')),
                                  i.get('epss') or 0, i.get('score') or 0, order[i['kind']], i['day'] or ''), reverse=True)
    return dict(total=len(items), confirmed=sum(i['watch']=='bestaetigt' for i in items), changed=sum(i['state']=='changed' for i in found.values()),
                by_kind=Counter(i['kind'] for i in items), listed=len(shown), items=shown[:limit])


def zero_days(db):
    """Nur dokumentierte Fälle. Jeder Eintrag nennt mindestens einen Beleg."""
    evidence = defaultdict(list)
    for r in db.execute("SELECT cve,text,url,source FROM flags WHERE kind='zeroday'"):
        evidence[r['cve']].append(dict(text=r['text'], url=r['url'], source=r['source']))
    for r in db.execute('SELECT id,added,pub FROM combined WHERE added IS NOT NULL AND pub IS NOT NULL AND added<=date(pub,\'+1 day\')'):
        evidence[r['id']].append(dict(text='Spätestens am Tag nach der Veröffentlichung im KEV-Katalog', source='CISA',
                                      url='https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext='+r['id']))
    pattern = re.compile(r'\b(?:zero|0)-?days?\b', re.I)
    for r in db.execute("SELECT cve,title,summary,url,source FROM links JOIN advisories ON ref=advisories.id WHERE links.kind='advisory' AND "
                        "(title||summary LIKE '%zero%day%' OR title||summary LIKE '%0-day%')"):
        if pattern.search(r['title']+' '+r['summary']):
            evidence[r['cve']].append(dict(text='Als Zero-Day bezeichnet: '+r['title'], url=r['url'], source=r['source']))
    # Ein Bericht belegt nur dann eine bestimmte CVE, wenn er genau eine nennt.
    headlines = []
    for r in db.execute("SELECT title,day,url,source,(SELECT group_concat(cve) FROM links WHERE kind='report' AND ref=title) ids FROM reports "
                        "ORDER BY day DESC"):
        if pattern.search(r['title']):
            ids = (r['ids'] or '').split(',') if r['ids'] else []
            if len(ids) == 1:
                evidence[ids[0]].append(dict(text='Als Zero-Day bezeichnet: '+r['title'], url=r['url'], source=r['source']))
            else:
                headlines.append(dict(title=r['title'], day=r['day'], url=r['url'], source=r['source']))
    rows = []
    ids = sorted(evidence)
    for r in cve_rows(db, 'c.id IN ({})'.format(','.join('?'*len(ids))), ids) if ids else []:
        action = next((a for a in r['actions'] if a['kind']=='update' and a['url']), None)
        rows.append(dict(id=r['id'], title=label(r), pub=r['pub'], added=r['added'], score=r['score'], epss=r['epss'], watch=r['watch'],
                         evidence=evidence[r['id']], patch=action))
    return sorted(rows, key=lambda r: (r['pub'] or '', r['id']), reverse=True), headlines


def heatmap(db):
    start, end = window()
    first = dt.date.fromisoformat(start)
    days = [(first+dt.timedelta(days=i)).isoformat() for i in range(30)]
    count = lambda statement: dict(db.execute(statement+' GROUP BY 1').fetchall())
    rows = [('CVEs veröffentlicht', count('SELECT pub,count(*) FROM n')), ('Davon kritisch', count('SELECT pub,count(*) FROM n WHERE score>=9')),
            ('KEV-Aufnahmen', count('SELECT added,count(*) FROM k')),
            ('Sicherheitshinweise', count('SELECT substr(updated,1,10),count(*) FROM advisories')),
            ('Ransomware-Vorfälle', Counter(i['first'] for i in incidents())),
            ('Datenpannen', count('SELECT substr(added,1,10),count(*) FROM breaches'))]
    rows += [('Berichte: '+topic, count("SELECT day,count(*) FROM reports WHERE topic='"+topic+"'")) for topic in [*(t for t, _ in TOPICS), ANALYSIS]]
    return dict(days=days, rows=[dict(name=name, values=[values.get(d,0) for d in days]) for name, values in rows])


def source_status(db):
    fetches = {r['source']: dict(r) for r in db.execute('SELECT * FROM fetches')}
    feeds = dict(tuple(r) for r in db.execute('SELECT name,stamp FROM feeds'))
    counts = defaultdict(Counter)
    for r in db.execute("SELECT source,state,count(*) c FROM seen WHERE state<>'' GROUP BY 1,2"):
        counts[r['source']][r['state']] = r['c']
    empty = dict(ok=None, previous=None, tried=None, error=None)
    return [dict(fetches.get(name, empty), source=name, stamp=feeds.get(name), new=counts[name]['new'], changed=counts[name]['changed'],
                 note=status.get('notes', {}).get(name)) for name in SOURCES]


def build_overview():
    incidents()
    cached('systems', load_systems)
    with database() as db:
        db.row_factory = sqlite3.Row
        db.execute('BEGIN')
        cases, headlines = zero_days(db)
        ranking = [tuple(r) for r in db.execute("""SELECT DISTINCT n.id,vendor,k.id IS NOT NULL FROM n JOIN affected ON cve=n.id LEFT JOIN k ON k.id=n.id
                                                   WHERE score>=9 AND vendor<>''""")]
        critical = db.execute('SELECT count(*) FROM n WHERE score>=9').fetchone()[0]
        ticker = rows_of(db, """SELECT 'report' kind,title id,title,source,url,published at,day FROM reports LEFT JOIN report_meta USING(title)
            UNION ALL SELECT 'advisory',id,title,source,url,updated,substr(updated,1,10) FROM advisories WHERE severity IN ('kritisch','hoch')
            UNION ALL SELECT 'breach',id,'Datenpanne: '||title,'Have I Been Pwned',url,added,substr(added,1,10) FROM breaches
            ORDER BY day DESC,at DESC LIMIT 25""")
        briefing = db.execute('SELECT data FROM briefings ORDER BY created DESC LIMIT 1').fetchone()
        start, end = window()
        return dict(start=start, end=end, threat=analysis.threat(threat_facts(db)), metrics=watch_metrics(db),
                    watch=rows_of(db, """SELECT watch.*,(SELECT count(*) FROM matches WHERE watch=watch.id AND kind='cve' AND status='bestaetigt') confirmed,
                        (SELECT count(*) FROM matches WHERE watch=watch.id AND kind='cve' AND status='moeglich') possible,
                        (SELECT count(*) FROM matches WHERE watch=watch.id AND kind='cve' AND status='nicht') excluded,
                        (SELECT count(*) FROM matches WHERE watch=watch.id AND kind<>'cve' AND status<>'nicht') mentions
                        FROM watch ORDER BY vendor,product,version"""),
                    changes=changes(db, False), watch_changes=changes(db, True), briefing=json.loads(briefing[0]) if briefing else None,
                    ticker=ticker, heatmap=heatmap(db), vendors=analysis.vendor_ranking(ranking),
                    vendors_missing=critical-len({r[0] for r in ranking}), critical=critical, zero_days=cases, zero_headlines=headlines[:20],
                    breaches=rows_of(db, 'SELECT b.*,(SELECT state FROM seen WHERE seen.id=b.id AND source=?) state FROM breaches b ORDER BY added DESC', ('Have I Been Pwned',)),
                    scan=scan_overview(db),
                    fetches=source_status(db))


def overview(params):
    return dict(cached('overview', build_overview), job=status['job'], ai=ai_state(), tenable=scan_state())


def cve(params):
    key = params['id'].upper()
    if not sources.CVE.fullmatch(key):
        raise ValueError('Ungültige CVE-Kennung')
    with database() as db:
        db.row_factory = sqlite3.Row
        rows = cve_rows(db, 'c.id=?', (key,))
        if not rows:
            raise LookupError('CVE nicht im Zeitraum')
        r = rows[0]
        r['versions'] = [dict(vendor=p['vendor'], product=p['product'], ranges=analysis.describe(json.loads(p['data'])['ranges']))
                         for p in r.pop('products')]
        r['actions'] = [a for a in r['actions'] if a['kind']!='advisory' or a['source'] in ('NVD','CVE List')]
        r['flags'] = rows_of(db, 'SELECT kind,text,url,source FROM flags WHERE cve=?', (key,))
        r['advisories'] = rows_of(db, """SELECT id,source,title,url,updated,severity FROM advisories WHERE id IN
            (SELECT ref FROM links WHERE kind='advisory' AND cve=?) ORDER BY updated DESC""", (key,))
        r['reports'] = rows_of(db, "SELECT title,url,source,day FROM reports WHERE title IN (SELECT ref FROM links WHERE kind='report' AND cve=?)", (key,))
        r['matches'] = rows_of(db, """SELECT status,reason,vendor,product,version FROM matches JOIN watch ON watch.id=matches.watch
            WHERE kind='cve' AND ref=?""", (key,))
        r['changes'] = rows_of(db, "SELECT source,state FROM seen WHERE id=? AND state<>''", (key,))
        return r


# --- Briefing -------------------------------------------------------------

def plural(n, one, many):
    return '{} {}'.format('{:,}'.format(n).replace(',', '.'), one if n == 1 else many)


def affected_names(db, r):
    """Bis zu drei Produktnamen. Produkte aus der Watchlist stehen vorn."""
    entries = rows_of(db, "SELECT vendor,product,version FROM watch WHERE id IN (SELECT watch FROM matches WHERE kind='cve' AND ref=? AND status<>'nicht')", (r['id'],))
    own = lambda p: any((analysis.match_product(w, p['vendor'], p['product'], p['data']) or ('nicht',))[0]!='nicht' for w in entries)
    names = {analysis.full_name(p['vendor'], p['product']): own(p) for p in r['products']}
    return sorted(names, key=lambda n: (not names[n], n))[:3]


def build_briefing():
    """Zusammenfassung nach festen Regeln aus den gespeicherten Daten. Jede Empfehlung trägt eine Quelle."""
    changed()
    incidents()
    cached('systems', load_systems)
    with database() as db:
        db.row_factory = sqlite3.Row
        db.execute('BEGIN')
        level = analysis.threat(threat_facts(db))
        metrics, news = watch_metrics(db), changes(db, False, 0)
        entries = db.execute('SELECT count(*) FROM watch').fetchone()[0]
        start, end = window()
        week = (dt.date.fromisoformat(end)-dt.timedelta(days=6)).isoformat()
        pool = cve_rows(db, """c.id IN (SELECT id FROM k) OR score>=7 AND c.id IN ({0}) OR epss>=.1 AND (score>=7 OR c.id IN ({0}))
                              OR c.id IN (SELECT cve FROM scan) AND (score>=7 OR epss>=.1)"""
                        .format(matched('cve','all')))
        # Ältere ausgenutzte Schwachstellen stehen nicht im Zeitfenster. Auf eigenen Systemen gehören sie trotzdem nach oben.
        pool += [dict(r, score=None, epss=None, watch=None, pub=None, actions=[], products=[]) for r in rows_of(db, """SELECT catalog.*,hosts FROM scan
                 JOIN catalog ON catalog.id=cve WHERE cve NOT IN (SELECT id FROM combined)""")]

        def entry(r):
            advice, note, url = analysis.recommend(r)
            finding = db.execute("SELECT reason FROM matches WHERE kind='cve' AND ref=? AND status=? LIMIT 1", (r['id'], r['watch'])).fetchone()
            versions = '; '.join(filter(None, (analysis.describe(json.loads(p['data'])['ranges'], 3) for p in r['products'][:2]))) if len(r['products']) < 3 else ''
            return dict(id=r['id'], title=label(r), products=affected_names(db, r) or
                        ([r['product']] if r['product'] else []), why=analysis.why(r), advice=advice, note=sources.text(note, 220), url=url,
                        watch=r['watch'], score=r['score'], epss=r['epss'], added=r['added'], pub=r['pub'], hosts=r['hosts'],
                        finding=finding[0] if finding else '', versions=sources.text(versions, 220))

        updates = [entry(r) for r in sorted(pool, key=analysis.priority, reverse=True)[:8]]
        # Eigene Rangliste für die KI, damit die Auswahl nichts über Scan-Ergebnisse verrät.
        own_first = [entry(r) for r in sorted((r for r in pool if r['watch'] in ('bestaetigt','moeglich')), key=lambda r: analysis.priority(dict(r, hosts=None)), reverse=True)[:8]]
        points = []
        if news['total'] or news['changed']:
            kinds = news['by_kind']
            points.append(dict(text='In den letzten 24 Stunden: {}, {}, {}, {} und {} neu, dazu {}.'.format(
                plural(kinds['cve'],'CVE','CVEs'), plural(kinds['advisory'],'Sicherheitshinweis','Sicherheitshinweise'),
                plural(kinds['report'],'Bericht','Berichte'), plural(kinds['claim'],'Ransomware-Meldung','Ransomware-Meldungen'),
                plural(kinds['breach'],'Datenpanne','Datenpannen'),
                plural(news['changed'],'geänderte Meldung','geänderte Meldungen')), url='', source=''))
        else:
            first = not db.execute('SELECT 1 FROM fetches WHERE previous IS NOT NULL').fetchone()
            points.append(dict(text='Der Vergleichsstand wurde gerade angelegt. Neue Meldungen erscheinen ab dem nächsten Abruf.' if first else
                               'In den letzten 24 Stunden gab es keine neuen Meldungen.', url='', source=''))
        recent = db.execute('SELECT count(*),sum(ransom) FROM k WHERE added>=?', (week,)).fetchone()
        points.append(dict(text='CISA hat in den letzten 7 Tagen {} als ausgenutzt bestätigt, davon {} mit Ransomware-Bezug.'.format(
            plural(recent[0],'Schwachstelle','Schwachstellen'), recent[1] or 0), url='https://www.cisa.gov/known-exploited-vulnerabilities-catalog', source='CISA KEV'))
        for r in rows_of(db, """SELECT title,url,source FROM advisories WHERE severity='kritisch' AND source IN ('BSI / CERT-Bund','CERT-EU','CERT.at')
                                ORDER BY updated DESC LIMIT 3"""):
            points.append(dict(text='Kritische Warnung: '+r['title'], url=r['url'], source=r['source']))
        week_cases = [i for i in incidents() if i['day']>=week]
        german = [i for i in week_cases if i['country']=='DEU']
        if week_cases:
            points.append(dict(text='{} in 7 Tagen, davon {} mit Bezug zu Deutschland. {} davon sind unbestätigte Behauptungen der Gruppen.'.format(
                plural(len(week_cases),'gemeldeter Ransomware-Vorfall','gemeldete Ransomware-Vorfälle'), len(german),
                sum(i['status']=='behauptet' for i in week_cases)), url='https://www.ransomware.live/', source='Ransomware.live, RansomLook, Medien'))
        scanned = scan_overview(db)
        if scanned['ok']:
            points.append(dict(text='Eigene Systeme laut Tenable (Stand {}): '.format('.'.join(reversed(scanned['ok'][:10].split('-'))))+(analysis.scan_gap(scanned) or
                '{} mit bestätigt ausgenutzten Schwachstellen, davon {} mit Ransomware-Bezug, {} weitere mit dringenden Funden.'.format(
                scanned['levels'][2], scanned['hit_ransom'], scanned['levels'][1]))+(' Unvollständig: '+scanned['note']+'.' if scanned['note'] else '')+
                (' Der letzte Abgleich ist gescheitert.' if scanned['error'] else ''), url='', source=''))
        leaks = rows_of(db, 'SELECT title,accounts FROM breaches WHERE added>=? ORDER BY accounts DESC', (week,))
        if leaks:
            points.append(dict(text='{} in 7 Tagen in den Katalog aufgenommen, die größte: {} mit {}.'.format(plural(len(leaks),'Datenpanne','Datenpannen'),
                leaks[0]['title'], plural(leaks[0]['accounts'],'Konto','Konten')), url='https://haveibeenpwned.com/PwnedWebsites', source='Have I Been Pwned'))
        daily = json.loads(get_meta(db, 'cert_at_daily') or 'null')
        if daily and daily['day'] >= (dt.date.fromisoformat(end)-dt.timedelta(days=4)).isoformat():
            points.append(dict(text='Tagesbericht vom {}{}'.format('.'.join(reversed(daily['day'].split('-'))), ': '+'; '.join(daily['titles']) if daily['titles'] else ''),
                               url=daily['url'], source='CERT.at'))
        products = []
        for r in rows_of(db, """SELECT watch.id,vendor,product,version,sum(status='bestaetigt') confirmed,sum(status='moeglich') possible,
                sum(status<>'nicht' AND ref IN (SELECT id FROM k)) kev,sum(status<>'nicht' AND ref IN (SELECT id FROM n WHERE score>=9)) critical
                FROM watch LEFT JOIN matches ON matches.watch=watch.id AND kind='cve' GROUP BY watch.id ORDER BY kev DESC,confirmed DESC,critical DESC"""):
            r = {k: v or 0 if k in ('confirmed','possible','kev','critical') else v for k, v in r.items()}
            products.append(dict(r, name=' '.join(filter(None, (r['vendor'], r['product'], r['version'])))))
        observe = []
        for r in cve_rows(db, "epss>=.1 AND added IS NULL ORDER BY epss DESC LIMIT 3"):
            observe.append(dict(text='{}: Ausnutzung wahrscheinlich, aber nicht im KEV-Katalog (EPSS {}). {}'.format(r['id'], analysis.percent(r['epss']), label(r)),
                                url='https://nvd.nist.gov/vuln/detail/'+r['id'], source='FIRST EPSS, NVD'))
        for r in cve_rows(db, 'previous IS NOT NULL AND epss-previous>=.1 ORDER BY epss-previous DESC LIMIT 2'):
            observe.append(dict(text='{}: EPSS seit der letzten Bewertung von {} auf {} gestiegen'.format(r['id'], analysis.percent(r['previous']), analysis.percent(r['epss'])),
                                url='https://nvd.nist.gov/vuln/detail/'+r['id'], source='FIRST EPSS'))
        for r in rows_of(db, "SELECT DISTINCT cve,text,url,source FROM flags WHERE kind IN ('zeroday','exploited') AND cve NOT IN (SELECT id FROM k) "
                             "AND cve IN (SELECT id FROM n) ORDER BY cve DESC LIMIT 3"):
            observe.append(dict(text='{}: {}, noch nicht im KEV-Katalog'.format(r['cve'], r['text']), url=r['url'], source=r['source']))
        for r in rows_of(db, 'SELECT title,url,source FROM advisories WHERE unpatched=1 ORDER BY updated DESC LIMIT 3'):
            observe.append(dict(text='Ohne Update laut BSI: '+r['title'], url=r['url'], source=r['source']))
        fetches = source_status(db)
        fetched = sorted(f['ok'] for f in fetches if f['ok'])
        return dict(created=now(), data_from=fetched[0], data_to=fetched[-1], start=start, end=end, threat=level, metrics=metrics, watch_entries=entries, points=points, products=products,
                    updates=updates, watch_updates=own_first, observe=observe, zero_days=len(zero_days(db)[0]),
                    sources=[dict(source=f['source'], ok=f['ok'], error=f['error']) for f in fetches])


def save_briefing():
    with database() as db:
        if not db.execute('SELECT 1 FROM fetches WHERE ok IS NOT NULL AND source<>?',(SCAN,)).fetchone():
            return
    data = build_briefing()
    with database() as db:
        # Je Tag genügt der letzte Stand, sonst kämen bei 15 Minuten Abstand täglich fast hundert dazu.
        db.execute('DELETE FROM briefings WHERE substr(created,1,10)=?', (data['created'][:10],))
        db.execute('INSERT INTO briefings VALUES(?,?)', (data['created'], json.dumps(data, ensure_ascii=False)))
    changed()


def report_pdf(params):
    kind = params.get('kind','technik')
    if kind not in ('leitung','technik'):
        raise ValueError('Unbekannte Fassung')
    data = overview({})
    if not data['briefing']:
        raise LookupError('Noch kein Briefing vorhanden. Bitte zuerst aktualisieren.')
    return pdf.briefing(data['briefing'], data, kind)


# --- KI-Zusammenfassungen -------------------------------------------------

AI_TASKS = {
    'uebersicht': 'Fasse die Bedrohungslage der letzten 7 Tage zusammen: Was ist auffällig, welche Schwachstellen werden ausgenutzt?',
    'meldungen': 'Fasse die neuesten Berichte und kritischen Sicherheitshinweise zusammen. Bündele Berichte zum selben Vorfall.',
    'ransomware': 'Fasse die Ransomware-Lage der letzten 7 Tage im Vergleich zur Woche davor zusammen: Gruppen, Branchen, Länder und belegte Fälle.',
    'auswertung': 'Fasse die Auswertung der letzten 30 Tage zusammen: Entwicklung je Kategorie, Hersteller mit vielen kritischen CVEs und Zero-Days. '
                  'Die Anzahl der CVEs sagt allein nichts über die Sicherheit eines Herstellers.',
    'watchlist': 'Fasse zusammen, welche der eingesetzten Produkte betroffen sind und worum man sich zuerst kümmern sollte. '
                 'Unterscheide bestätigte von möglichen Treffern.',
}
ai_guard, ai_work = threading.Lock(), dict(running=False, pending=False, force=False, error='', parts={}, revision=0)


def ai_facts(watch):
    """Nur diese Angaben verlassen den Rechner. Angaben aus der Watchlist sind nur dabei, wenn das ausdrücklich erlaubt ist."""
    data, news, ransom = overview({}), query({'filter':'news'}), ransomware({'days':'7'})
    end = dt.date.fromisoformat(data['end'])
    week, before = ((end-dt.timedelta(days=n)).isoformat() for n in (6, 13))
    # Watchlist und Tenable fließen in die Stufe ein. Sie wäre dann ein Hinweis auf eigene Systeme.
    own, scanned = bool(data['watch']), data['tenable']['active']
    with database() as db:
        db.row_factory = sqlite3.Row
        exploited = [dict(id=r['id'], title=label(r), added=r['added'], epss=analysis.percent(r['epss']) if r['epss'] is not None else None,
                          ransomware=bool(r['ransom']), advice=analysis.recommend(r)[0])
                     for r in cve_rows(db, "added>=? ORDER BY added DESC,epss DESC LIMIT 12", (week,))]
        likely = [dict(id=r['id'], title=label(r), epss=analysis.percent(r['epss'])) for r in cve_rows(db, 'epss>=.1 AND added IS NULL ORDER BY epss DESC LIMIT 5')]
        advisories = rows_of(db, """SELECT title,source,substr(updated,1,10) day,unpatched FROM advisories WHERE severity='kritisch'
                                    ORDER BY updated DESC LIMIT 12""")
    threat = data['threat']
    names = lambda pairs: {WORLD[k][0] if k in WORLD else k: n for k, n in pairs}
    totals = lambda values: dict(letzte_7_tage=sum(values[-7:]), sieben_tage_davor=sum(values[-14:-7]))
    facts = {
        'uebersicht': dict(faktoren=[f['name']+': '+f['value'] for f in threat['factors'] if watch or f['key']!='watch'],
                           neu_als_ausgenutzt_bestaetigt=exploited, ausnutzung_wahrscheinlich=likely, kritische_warnungen=advisories[:5]),
        'meldungen': dict(berichte=[dict(titel=r['title'], quelle=r['source'], tag=r['day'], thema=r['topic']) for r in news['rows'][:30]],
                          berichte_je_thema_30_tage=news['topics'], kritische_hinweise=advisories),
        # Namen angeblich Betroffener gehen nicht mit, solange nur die Täter sie nennen.
        'ransomware': dict(vorfaelle_7_tage=ransom['total'], vorfaelle_woche_davor=sum(before<=i['day']<week for i in incidents()),
                           belegstatus=ransom['statuses'], gruppen=dict(ransom['groups'][:8]), branchen=dict(ransom['sectors'][:8]),
                           laender=names(ransom['locations'].most_common(8)),
                           berichte=[r['title'] for i in incidents() if i['status']!='behauptet' and i['day']>=week for r in i['reports'][:1]][:12]),
        'auswertung': dict(kategorien={r['name']: totals(r['values']) for r in data['heatmap']['rows']},
                           kritische_cves_je_hersteller=[dict(hersteller=v['vendor'], anzahl=v['count'], davon_ausgenutzt=v['kev']) for v in data['vendors'][:10]],
                           zero_days=[dict(id=z['id'], titel=z['title'], beleg=z['evidence'][0]['text'], update='dokumentiert' if z['patch'] else 'nicht dokumentiert')
                                      for z in data['zero_days'][:10]],
                           datenpannen=[dict(dienst=b['title'], aufgenommen=b['added'][:10], vorfall=b['happened'], konten=b['accounts'], status=b['status'])
                                        for b in data['breaches'][:10]])}
    if (watch or not own) and not scanned:
        facts['uebersicht']['bedrohungsstufe'] = dict(stufe=threat['level'], punkte_von_100=threat['score'])
    if watch and own and data['briefing']:
        briefing = data['briefing']
        facts['watchlist'] = dict(produkte=[dict(name=p['name'], bestaetigt=p['confirmed'], moeglich=p['possible'], ausgenutzt=p['kev'], kritisch=p['critical'])
                                            for p in briefing['products'][:30]],
                                  zuerst=[dict(id=u['id'], titel=u['title'], grund=u['why'], empfehlung=u['advice'], befund=u['finding'])
                                          for u in briefing.get('watch_updates', ()) if u['finding']])
    return facts


def summarize(settings, force):
    """Eine Anfrage je Seite, aber nur, wenn sich deren Daten seit der letzten Zusammenfassung geändert haben."""
    facts = ai_facts(settings['watch'])
    with database() as db:
        db.executemany('DELETE FROM summaries WHERE part=?', ((p,) for p in AI_TASKS if p not in facts))
        old = dict(db.execute('SELECT part,hash FROM summaries').fetchall())
    ai_work['parts'] = {}
    for part, values in facts.items():
        if ki.load(DB.parent) != settings:
            return  # Zwischendurch geändert oder abgeschaltet. Mit den alten Einstellungen geht nichts mehr hinaus.
        data = json.dumps(values, ensure_ascii=False)
        mark = digest(data, AI_TASKS[part], ki.SYSTEM, settings['url'], settings['model'])
        if old.get(part) == mark and not force:
            with database() as db:
                db.execute('UPDATE summaries SET checked=? WHERE part=?', (now(), part))
            continue
        try:
            text = ki.clean(ki.ask(settings, AI_TASKS[part]+'\n\nDaten (Stand {} UTC):\n'.format(now()[:10])+data), data)
        except ki.AnswerError as exc:
            ai_work['parts'] = dict(ai_work['parts'], **{part: str(exc)})  # Die übrigen Seiten bekommen trotzdem ihren Text.
            ai_work['revision'] += 1
            continue
        with database() as db:
            db.execute('INSERT OR REPLACE INTO summaries VALUES(?,?,?,?,?,?)', (part, text, settings['model'], now(), now(), mark))
        ai_work['revision'] += 1


def ai_worker():
    while True:
        with ai_guard:
            if not ai_work['pending']:
                ai_work['running'] = False
                return
            force = ai_work['force']
            ai_work.update(pending=False, force=False)
        try:
            settings = ki.load(DB.parent)
            if ki.ready(settings):
                summarize(settings, force)
            ai_work['error'] = ''
        except ki.AiError as exc:
            ai_work['error'] = str(exc)
        except Exception as exc:
            ai_work['error'] = 'Interner Fehler, Einzelheiten stehen im Protokoll'
            print('KI',repr(exc),flush=True)
        ai_work['revision'] += 1


def start_ai(force=False):
    """Läuft neben dem Abruf her, damit ein langsames Modell nichts aufhält. Doppelte Aufträge werden zusammengefasst."""
    if not ki.ready(ki.load(DB.parent)):
        return
    with ai_guard:
        ai_work.update(pending=True, force=force or ai_work['force'])
        if ai_work['running']:
            return
        ai_work['running'] = True
    threading.Thread(target=ai_worker, daemon=True).start()


def ai_progress():
    return dict(running=ai_work['running'], revision=ai_work['revision'])


def ai_state():
    """Für die Oberfläche. Vom Schlüssel erfährt sie nur, ob einer gespeichert ist."""
    settings = ki.load(DB.parent)
    active = ki.ready(settings)
    with database() as db:
        db.row_factory = sqlite3.Row
        texts = {r['part']: dict(r) for r in db.execute('SELECT part,text,model,created,checked FROM summaries')} if active else {}
    return dict(ai_progress(), active=active, enabled=settings['enabled'], url=settings['url'], model=settings['model'], key=bool(settings['key']),
                watch=settings['watch'], error=ai_work['error'] if active else '',
                errors=ai_work['parts'] if active else {}, texts=texts)


def ai_save(data):
    with ai_guard:
        ki.save(DB.parent, ki.update(ki.load(DB.parent), data))
    ai_work.update(error='', parts={})
    start_ai()


def ai_run(data):
    if not ki.ready(ki.load(DB.parent)):
        raise ValueError('Die KI ist nicht eingerichtet oder ausgeschaltet')
    start_ai(True)


# --- Zugang ---------------------------------------------------------------

# Ohne eingerichtete Anmeldung darf jeder alles, der die Adresse erreicht. Mit Anmeldung gilt: Mitglieder lesen, pflegen die
# Watchlist und stoßen Abrufe an. Verwalter richten zusätzlich Verbindungen ein und laden Personen ein.
ADMIN, MEMBER = 'verwalter', 'mitglied'
SESSION, LOGIN_TIME = 12*60, 10  # Minuten
# Offene Einrichtungen und schon benutzte Vorgänge. Der Schlüssel gilt bis zum Neustart und verlässt das Programm nicht.
setups, used, running, login_lock, KEY = {}, {}, set(), threading.Lock(), secrets.token_bytes(32)
exchange = threading.BoundedSemaphore(20)


def hashed(token):
    return hashlib.sha256(token.encode()).hexdigest()


def signed(value):
    return hmac.new(KEY, value.encode(), hashlib.sha256).hexdigest()


def site(host):
    """Adresse, unter der Microsoft antwortet. Unverschlüsselt erlaubt Entra nur localhost, alles andere läuft über https."""
    name, _, port = host.partition(':')
    return 'http://localhost'+(':'+port if port else '') if name in ('localhost','127.0.0.1') else 'https://'+host


def public_site():
    """Erste freigegebene Adresse, unter der andere Rechner Lagebild erreichen. Leer, wenn es nur lokal läuft."""
    names = (n.strip() for n in os.environ.get('LAGEBILD_ALLOWED_HOSTS','').split(','))
    return next((site(n) for n in names if n and site(n).startswith('https:')), '')


def login_begin(host, settings, choose=False, setup=None):
    """Adresse bei Microsoft und der Vorgang als signiertes Cookie. So belegt eine begonnene Anmeldung keinen Platz im Server,
    und niemand kann mit vielen Aufrufen die Anmeldung anderer verdrängen.
    """
    flow = dict(zip(('state','nonce','verifier'), (secrets.token_urlsafe(n) for n in (32, 32, 64))), redirect=site(host)+'/login/antwort',
                expires=int(time.time())+LOGIN_TIME*60, settings=signed(json.dumps(settings, sort_keys=True)))
    if setup:
        with login_lock:
            for key in [k for k, p in setups.items() if p['expires']<time.time()]:
                del setups[key]
            while len(setups) >= 50:
                del setups[next(iter(setups))]
            setups[flow['state']] = dict(setup, settings=settings, expires=flow['expires'])
    value = base64.urlsafe_b64encode(json.dumps(flow).encode()).decode().rstrip('=')
    return entra.authorize_url(settings, flow['redirect'], flow['state'], flow['nonce'], flow['verifier'], choose), value+'.'+signed(value)


def login_flow_of(cookie, state):
    value, _, mark = cookie.partition('.')
    if not value or not hmac.compare_digest(mark, signed(value)):
        return None
    flow = json.loads(base64.urlsafe_b64decode(value+'='*(-len(value)%4)))
    return flow if flow['expires']>time.time() and hmac.compare_digest(flow['state'].encode(), state.encode()) and state not in used else None


def login_finish(params, cookie):
    """Antwort von Microsoft prüfen. Liefert das Sitzungsgeheimnis und ob gerade eingerichtet wurde."""
    state = params.get('state','')
    flow = login_flow_of(cookie, state)
    if not flow:
        raise entra.LoginError('Dieser Anmeldevorgang ist abgelaufen oder gehört zu einem anderen Browser. Bitte noch einmal anmelden')
    with login_lock:
        # Ein Vorgang darf nur einen Platz belegen, sonst blockiert ein einzelner Browser alle anderen.
        if state in running:
            raise entra.LoginError('Diese Anmeldung läuft bereits. Bitte einen Moment warten')
        running.add(state)
        setup = setups.pop(state, None)
    try:
        settings = setup['settings'] if setup else entra.load(DB.parent)
        if signed(json.dumps(settings, sort_keys=True)) != flow['settings']:
            raise entra.LoginError('Die Einstellungen der Anmeldung haben sich inzwischen geändert. Bitte noch einmal anmelden')
        if 'code' not in params:
            raise entra.LoginError(entra.explain(params.get('error'), params.get('error_description')))
        if not exchange.acquire(timeout=5):
            raise entra.LoginError('Gerade laufen sehr viele Anmeldungen. Bitte gleich noch einmal versuchen')
        try:
            person = entra.redeem(settings, flow['redirect'], params['code'], flow['verifier'], flow['nonce'])
        finally:
            exchange.release()
        token = secrets.token_urlsafe(32)
        with database() as db:
            db.execute('BEGIN IMMEDIATE')
            db.row_factory = sqlite3.Row
            if not setup and entra.load(DB.parent) != settings:
                raise entra.LoginError('Die Einstellungen der Anmeldung haben sich inzwischen geändert. Bitte noch einmal anmelden')
            address = setup_finish(db, setup, person) if setup else admit(db, person)
            db.execute('DELETE FROM sessions WHERE expires<?', (now(),))
            if address:
                db.execute('INSERT INTO sessions VALUES(?,?,?,?,?)', (hashed(token), address, person['oid'], now(), now(SESSION)))
        if setup:
            # Erst wenn die Person sicher gespeichert ist. Umgekehrt wäre bei einem Fehler die Anmeldung an und niemand käme hinein.
            entra.save(DB.parent, settings)
        with login_lock:
            for key in [k for k, end in used.items() if end<time.time()]:
                del used[key]
            used[state] = flow['expires']
        if not address:
            raise entra.LoginError('Dein Konto gehört zu einer anderen Organisation. Ein Verwalter muss den Zugang noch bestätigen')
    except entra.LoginError as exc:
        exc.setup = bool(setup)
        raise
    finally:
        with login_lock:
            running.discard(state)
    return token, bool(setup)


def admit(db, person):
    """Die eingeladene Adresse zählt nur bei der ersten Anmeldung. Danach ist der Zugang an die Objekt-ID des Kontos gebunden,
    denn Adressen lassen sich in Entra ändern und neu vergeben. Ohne Adresse als Ergebnis fehlt noch die Bestätigung.
    """
    found = db.execute('SELECT * FROM people WHERE oid=?', (person['oid'],)).fetchone()
    if not found:
        marks = ','.join('?'*len(person['mails']))
        invited = db.execute('SELECT * FROM people WHERE mail IN ('+marks+') ORDER BY oid IS NOT NULL', person['mails']).fetchone()
        if not invited:
            raise entra.LoginError('Für {} gibt es keine Einladung'.format(person['mails'][0] if person['mails'] else 'dieses Konto'))
        if invited['oid']:
            raise entra.LoginError('Die Einladung für {} gehört schon zu einem anderen Konto. Ein Verwalter kann sie löschen und neu ausstellen'.format(invited['mail']))
        # Bei Gästen bestimmt eine fremde Verwaltung die Adresse. Deshalb schaut ein Verwalter noch einmal hin.
        db.execute('UPDATE people SET oid=?,guest=?,state=? WHERE mail=?', (person['oid'], person['guest'], 'wartet' if person['guest'] else 'aktiv', invited['mail']))
        found = db.execute('SELECT * FROM people WHERE oid=?', (person['oid'],)).fetchone()
    db.execute('UPDATE people SET name=?,seen=? WHERE mail=?', (person['name'], now(), found['mail']))
    return found['mail'] if found['state']=='aktiv' else None


def login_setup(data, host, origin, user):
    """Eingeschaltet wird die Anmeldung erst, wenn die einrichtende Person sich selbst erfolgreich angemeldet hat."""
    if host.startswith('127.0.0.1'):
        raise ValueError('Microsoft erlaubt ohne https nur localhost. Bitte Lagebild unter '+site(host)+' öffnen und dort einrichten')
    if site(host).startswith('https:') and not origin.startswith('https:'):
        raise ValueError('Unter diesem Namen braucht die Anmeldung https. Bitte '+site(host)+' verwenden')
    old = entra.load(DB.parent)
    settings = entra.update(old, data)
    address = user['mail'] if user else entra.mail(data.get('mail'))
    if not address:
        raise ValueError('Bitte deine Mailadresse eintragen, mit der du dich bei Microsoft anmeldest')
    return login_begin(host, settings, True, dict(mail=address, before=old))


def setup_finish(db, setup, person):
    if entra.load(DB.parent) != setup['before']:
        raise entra.LoginError('Die Anmeldung wurde inzwischen anders eingerichtet')
    bound = db.execute('SELECT oid,role FROM people WHERE mail=?', (setup['mail'],)).fetchone()
    tenant = setup['settings']['tenant']
    if setup['before']['enabled']:
        # Eine Änderung im laufenden Betrieb muss dieselbe Person abschließen, die sie begonnen hat.
        if not bound or bound['oid'] != person['oid'] or bound['role'] != ADMIN:
            raise entra.LoginError('Bitte melde dich mit deinem eigenen Verwalterkonto an')
    elif setup['mail'] not in person['mails']:
        raise entra.LoginError('Du hast dich mit {} angemeldet, eingetragen war {}'.format(', '.join(person['mails']) or 'einem Konto ohne Mailadresse', setup['mail']))
    else:
        # Einladungen gelten nur für den Mandanten, in dem sie ausgesprochen wurden.
        if get_meta(db, 'people_tenant') != tenant:
            db.execute('DELETE FROM people')
        db.execute('DELETE FROM people WHERE oid=? OR mail=?', (person['oid'], setup['mail']))
        db.execute('INSERT INTO people VALUES(?,?,?,?,?,?,?,?,?)', (setup['mail'], ADMIN, 'aktiv', person['oid'], person['name'], person['guest'], now(), setup['mail'], now()))
        db.execute('DELETE FROM sessions')
    set_meta(db, 'people_tenant', tenant)
    return setup['mail']


def acting_admin(db, user):
    """Innerhalb der Transaktion geprüft: Wer gerade entfernt oder herabgestuft wurde, ändert nichts mehr."""
    db.execute('BEGIN IMMEDIATE')
    if not user or not db.execute("SELECT 1 FROM people WHERE mail=? AND role=? AND state='aktiv'", (user['mail'], ADMIN)).fetchone():
        raise ValueError('Das dürfen nur Verwalter')


def login_off(data, user):
    with database() as db:
        acting_admin(db, user)
        db.execute('DELETE FROM sessions')
    entra.save(DB.parent, dict(entra.DEFAULTS))


def session_user(token):
    if not token:
        return None
    with database() as db:
        row = db.execute("SELECT people.mail,name,role FROM sessions JOIN people USING(mail,oid) WHERE hash=? AND expires>? AND state='aktiv'", (hashed(token), now())).fetchone()
    return dict(zip(('mail','name','role'), row)) if row else None


def people_list(params):
    with database() as db:
        db.row_factory = sqlite3.Row
        return dict(people=rows_of(db, 'SELECT mail,role,state,name,guest,invited,invited_by,seen FROM people ORDER BY state<>\'wartet\',mail'))


def needs_admin(db):
    """Nach jeder Änderung muss mindestens ein Verwalter mit eigenem Konto übrig sein."""
    if not db.execute("SELECT 1 FROM people WHERE role=? AND state='aktiv' AND oid IS NOT NULL", (ADMIN,)).fetchone():
        raise ValueError('Es muss mindestens ein aktiver Verwalter übrig bleiben')


def people_change(data, user):
    address, action = entra.mail(data.get('mail')), data.get('action')
    if not address:
        raise ValueError('Bitte eine gültige Mailadresse eintragen')
    with database() as db:
        acting_admin(db, user)
        known = db.execute('SELECT state,oid FROM people WHERE mail=?', (address,)).fetchone()
        if action == 'invite':
            if data.get('role') not in (ADMIN, MEMBER):
                raise ValueError('Unbekannte Rolle')
            if known:
                raise ValueError('Diese Adresse ist bereits eingeladen')
            if db.execute('SELECT count(*) FROM people').fetchone()[0] >= 500:
                raise ValueError('Es sind höchstens 500 Personen möglich')
            db.execute("INSERT INTO people VALUES(?,?,'eingeladen',NULL,'',0,?,?,NULL)", (address, data['role'], now(), user['mail']))
            return
        if not known:
            raise ValueError('Diese Person steht nicht mehr in der Liste')
        if action == 'delete':
            db.execute('DELETE FROM sessions WHERE mail=?', (address,))
            db.execute('DELETE FROM people WHERE mail=?', (address,))
        elif action == 'role' and data.get('role') in (ADMIN, MEMBER):
            db.execute('UPDATE people SET role=? WHERE mail=?', (data['role'], address))
        elif action == 'confirm' and known[0] == 'wartet':
            db.execute("UPDATE people SET state='aktiv' WHERE mail=?", (address,))
        else:
            raise ValueError('Ungültige Anfrage')
        needs_admin(db)


# --- Webserver ------------------------------------------------------------

STATIC = {'/':('index.html','text/html'),'/app.js':('app.js','text/javascript'),'/style.css':('style.css','text/css'),
          '/darkpulse.svg':('darkpulse.svg','image/svg+xml'),'/theme.js':('theme.js','text/javascript'),
          **{'/icons/'+name+'.svg':('icons/'+name+'.svg','image/svg+xml') for name in ('flux','eclipse','strix','signal','prism','klassisch')},
          '/world.json':('world.json','application/json')}
API = {'/data':query,'/overview':overview,'/ransomware':ransomware,'/cve':cve,'/tenable/systems':scan_systems,'/tenable/system':scan_system}
POSTS = {'/sync':lambda data: {'started': start_sync()},'/watch':watch_add,'/watch/delete':watch_delete,'/ai':ai_save,'/ai/run':ai_run,
         '/tenable':scan_save,'/tenable/run':start_scan}
# Diese Aufrufe bekommen zusätzlich die angemeldete Person.
ACCESS = {'/people':people_change,'/login/off':login_off}
ADMIN_ONLY = {'/ai','/ai/run','/tenable','/people','/login/off','/login/setup'}
# Ohne Anmeldung erreichbar: Aussehen der Anmeldeseite und der Anmeldevorgang selbst.
PUBLIC = {'/style.css','/theme.js','/login','/login/antwort',*(path for path in STATIC if path.startswith('/icons/'))}


HIDDEN = 'Einzelheiten sieht ein Verwalter'


def for_person(data, active, user):
    """Angaben zur Person ergänzen. Mitglieder sehen weder Adressen noch Fehlertexte der eingerichteten Verbindungen.
    Der Name des KI-Modells bleibt als Kennzeichnung an den Texten stehen.
    """
    settings = entra.load(DB.parent)
    admin = not active or user['role'] == ADMIN
    data['me'] = dict(user or {}, login=active, admin=admin, tenant=settings['tenant'] if admin else '', client=settings['client'] if admin else '', public=public_site() if admin else '')
    if not admin:
        data.update(scan=dict(data['scan'], error=HIDDEN if data['scan']['error'] else None), ai=dict(data['ai'], url='', model='', error=HIDDEN if data['ai']['error'] else '', errors={k: HIDDEN for k in data['ai']['errors']}), tenable=dict(data['tenable'], url='', fingerprint=''))
    return data


class Handler(BaseHTTPRequestHandler):
    timeout = 30

    def log_request(self, code='-', size='-'):
        # Die Antwort von Microsoft enthält einen Einmalcode. Er gehört nicht ins Protokoll.
        self.requestline = re.sub(r'^(\S+ /login[^\s?]*)\?\S*', r'\1?…', getattr(self,'requestline',''))
        super().log_request(code, size)

    def reply(self, data, kind='application/json', code=200, cookies=(), **headers):
        self.send_response(code)
        self.send_header('Content-Type',kind+('' if kind=='application/pdf' else '; charset=utf-8'))
        self.send_header('Content-Length',str(len(data)))
        self.send_header('Cache-Control','no-store')
        self.send_header('X-Content-Type-Options','nosniff')
        self.send_header('Referrer-Policy','no-referrer')
        self.send_header('Content-Security-Policy',"default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
                         "connect-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'")
        for value in cookies:
            self.send_header('Set-Cookie',value)
        for name, value in headers.items():
            self.send_header(name.replace('_','-'),value)
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(data)

    def error(self, code, message):
        self.reply(json.dumps({'error':message}).encode(),code=code)

    def health(self):
        try:
            db = sqlite3.connect(DB, timeout=2)
            try:
                db.execute('SELECT 1 FROM feeds LIMIT 1').fetchall()
            finally:
                db.close()
        except sqlite3.Error as exc:
            return self.error(503,'Datenbank nicht verfügbar: '+str(exc))
        self.reply(b'{"ok":true}')

    def secure(self):
        return site(self.headers.get('Host','')).startswith('https:')

    def cookie_name(self, name):
        return ('__Host-' if self.secure() else '')+'lagebild_'+name

    def cookie(self, name, value, minutes):
        """Nicht für Skripte lesbar. „Lax“ ist nötig, weil der Browser von Microsoft aus zurückkommt."""
        return '{}={}; Path=/; Max-Age={}; HttpOnly; SameSite=Lax{}'.format(self.cookie_name(name), value, minutes*60, '; Secure' if self.secure() else '')

    def read_cookie(self, name):
        # Selbst zerlegt: Ein ungewöhnliches Cookie einer anderen Anwendung darf die eigenen nicht unlesbar machen.
        for part in ';'.join(self.headers.get_all('Cookie') or []).split(';'):
            key, _, value = part.partition('=')
            if key.strip() == self.cookie_name(name) and re.fullmatch(r'[A-Za-z0-9_.-]+', value.strip()):
                return value.strip()
        return ''

    def read_body(self):
        length = int(self.headers.get('Content-Length') or 0)
        if not 0 <= length <= 4096:
            return None
        # Die Gesamtfrist verhindert, dass jemand eine Anfrage lange offen hält.
        raw, end = b'', time.monotonic()+10
        self.connection.settimeout(5)
        while len(raw) < length:
            part = self.rfile.read1(length-len(raw))
            if not part or time.monotonic() > end:
                raise ValueError('Unvollständige Anfrage')
            raw += part
        body = json.loads(raw or b'{}')
        if not isinstance(body,dict):
            raise ValueError('Ungültige Anfrage')
        return body

    def login_page(self, message='', code=200, cookies=(), setup=False):
        note = '<p class="warning" role="alert">'+html.escape(message)+'.</p><p><a href="/login?konto=andere">Mit einem anderen Konto anmelden</a></p>' if message else ''
        page = (ROOT/'login.html').read_text(encoding='utf-8')
        if setup:
            note = note.split('<p><a')[0]
            page = page.replace('href="/login">Mit Microsoft anmelden','href="/#zugang">Zurück zur Einrichtung')
        self.reply(page.replace('<!--meldung-->',note).encode(),'text/html',code,cookies)

    def login_flow(self, path, params, host):
        settings = entra.load(DB.parent)
        if path == '/login':
            if not settings['enabled']:
                return self.reply(b'','text/plain',303,Location='/')
            if not settings['client']:
                return self.login_page('Die Einstellungen der Anmeldung sind beschädigt. Bitte im Protokoll nachsehen',503)
            if host.startswith('127.0.0.1'):
                return self.reply(b'','text/plain',303,Location=site(host)+'/login')
            url, browser = login_begin(host, settings, params.get('konto')=='andere')
            return self.reply(b'','text/plain',303,[self.cookie('login',browser,LOGIN_TIME)],Location=url)
        gone = self.cookie('login','',0)
        try:
            token, setup = login_finish(params, self.read_cookie('login'))
        except entra.LoginError as exc:
            setup = getattr(exc,'setup',False)
            return self.login_page(str(exc)+('. Es wurde nichts geändert' if setup else ''),403,[gone],setup=setup or not settings['enabled'])
        # Wer die Anmeldung gerade eingeschaltet hat, lädt als Nächstes Personen ein.
        return self.reply(b'','text/plain',303,[gone,self.cookie('session',token,SESSION)],Location='/#zugang' if setup else '/')

    def handle_request(self):
        u = urlparse(self.path)
        if u.path == '/health' and self.command != 'POST':
            return self.health()
        # Schutz vor DNS-Rebinding: Nur freigegebene Namen dürfen auf die Daten zugreifen.
        host = self.headers.get('Host')
        if host not in self.server.allowed_hosts:
            return self.error(403,'Dieser Hostname ist nicht freigegeben')
        try:
            if self.command == 'POST':
                if self.headers.get('Origin') not in ('http://'+host,'https://'+host) or u.path not in (*POSTS,*ACCESS,'/login/setup','/login/ende'):
                    return self.error(403,'Anfrage abgelehnt')
                body = self.read_body()
                if body is None:
                    return self.error(413,'Anfrage zu groß')
            # Erst jetzt, unmittelbar vor der Ausführung, zählt die Berechtigung.
            active = entra.load(DB.parent)['enabled']
            token = self.read_cookie('session') if active else ''
            user = session_user(token)
            if active and not user and u.path not in PUBLIC:
                if u.path == '/' and self.command != 'POST':
                    return self.login_page()
                if u.path == '/briefing.pdf' and self.command != 'POST':
                    return self.login_page(code=401)
                return self.error(401,'Bitte anmelden')
            if user and user['role'] != ADMIN and (u.path in ADMIN_ONLY):
                return self.error(403,'Das dürfen nur Verwalter')
            if self.command == 'POST':
                if u.path == '/login/ende':
                    with database() as db:
                        db.execute('DELETE FROM sessions WHERE hash=?',(hashed(token),))
                    return self.reply(b'{"ok":true}',cookies=[self.cookie('session','',0)])
                if u.path == '/login/setup':
                    url, browser = login_setup(body, host, self.headers['Origin'], user)
                    return self.reply(json.dumps({'url':url}).encode(),cookies=[self.cookie('login',browser,LOGIN_TIME)])
                if u.path in ACCESS:
                    if not active:
                        raise ValueError('Die Anmeldung ist nicht eingeschaltet')
                    return self.reply(json.dumps(ACCESS[u.path](body, user) or {'ok':True}).encode())
                return self.reply(json.dumps(POSTS[u.path](body) or {'ok':True}).encode())
            params = {k:v[0] for k,v in parse_qs(u.query).items()}
            if u.path in ('/login','/login/antwort'):
                return self.login_flow(u.path, params, host) if self.command == 'GET' else self.error(405,'Nicht erlaubt')
            if u.path in STATIC:
                name,kind = STATIC[u.path]
                return self.reply((ROOT/name).read_bytes(),kind)
            if u.path in API or u.path == '/briefing.pdf':
                evaluate_new_day()
            if u.path == '/people':
                return self.reply(json.dumps(people_list(params)).encode())
            if u.path == '/overview':
                return self.reply(json.dumps(for_person(overview(params), active, user)).encode())
            if u.path in API:
                data = API[u.path](params)
                if u.path == '/data' and user and user['role'] != ADMIN and SCAN in data['errors']:
                    data['errors'][SCAN] = HIDDEN
                return self.reply(json.dumps(data).encode())
            if u.path == '/briefing.pdf':
                data = report_pdf(params)
                name = 'lagebild-{}-{}.pdf'.format(params.get('kind','technik'),window()[1])
                return self.reply(data,'application/pdf',Content_Disposition='attachment; filename="'+quote(name)+'"')
        except LookupError as exc:
            if isinstance(exc,KeyError):
                return self.error(400,'Unbekannter Filter')
            return self.error(404,str(exc))
        except (ValueError,OverflowError) as exc:
            message = 'Ungültige Anfrage' if isinstance(exc,(UnicodeError,json.JSONDecodeError)) else str(exc)
            return self.error(400,message)
        except sqlite3.Error as exc:
            print('Datenbank',exc,flush=True)
            return self.error(503,'Datenbank nicht verfügbar: '+str(exc))
        except ConnectionError:
            raise
        except Exception as exc:
            print('Serverfehler',repr(exc),flush=True)
            return self.error(500,'Interner Fehler, Einzelheiten stehen im Protokoll')
        return self.error(404,'Nicht gefunden')

    do_GET = do_HEAD = do_POST = handle_request


def allowed_hosts(port):
    names = [h.strip().lower() for h in os.environ.get('LAGEBILD_ALLOWED_HOSTS','').split(',') if h.strip()]
    names = set(names) or {'127.0.0.1:'+str(port),'localhost:'+str(port)}
    # Browser lassen den Standardport im Host-Feld weg.
    return names | {n[:-3] for n in names if n.endswith(':80')}


def is_empty():
    with database() as db:
        return not db.execute('SELECT 1 FROM n LIMIT 1').fetchone()


def main():
    status['interval'] = interval()
    init()
    evaluate()  # Nach einem Programmupdate kann das gespeicherte Briefing veraltet aufgebaut sein.
    host,port = os.environ.get('LAGEBILD_HOST','127.0.0.1'),int(os.environ.get('LAGEBILD_PORT','64411'))
    try:
        server = ThreadingHTTPServer((host,port),Handler)
    except OSError:
        if 'LAGEBILD_PORT' in os.environ:
            raise
        server = ThreadingHTTPServer((host,0),Handler)
    server.daemon_threads = True
    server.allowed_hosts = allowed_hosts(server.server_port)
    url = 'http://'+min(server.allowed_hosts)
    print(url,flush=True)
    signal.signal(signal.SIGTERM,lambda *_: threading.Thread(target=server.shutdown).start())
    threading.Thread(target=scheduler,daemon=True).start()
    if is_empty():
        start_sync()  # Ein leerer Datenbestand, etwa im neuen Container, wird sofort gefüllt.
    if os.environ.get('LAGEBILD_BROWSER','1') == '1':
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    stopping.set()
    server.server_close()
    sys.stdout.flush()
    # Laufende Abrufe nicht abwarten. Transaktionen sind vollständig oder gar nicht gespeichert.
    os._exit(0)


if __name__ == '__main__':
    main()
