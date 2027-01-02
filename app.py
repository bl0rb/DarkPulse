import io
import os
import re
import signal
import socket
import time
import zipfile
import datetime as dt
import getpass
import gzip
import hashlib
import hmac
import html
import base64
import json
import secrets
import subprocess
import sys
import threading
import webbrowser
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from functools import lru_cache, partial
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs, quote, urlencode

import analysis
import archiv
import datenbank
import berichte
import entra
import deutsch
import eigene
import empfehlungen
import ketten
import ki
import konto
import marke
import funktionen
import massnahmen
import mcp_server
import melden
import pdf
import profil
import regeln
import risiko
import sources
import sprache
import suche
import tafeln
import tenable
import wichtig
from datenbank import sqlite3

ROOT = Path(__file__).resolve().parent
DB = Path(os.environ.get('LAGEBILD_DATA') or ROOT) / 'aktuell.sqlite'
VERSION = (ROOT / 'VERSION').read_text(encoding='ascii').strip()
PROJECT = 'bl0rb/DarkPulse'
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
CERT_FR = ('https://www.cert.cyber.gouv.fr/alerte/feed/', 'https://www.cert.cyber.gouv.fr/avis/feed/')
CERT_VDE = 'https://certvde.com/de/advisories/feeds/rss/'
AWS = 'https://aws.amazon.com/security/security-bulletins/rss/feed/'
NHS = 'https://digital.nhs.uk/feed/cyber-alerts-feed.xml'
BREACHES = 'https://haveibeenpwned.com/api/v3/breaches'
NIST_STATUS = 'https://csrc.nist.gov/csrc/media/Projects/crypto-transitions/data/crypto-status.json'
GUIDANCE = {'NIST CSRC': ('https://csrc.nist.gov/news', sources.nist_news),
            'BSI Meldungen': ('https://www.bsi.bund.de/DE/Service-Navi/Presse/Alle-Meldungen-News/alle-meldungen-news_node.html', sources.bsi_news)}
TIMELINES = 'NIST Kryptofristen'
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
GUIDANCE_DAYS = 365


# --- Datenbank ------------------------------------------------------------

@contextmanager
def database():
    """Eine Transaktion: Bei Fehlern bleibt der alte Stand vollständig erhalten."""
    db = datenbank.connect(DB)
    try:
        with db:
            yield db
    finally:
        db.close()


def init():
    datenbank.prepare(DB)
    if datenbank.state(index_file()) == 'offen':
        index_drop()  # Entsteht verschlüsselt neu.
    catalogue()  # Der Watchlist-Abgleich nutzt die Schreibweisen der Herstellerliste.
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
        CREATE TABLE IF NOT EXISTS guidance(url TEXT PRIMARY KEY, source TEXT, title TEXT, day TEXT);
        CREATE TABLE IF NOT EXISTS rejected(id TEXT PRIMARY KEY, day TEXT);
        CREATE TABLE IF NOT EXISTS seen(source TEXT, id TEXT, hash TEXT, first_seen TEXT, last_seen TEXT, state TEXT, since TEXT, PRIMARY KEY(source,id));
        CREATE INDEX IF NOT EXISTS seen_state ON seen(state,id);
        CREATE TABLE IF NOT EXISTS fetches(source TEXT PRIMARY KEY, ok TEXT, previous TEXT, tried TEXT, error TEXT);
        CREATE TABLE IF NOT EXISTS watch(id INTEGER PRIMARY KEY, vendor TEXT COLLATE NOCASE, product TEXT COLLATE NOCASE,
            version TEXT COLLATE NOCASE, created TEXT, UNIQUE(vendor,product,version));
        CREATE TABLE IF NOT EXISTS matches(watch INTEGER, kind TEXT, ref TEXT, status TEXT, reason TEXT, PRIMARY KEY(kind,ref,watch));
        CREATE TABLE IF NOT EXISTS suppliers(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, plain TEXT UNIQUE, data TEXT, unlisted TEXT DEFAULT '', created TEXT, changed TEXT);
        CREATE TABLE IF NOT EXISTS supplier_links(supplier INTEGER, ref TEXT, name TEXT, state TEXT, decided TEXT, PRIMARY KEY(supplier,ref));
        CREATE TABLE IF NOT EXISTS supplier_cases(id INTEGER PRIMARY KEY AUTOINCREMENT, supplier INTEGER, first TEXT, state TEXT DEFAULT '', settled TEXT DEFAULT '', settled_by TEXT DEFAULT '');
        CREATE TABLE IF NOT EXISTS supplier_proofs(supplier INTEGER, ref TEXT, fall INTEGER, level INTEGER, day TEXT, medium TEXT, title TEXT, url TEXT, via TEXT, PRIMARY KEY(supplier,ref));
        CREATE TABLE IF NOT EXISTS briefings(created TEXT PRIMARY KEY, data TEXT);
        CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT);
        CREATE TABLE IF NOT EXISTS catalog(id TEXT PRIMARY KEY, added TEXT, product TEXT, title TEXT, action TEXT, ransom INTEGER);
        CREATE TABLE IF NOT EXISTS scan(cve TEXT PRIMARY KEY, severity INTEGER, findings INTEGER, hosts INTEGER);
        CREATE TABLE IF NOT EXISTS systems(id TEXT PRIMARY KEY, name TEXT, ip TEXT, os TEXT, repository TEXT, acr REAL, seen INTEGER);
        CREATE TABLE IF NOT EXISTS hits(system TEXT, plugin INTEGER, severity INTEGER, port INTEGER, first INTEGER, seen INTEGER, PRIMARY KEY(system,plugin)) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS plugins(id INTEGER PRIMARY KEY, name TEXT, solution TEXT, vector TEXT, score REAL);
        CREATE TABLE IF NOT EXISTS plugin_cves(plugin INTEGER, cve TEXT, PRIMARY KEY(plugin,cve)) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS awards(id TEXT PRIMARY KEY, day TEXT, data TEXT);
        CREATE TABLE IF NOT EXISTS people(mail TEXT PRIMARY KEY, role TEXT, state TEXT, oid TEXT UNIQUE, name TEXT, guest INTEGER, invited TEXT, invited_by TEXT, seen TEXT);
        CREATE TABLE IF NOT EXISTS sessions(hash TEXT PRIMARY KEY, mail TEXT, oid TEXT, created TEXT, expires TEXT);
        CREATE TABLE IF NOT EXISTS account(id INTEGER PRIMARY KEY CHECK(id=1), name TEXT NOT NULL, hash TEXT NOT NULL, changed TEXT);
        CREATE TABLE IF NOT EXISTS settings(name TEXT PRIMARY KEY, value TEXT);
        CREATE TABLE IF NOT EXISTS tokens(id INTEGER PRIMARY KEY AUTOINCREMENT, hash TEXT UNIQUE, owner TEXT, name TEXT, own INTEGER, created TEXT, expires TEXT, used TEXT);
        CREATE TABLE IF NOT EXISTS profiles(id INTEGER PRIMARY KEY AUTOINCREMENT, created TEXT, author TEXT, mark TEXT, data TEXT);
        CREATE TABLE IF NOT EXISTS days(day TEXT PRIMARY KEY, data TEXT);
        CREATE TABLE IF NOT EXISTS archive(key TEXT PRIMARY KEY, day TEXT, data TEXT);
        CREATE INDEX IF NOT EXISTS archive_day ON archive(day);
        CREATE TABLE IF NOT EXISTS archive_refs(ref TEXT PRIMARY KEY, key TEXT);
        CREATE TABLE IF NOT EXISTS rules(id INTEGER PRIMARY KEY AUTOINCREMENT, data TEXT, changed TEXT, author TEXT);
        CREATE TABLE IF NOT EXISTS reported(rule INTEGER, key TEXT, day TEXT, PRIMARY KEY(rule,key)) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS alerts(id INTEGER PRIMARY KEY AUTOINCREMENT, rule INTEGER, rule_name TEXT, level TEXT, title TEXT, text TEXT, cve TEXT, url TEXT, created TEXT, done TEXT, done_by TEXT);
        CREATE TABLE IF NOT EXISTS deliveries(id INTEGER PRIMARY KEY AUTOINCREMENT, alert INTEGER, channel TEXT, stage INTEGER, due TEXT, state TEXT, tries INTEGER DEFAULT 0, tried TEXT, error TEXT DEFAULT '');
        CREATE INDEX IF NOT EXISTS deliveries_state ON deliveries(state,due);
        CREATE TABLE IF NOT EXISTS actors(key TEXT PRIMARY KEY, watched INTEGER DEFAULT 0, target TEXT DEFAULT '', changed TEXT, author TEXT);
        CREATE TABLE IF NOT EXISTS risk_log(key TEXT, first TEXT, last TEXT, gone TEXT, reason TEXT, title TEXT, kind TEXT, score INTEGER, peak INTEGER, cve TEXT, PRIMARY KEY(key,first));
        CREATE TABLE IF NOT EXISTS tasks(id INTEGER PRIMARY KEY AUTOINCREMENT, data TEXT, created TEXT, author TEXT, changed TEXT);
        CREATE TABLE IF NOT EXISTS task_log(id INTEGER PRIMARY KEY AUTOINCREMENT, task INTEGER, at TEXT, who TEXT, kind TEXT, text TEXT);
        CREATE INDEX IF NOT EXISTS task_log_task ON task_log(task);
        CREATE TABLE IF NOT EXISTS dashboards(id INTEGER PRIMARY KEY AUTOINCREMENT, owner TEXT NOT NULL, name TEXT, data TEXT, created TEXT, changed TEXT);
        CREATE INDEX IF NOT EXISTS dashboards_owner ON dashboards(owner);
        CREATE TABLE IF NOT EXISTS dashboard_prefs(owner TEXT PRIMARY KEY, data TEXT);
        CREATE TABLE IF NOT EXISTS preferences(owner TEXT PRIMARY KEY, data TEXT, changed TEXT);
        CREATE TABLE IF NOT EXISTS summaries(part TEXT PRIMARY KEY, text TEXT, model TEXT, created TEXT, checked TEXT, hash TEXT);
        """)
        if 'oid' not in {r[1] for r in db.execute('PRAGMA table_info(sessions)')}:
            db.executescript('DROP TABLE sessions; CREATE TABLE sessions(hash TEXT PRIMARY KEY, mail TEXT, oid TEXT, created TEXT, expires TEXT)')
        if 'since' not in {r[1] for r in db.execute('PRAGMA table_info(seen)')}:
            db.execute('ALTER TABLE seen ADD COLUMN since TEXT')
            db.execute("UPDATE seen SET since=last_seen WHERE state<>''")
        for column, form in (('weight', 'INTEGER'), ('category', "TEXT DEFAULT ''")):
            if column not in {r[1] for r in db.execute('PRAGMA table_info(watch)')}:
                db.execute(f'ALTER TABLE watch ADD COLUMN {column} {form}')
        # Bis 2.0.1 der früheren Zählung stand hier auch der Zeitstempel der CVE List, erkennbar am Z. Er hielt die Daten der NVD auf, deshalb einmal alles nachladen.
        if db.execute("UPDATE n SET modified='' WHERE modified LIKE '%Z'").rowcount:
            db.execute("DELETE FROM meta WHERE key='nvd_complete'")
        # Wer vor dieser Fassung gelöscht wurde, steht noch im Verlauf. Einmal nachholen.
        if not get_meta(db, 'names_cleared'):
            own_unname(db, 0)
            set_meta(db, 'names_cleared', now())
        # Wer Lagebild schon vor der Funktionsauswahl genutzt hat, behält alles, was er kannte. Das Profil „Standard“ gilt nur für neue Personen.
        if not get_meta(db, 'preferences_since'):
            db.execute("INSERT OR IGNORE INTO preferences SELECT ?,?,'' FROM account UNION ALL SELECT oid,?,'' FROM people WHERE oid IS NOT NULL", (LOCAL, *[json.dumps(funktionen.blank(''))]*2))
            set_meta(db, 'preferences_since', now())
    datenbank.adopt(DB, (ki.NAME, tenable.NAME, entra.NAME))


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


RATED = ('risks', 'affects', 'facts7', 'facts30', 'overview', 'archive')


def forget(*names):
    """Nur diese Auswertungen neu rechnen. Die Vergaben hängen nicht am Risikoprofil und bleiben im Speicher."""
    with cache_lock:
        for key in [k for k in cache if k[0] in names]:
            del cache[key]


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


# Entpackt. Ein RSS-Feed oder einzelner Hinweis braucht viel weniger als die großen Datenbestände und beim Einlesen ein Vielfaches an Speicher.
MAX_RESPONSE, MAX_DOCUMENT = 100000000, 10000000
stopping = threading.Event()


def fetch(url, compressed=False, accept=None, body=None, limit=MAX_RESPONSE, until=None):
    """until ist der Zeitpunkt nach time.monotonic(), zu dem auch ein laufender Abruf endet."""
    if stopping.is_set():
        raise FetchError('Abgebrochen, das Programm wird beendet')
    seconds = 120 if until is None else max(1, min(120, int(until-time.monotonic())))
    command = ['curl','-q','-fsSL','--globoff','--proto','=https','--max-time',str(seconds),'--max-filesize',str(min(limit, 75000000)),
               '--retry','2','--retry-delay','3','--retry-max-time',str(min(60, seconds))]
    command += ['--compressed'] if compressed else []
    command += ['-H','Accept: '+accept] if accept else []
    command += ['-H','Content-Type: application/json','--data-raw',body] if body else []
    # --max-filesize zählt nur übertragene Bytes, daher hier zusätzlich eine Grenze für entpackte Daten.
    with subprocess.Popen(command+[url], stdout=subprocess.PIPE, stderr=subprocess.PIPE) as done:
        data = done.stdout.read(limit+1)
        if len(data) > limit:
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


def document(url, until=None):
    """Ein RSS-Feed oder ein einzelner Hinweis."""
    return fetch(url, True, None, None, MAX_DOCUMENT, until)


def parse_cve(item):
    c = item['cve']
    metrics = c.get('metrics', {})
    score = None
    for v in ('V40', 'V31', 'V30', 'V2'):
        entries = metrics.get('cvssMetric' + v, [])
        if entries:
            score = next((e for e in entries if e.get('type') == 'Primary'), entries[0])['cvssData']['baseScore']
            break
    desc = sources.whole(next((d['value'] for d in c['descriptions'] if d['lang'] == 'en'), ''))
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
        items = [{k: sources.whole(v) if isinstance(v, str) else v for k, v in c.items()} for c in items]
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
    desc = sources.whole(next((d['value'] for d in a.get('descriptions', []) if d['lang'].startswith('en')), ''))
    metrics = a.get('metrics', [])+[x for extra in c['containers'].get('adp', []) for x in extra.get('metrics', [])]
    score = next((metric[v]['baseScore'] for v in ('cvssV4_0','cvssV3_1','cvssV3_0')
                  for metric in metrics if v in metric), None)
    # Der Änderungsstand bleibt leer. Er gehört der NVD, und deren erster Datensatz soll immer zählen.
    row = (key, m['datePublished'][:10], '', score, desc)
    return (key, row, sources.text(a.get('title'), 200))+sources.cna_details(key, a)


def read_archive(raw):
    def read(content):
        if content is None:
            raise ValueError('CVE-Datensatz zu groß')
        return cve_record(json.loads(content))
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        # Das Entpacken bleibt außerhalb von read: Ein beschädigtes Archiv ist ein Fehler und wird noch einmal geholt.
        return sources.each((archive.read(entry) if entry.file_size <= 8000000 else None for entry in archive.infolist()
                             if re.fullmatch(r'(.*/)?CVE-\d{4}-\d+\.json', entry.filename)), read, old=True)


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
    days, records, bad, complete = missing_days(), {}, [], ''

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
                if found:
                    records.update((r[0], r) for r in found)
                    bad += found.bad
                complete = day
    newest = read_archive(fetch(url))
    records.update((r[0], r) for r in newest)
    note_unread('CVE List', bad+newest.bad)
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


def add_note(source, text):
    """Ein Hinweis verdrängt keinen anderen derselben Quelle."""
    status['notes'][source] = ' · '.join(filter(None, (status['notes'].get(source), text)))


def note_unread(source, bad):
    """Übersprungene Einträge bei der Quelle nennen, siehe sources.each."""
    if bad:
        print(source, len(bad), 'nicht lesbar, zuerst:', repr(bad[0]), flush=True)
        add_note(source, '{} {} nicht lesbar'.format(len(bad), 'Eintrag' if len(bad) == 1 else 'Einträge'))


def feed(source, read, *urls):
    """Hinweise aus den RSS-Feeds einer Quelle."""
    lists = [read(document(url)) for url in urls]
    note_unread(source, [exc for found in lists for exc in found.bad])
    return [e for found in lists for e in found]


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
                               # Eine Liste nennt die ausgenutzten CVEs, sonst gilt die Angabe für alle.
                               ((cve, source, source+' meldet aktive Ausnutzung', e['url'], e['id']) for cve in (e['exploited'] if isinstance(e['exploited'], list) else e['cves'])))
        track(db, source, {e['id']: digest(e['title'], e['severity'], e['updated']) for e in entries})
        db.execute('INSERT OR REPLACE INTO feeds VALUES(?,?)', (source, max((e['updated'] for e in entries), default=now())))


# So lange lädt eine Quelle Einzeldokumente, in Sekunden. Antwortet ihr Server nicht, warten sonst alle anderen Quellen.
DETAIL_TIME = 600
postponed = {}  # Quelle -> Hinweise, für die beim letzten Abruf keine Zeit blieb


def load_details(source, entries, address, apply, limit=260, renew=lambda e: False, own=()):
    """Einzeldokumente nur für neue oder geänderte Hinweise laden. Was offen bleibt, wird gemeldet und später nachgeholt.

    renew nennt Hinweise, die der Feed nach einer Änderung nicht neu datiert. Sie werden jedes Mal geladen.
    own nennt Felder, die erst das Einzeldokument liefert. Sie bleiben stehen, bis ein neues Dokument gelesen ist.
    """
    start, end = window()
    with database() as db:
        db.row_factory = sqlite3.Row
        stored = {r['id']: r for r in rows_of(db, 'SELECT id,updated,severity,summary,detail FROM advisories WHERE source=?', (source,))}
    todo = []
    for e in entries:
        if not renew(e) and not start <= e['updated'][:10] <= end:
            continue
        old = stored.get(e['id'])
        # Liefert das Einzeldokument das Datum, darf es jünger sein als im Feed.
        same = old and old['detail'] and (old['updated'] >= e['updated'] if 'updated' in own else old['updated'] == e['updated'])
        if old:
            e.update({k: max(e[k], old[k]) if k == 'updated' else old[k] or e[k] for k in own})
        if same and not renew(e):
            e['keep'] = True
        elif address(e):
            e['detail'] = 0
            todo.append(e)
    order = {'kritisch': 0, 'hoch': 1, 'mittel': 2, 'niedrig': 3}
    # Was zuletzt liegen blieb, kommt zuerst. Sonst käme es hinter immer denselben hängenden Dokumenten nie an die Reihe.
    late = postponed.pop(source, set())
    todo.sort(key=lambda e: (e['id'] not in late, order.get(e['severity'], 4)))
    batch, until, left = todo[:limit], time.monotonic()+DETAIL_TIME, set()

    def load(e):
        if time.monotonic() < until:
            e['until'] = until
            try:
                apply(e, document(address(e), until))
                e['detail'] = 1
                return
            except Exception as exc:  # Ein kaputtes Dokument darf nicht die ganze Quelle aufhalten. Es wird gemeldet und später erneut gelesen.
                print(source, e['id'], repr(exc), flush=True)
        else:
            left.add(e['id'])
        # Der gespeicherte Stand ist besser als ein Hinweis ohne Einzelheiten.
        e['skip'] = renew(e) and bool(stored.get(e['id'], {}).get('detail'))

    with ThreadPoolExecutor(6) as pool:
        for i, _ in enumerate(pool.map(load, batch), 1):
            status['detail'] = 'Einzelhinweis {} von {}'.format(i, len(batch))
    if left:
        postponed[source] = left
        print(source, len(left), 'Einzelhinweise aus Zeitgründen verschoben', flush=True)
    missing = sum(not e['detail'] and not e.get('skip') for e in todo)
    if missing:
        add_note(source, '{} Hinweise noch ohne CVE-Zuordnung, werden beim nächsten Abruf nachgeladen'.format(missing))
    return [e for e in entries if not e.get('skip')]


def apply_csaf(entry, raw):
    ids, fixes = sources.csaf(raw)
    entry['cves'], entry['actions'] = sorted({*entry['cves'], *ids}), fixes


def apply_cert_eu(entry, raw):
    entry['cves'] = sorted({*entry['cves'], *sources.cves(json.loads(raw).get('content_markdown'))})


def bsi():
    store_advisories('BSI / CERT-Bund', load_details('BSI / CERT-Bund', feed('BSI / CERT-Bund', sources.bsi, BSI),
                                                     lambda e: sources.bsi_csaf_url(e['id']), apply_csaf))


def cert_eu():
    store_advisories('CERT-EU', load_details('CERT-EU', feed('CERT-EU', sources.cert_eu, CERT_EU),
                                             lambda e: e['url'].rstrip('/')+'/json', apply_cert_eu))


def cert_at():
    entries, daily = sources.cert_at(document(CERT_AT)), sources.cert_at_daily(document(CERT_AT_DAILY))
    note_unread('CERT.at', entries.bad+daily.bad)
    store_advisories('CERT.at', entries)
    with database() as db:
        set_meta(db, 'cert_at_daily', json.dumps(daily[0] if daily else None, ensure_ascii=False))


def cert_fr():
    entries = feed('CERT-FR', sources.cert_fr, *CERT_FR)
    # Der Feed behält bei Nachträgen das erste Datum. Warnungen werden daher jedes Mal neu gelesen, gewöhnliche Hinweise alle sechs Stunden.
    with database() as db:
        full = (get_meta(db, 'certfr_full') or '') <= now(-6*60)
    recent = (dt.date.fromisoformat(window()[0])-dt.timedelta(days=60)).isoformat()
    store_advisories('CERT-FR', load_details('CERT-FR', entries, lambda e: e['url'].rstrip('/')+'/json/', sources.cert_fr_detail,
                                             renew=lambda e: (e['updated'] >= recent if '-ALE-' in e['id'] else full and e['updated'][:10] >= window()[0]), own=('summary', 'updated')))
    if full and not any(e.get('skip') for e in entries):
        with database() as db:
            set_meta(db, 'certfr_full', now())


def apply_cert_vde(entry, raw):
    address, content = sources.cert_vde_document(raw), None
    try:
        content = address and document(address, entry['until'])
    except FetchError as exc:
        if exc.code != 404:
            raise
    if not content:
        # Einzelne Hersteller stellen kein Dokument bereit. Dann gelten die Nummern auf der Seite.
        found = sources.cves(raw.decode('utf-8', 'replace'))
        if not found:
            raise ValueError('Seite ohne CSAF-Dokument und ohne CVE')
        entry['cves'] = sorted({*entry['cves'], *found})
        return
    apply_csaf(entry, content)
    entry['severity'], first = sources.csaf_rating(content)
    entry['published'] = first or entry['published']  # Der Feed nennt nur die letzte Änderung.


def cert_vde():
    store_advisories('CERT@VDE', load_details('CERT@VDE', feed('CERT@VDE', sources.cert_vde, CERT_VDE), lambda e: e['url'], apply_cert_vde, own=('severity',)))


def aws():
    store_advisories('AWS', feed('AWS', sources.aws, AWS))


def nhs():
    store_advisories('NHS England', feed('NHS England', sources.nhs, NHS))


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


def nist_timelines():
    """Fristen je Verfahren aus dem Katalog von NIST. Der frühere Stand bleibt zum Vergleich, falls NIST eine Frist verschiebt."""
    rows = empfehlungen.catalogue(document(NIST_STATUS))
    with database() as db:
        empfehlungen.compare(rows, json.loads(get_meta(db, 'nist_timelines') or '[]'), window()[1])
        set_meta(db, 'nist_timelines', json.dumps(rows, ensure_ascii=False))
        track(db, TIMELINES, {empfehlungen.key_of(r): digest(r['stufen']) for r in rows})
        db.execute('INSERT OR REPLACE INTO feeds VALUES(?,?)', (TIMELINES, now()))


def guidance_news(source):
    """Überschriften einer Übersichtsseite. Sie bleiben ein Jahr, denn Empfehlungen gelten länger als 30 Tage."""
    url, read = GUIDANCE[source]
    entries = read(document(url))
    note_unread(source, entries.bad)
    oldest = (dt.date.fromisoformat(window()[1])-dt.timedelta(days=GUIDANCE_DAYS)).isoformat()
    entries = [e for e in entries if e['day'] >= oldest]
    with database() as db:
        # Nachträge stehen unter der alten Adresse mit neuem Datum und gelten als geändert.
        db.executemany('INSERT OR REPLACE INTO guidance VALUES(?,?,?,?)', ((e['url'], source, e['title'], e['day']) for e in entries))
        track(db, source, {e['url']: digest(e['title'], e['day']) for e in entries})
        db.execute('INSERT OR REPLACE INTO feeds VALUES(?,?)', (source, max((e['day'] for e in entries), default=now())))


def guidance(params):
    """Empfehlungen und Fristen von NIST und BSI, dazu die neuesten Meldungen beider Stellen."""
    with database() as db:
        db.row_factory = sqlite3.Row
        rows = json.loads(get_meta(db, 'nist_timelines') or '[]')
        news = rows_of(db, """SELECT g.*,(SELECT state FROM seen WHERE seen.id=g.url AND seen.source=g.source) state FROM guidance g ORDER BY day DESC,title""")
        fetched = {r['source']: dict(ok=r['ok'], error=bool(r['error'])) for r in db.execute('SELECT source,ok,error FROM fetches WHERE source IN ('+in_list((TIMELINES, *GUIDANCE))+')')}
    return dict(empfehlungen.overview(rows, window()[1]), geprueft=empfehlungen.CHECKED, meldungen=[dict(n, krypto=bool(empfehlungen.CRYPTO.search(n['title']))) for n in news],
                quellen=[dict(name=name, **fetched.get(name, dict(ok=None, error=False))) for name in (TIMELINES, *GUIDANCE)])


def fortinet():
    store_advisories('Fortinet', load_details('Fortinet', feed('Fortinet', sources.fortinet, FORTINET),
                                              lambda e: e['csaf'] if e['csaf'].startswith('https://filestore.fortinet.com/') else '', apply_csaf))


def cisco():
    store_advisories('Cisco', feed('Cisco', sources.cisco, CISCO))


def github():
    start, end = window()
    until, rows, limit, more = end+'T23:59:59Z', [], 15, False
    for page in range(1, limit+1):
        raw = json.loads(fetch(GITHUB.format(start, until), True, 'application/vnd.github+json'))
        rows += raw
        status['detail'] = '{} Hinweise gelesen'.format(len(rows))
        # Weiter geht es ab dem letzten Eintrag mit lesbarem Datum.
        last = next((a['published_at'] for a in reversed(raw) if isinstance(a, dict) and re.fullmatch(r'\d{4}-\d\d-\d\dT[\d:.]+Z', str(a.get('published_at')))), until)
        if len(raw) < 100 or last == until:
            break
        until = last
    else:
        more = True
    # Erst zusammen ausgewertet, sonst wöge ein unlesbarer Eintrag auf einer kurzen letzten Seite zu schwer.
    found = sources.github(json.dumps(rows))
    entries, withdrawn = {e['id']: e for e in found}, {a['ghsa_id'] for a in rows if isinstance(a, dict) and a.get('withdrawn_at') and a.get('ghsa_id')}
    if more:
        add_note('GitHub Advisories', 'Nur die neuesten {} Hinweise geladen'.format(len(entries)))
    note_unread('GitHub Advisories', found.bad)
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
    entries, read = [], []
    for i, (year, month) in enumerate(months):
        if i:
            time.sleep(3)
        try:
            entries += sources.ransomware_live(fetch(RANSOMWARE_LIVE.format(year, month), True))
            read.append('{:04}-{:02}'.format(year, month))
        except FetchError as exc:
            # Am Monatsanfang gibt es noch keine Datei.
            if exc.code != 404 or (year, month) != (end.year, end.month) or end.day > 3:
                raise
    if not entries:
        raise ValueError('Leere Antwort von ransomware.live')
    store_claims('ransomware.live', entries, read)


def ransomlook():
    store_claims('RansomLook', sources.ransomlook(fetch(RANSOMLOOK, True)))


RSS = {
    'BleepingComputer': 'https://www.bleepingcomputer.com/feed/',
    'The Hacker News': 'https://feeds.feedburner.com/TheHackersNews',
    'Google News': 'https://news.google.com/rss/search?q=%28%22cyberattack%22+OR+%22data+breach%22+OR+%22ransomware+attack%22%29+when%3A30d&hl=en-US&gl=US&ceid=US:en',
    'Google News Deutsch': 'https://news.google.com/rss/search?'+urlencode(dict(q='(Cyberangriff OR Hackerangriff OR Cyberattacke) when:30d', hl='de', gl='DE', ceid='DE:de')),
    'SANS ISC': 'https://isc.sans.edu/rssfeed.xml',
    'CERT-EU Analysen': 'https://cert.europa.eu/publications/threat-intelligence-rss',
    'BornCity': 'https://borncity.com/blog/category/sicherheit/feed/',
    'CISA ICS Medical': 'https://www.cisa.gov/cybersecurity-advisories/ics-medical-advisories.xml'
}
GERMAN = 'Google News Deutsch'
# Google liefert je Suche höchstens 100 Treffer, deshalb drei Suchen.
MORE = {'CERT-EU Analysen': ['https://cert.europa.eu/publications/security-guidance-rss'],
        GERMAN: ['https://news.google.com/rss/search?'+urlencode(dict(q=q+' when:30d', hl='de', gl='DE', ceid='DE:de')) for q in (
            '(Datenleck OR Datendiebstahl OR Datenpanne OR Ransomware)', '("von Hackern" OR "Hacker greifen" OR "Hacker erbeuten" OR "Hacker erpressen")')]}
# Börsenmeldungen nennen den Angriff nur als Grund für einen Kurs.
STOCKS = re.compile(r'aktien?\b|\bkursziel\b|krypto-werte|^(?=.*\bkurse?\b)(?=.*(?:euro|dollar|franken|prozent|börse|krypto|anleger|\bbricht\b|\bsinkt|\brutscht|druck|belastet))', re.I)
DENIAL = re.compile(r'\bkein(?:e[nmr]?)? (?:(?:hinweise?|anzeichen|indizien|belege) (?:auf|für) (?:einen )?)?(?:cyber|hacker)-?(?:angriff|attacke)', re.I)
# Fachbeiträge dieser Quellen erscheinen auch ohne passendes Schlagwort, dann unter diesem Thema.
ANALYSIS, ANALYSES = 'Analyse', {'SANS ISC','CERT-EU Analysen','CISA ICS Medical'}
# Warnungen zu Medizingeräten nennen im Titel nur das Produkt.
FIXED_SECTOR = {'CISA ICS Medical': 'Gesundheitswesen'}
TOPICS = [
    ('Ransomware', r'ransomware|(?:erpressungs|verschlüsselungs|krypto)-?(?:trojaner|software)'),
    ('Datenabfluss', r'breach|stolen data|data theft|data leak|steals? data|daten-?(?:leck|panne)|datendiebstahl|datenabfluss|daten (?:gestohlen|abgeflossen|erbeutet)|datenklau|daten-diebstahl|'
                     r'^(?=.*(?:daten|passw[oö]rt|adressen|ibans|quellcode|\bcode\b))(?=.*(?:erbeute|stehlen|stiehlt|gestohlen|geklaut|klauen|kopier(?:t|en)|abgeflossen|\bgreifen\b.*\bab\b|kommen\b.*\ban\b.*daten))|unbefugte\w* (?:zugriff|greifen)|'
                     r'\bgreif\w+ .*\bauf .*daten\b.* zu\b|(?:erhalten|bekommen|erlang\w+|verschaff\w+) .*(?:zugang zu|zugriff auf) .*daten|kompromittiert .*daten|\blegt .*daten.* offen|hacker\b.*veröffentlichen .*daten|daten\b.* im darknet'),
    ('Ausnutzung', r'aktiv ausgenutzt|wird ausgenutzt|von hackern ausgenutzt|aktive ausnutzung|(?:nutzen|nutzt)\b.*(?:schwachstelle|sicherheitslücke)|actively exploited|exploited in|exploitation in the wild|zero-days?\b|0-days?\b'),
    ('Angriff', r'cyber.?attack|attacks? on|hit by|hackers? (hit|target|steal)|hacked|compromised|ddos|(?:cyber|hacker|cloud|\bit)-?(?:angriff|attacke)|gehackt|kompromittiert|it-ausfall|lahmgelegt|sicherheitsvorfall|von hackern|'
               r'(?:hackern?|cyberkriminellen?)\b.*\b(?:greif(?:en|t)|attackier(?:en|t)|erpress(?:en|t)|erbeute(?:n|t)|knacken|infiltrier(?:en|t)|legen|verschlüssel(?:n|t)|angegriffen|lösegeld)\b|hackergruppe'),
    ('Kampagne', r'phishing campaign|malware campaign|espionage campaign')
]


def reports(name, *feeds):
    start, end = window()

    def read(item):
        url = item.findtext('link','').strip()
        parsed = urlparse(url)
        if parsed.scheme != 'https' or parsed.hostname != urlparse(RSS[name]).hostname and not (
                name == 'The Hacker News' and parsed.hostname == 'thehackernews.com'):
            return None
        return item, url, sources.iso(item.findtext('pubDate'))

    items = [sources.rss(raw) for raw in feeds]
    lists = [sources.each(i, read) for i in items]
    note_unread(name, [exc for found in lists for exc in found.bad])
    rows, newest = [], ''
    for item, url, published in (entry for found in lists for entry in found):
        title = ' '.join(html.unescape(item.findtext('title','')).replace('\u00ad','').split())[:300]
        newest = max(newest, published)
        day = published[:10]
        source = item.findtext('source',name)
        title = title.removesuffix(' - '+source)
        if name == GERMAN:
            # Manche Häuser hängen ihren Namen oder das Ressort zusätzlich an.
            title = re.sub(r' - (?:Wirtschaft|Politik|Digital|Panorama)$', '', title.removesuffix(' - '+source).removesuffix('Borns IT- und Windows-Blog')).strip()
            if STOCKS.search(title):
                continue
        if name == 'SANS ISC':
            if title.startswith('ISC Stormcast'):
                continue  # Podcast ohne eigenen Inhalt in der Überschrift
            title = re.sub(r',?\s*\([A-Z][a-z]{2}, [A-Z][a-z]{2} \d+\w*\)$','',title)
        topic = next((t for t,p in TOPICS if re.search(p,title,re.I)),ANALYSIS if name in ANALYSES else None)
        if name == GERMAN and topic == 'Angriff' and DENIAL.search(title):
            continue
        if topic and start <= day <= end:
            rows.append((title,day,url,source,topic,published,
                         sources.cves(title,item.findtext('description'))))
    with database() as db:
        if name == GERMAN and not get_meta(db, 'german_since'):
            set_meta(db, 'german_since', end)
        known = {r[0] for r in db.execute('SELECT title FROM reports')}
        # Google verlinkt nur weiter und nennt je Abruf einen anderen Verlag. Tag, Link und Verlag einer bekannten Meldung bleiben deshalb.
        direct = urlparse(RSS[name]).hostname != 'news.google.com'
        # Ändert ein Verlag die Überschrift, bleibt es derselbe Artikel. Es gilt die neueste Fassung, und sie ist keine neue Meldung.
        rows = list({r[2]: r for r in sorted(rows, key=lambda r: r[5])}.values())
        for title, _, url, *_ in rows:
            old = [r[0] for r in db.execute('SELECT title FROM reports WHERE url=? AND title<>?', (url, title))]
            for before in old:
                known.add(title)
                db.execute('DELETE FROM reports WHERE title=?', (before,))
        rows.sort(key=lambda r: r[5], reverse=direct)
        db.executemany('INSERT INTO reports VALUES(?,?,?,?,?) ON CONFLICT(title) DO UPDATE SET topic=excluded.topic'
                       +(',day=excluded.day,url=excluded.url,source=excluded.source' if direct else ''),(r[:5] for r in rows))
        db.executemany('INSERT INTO report_meta VALUES(?,?,?) ON CONFLICT(title) DO UPDATE SET sector=excluded.sector'
                       +(',published=excluded.published' if direct else ''),((r[0],r[5],FIXED_SECTOR.get(name) or analysis.sector(r[0])) for r in rows))
        db.executemany("INSERT OR IGNORE INTO links VALUES('report',?,?)",((r[0],c) for r in rows for c in r[6]))
        track(db, name, {r[0]: '' for r in rows}, known)
        db.execute('INSERT OR REPLACE INTO feeds VALUES(?,?)',(name,newest or end))
        set_meta(db, 'feed:'+name, json.dumps(dict(read=sum(map(len, items)), kept=len(rows))))


def prune():
    """Nur Altes löschen. Einträge nach heute heißen, dass die Uhr nachgeht, und kein Abruf holte sie später nach."""
    start, end = window()
    with database() as db:
        for table,col in [('k','added'),('reports','day')]:
            db.execute(f'DELETE FROM {table} WHERE {col}<?',(start,))
        db.execute('DELETE FROM n WHERE pub<? AND id NOT IN (SELECT id FROM k)',(start,))
        db.execute('DELETE FROM advisories WHERE substr(updated,1,10)<?',(start,))
        db.execute('DELETE FROM claims WHERE substr(discovered,1,10)<?',(start,))
        db.execute('DELETE FROM breaches WHERE substr(added,1,10)<?',(start,))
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
        db.execute('DELETE FROM guidance WHERE day<?',((dt.date.fromisoformat(end)-dt.timedelta(days=GUIDANCE_DAYS)).isoformat(),))
        db.execute("UPDATE seen SET state='' WHERE state<>'' AND since<?",(now(-NEW_FOR),))
        db.execute("""UPDATE seen SET state='' WHERE state<>'' AND id NOT IN (SELECT id FROM n UNION SELECT id FROM k UNION SELECT id FROM advisories
                      UNION SELECT title FROM reports UNION SELECT id FROM claims UNION SELECT id FROM breaches UNION SELECT url FROM guidance) AND source<>?""", (TIMELINES,))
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
        collect_cases()
        save_briefing()
        save_day()
        check_rules()
        evaluated = window()
        status['evaluated'] = now()  # Daran erkennt eine offene Seite, dass sie neu laden muss.
    index_soon()
    deliver_soon()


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


def vendor_entry(name, count, last, products, also=(), initials=None):
    """Ein Hersteller der Suchliste. products: Name -> Zahl der CVEs. Die Suchtexte sind vorbereitet, damit jede Eingabe schnell bleibt."""
    names, initials = [analysis.norm(name), *also], initials or {}
    products = dict(sorted(products.items(), key=lambda p: -p[1]))
    texts = {p: analysis.norm(p)+(' '+initials[p] if p in initials else '') for p in products}
    return dict(name=name, count=count, last=last, products=products, names=names, joined={analysis.joined(n) for n in names}, texts=texts, initials=initials,
                text=' '.join(names+[n.replace(' ','') for n in names]), blob='\n'.join(texts.values()))


@lru_cache(maxsize=1)
def catalogue():
    """Mitgelieferte Liste aus allen CVEs seit 1999, erzeugt von hersteller.py. Der Abgleich lernt daraus Schreibweisen."""
    data = json.loads(sources.gunzip((ROOT/'hersteller.json.gz').read_bytes()))
    entries = [vendor_entry(name, count, last, dict(zip(products[::2], products[1::2])), also, initials)
               for name, count, last, products, also, initials in data['hersteller']]
    analysis.learn([v['names'] for v in entries])
    return data['stand'], entries


def load_vendors():
    """Mitgelieferte Liste, ergänzt um Hersteller und Produkte, die seitdem neu in den CVE-Daten stehen."""
    with database() as db:
        rows = db.execute("SELECT DISTINCT vendor,product,cve,substr(n.pub,1,4) FROM affected LEFT JOIN n ON n.id=cve WHERE vendor<>'' ORDER BY cve,vendor,product").fetchall()
    stand, known = catalogue()
    where = {}
    for i, v in enumerate(known):
        for name in v['joined']:
            where.setdefault(name, i)
    new = {}
    for vendor, product, cve, year in rows:
        key = analysis.joined(analysis.vendor_key(vendor))
        if not key or len(vendor) > 80:
            continue
        i = where.get(key, where.get(analysis.joined(analysis.norm(vendor))))
        if i is None:
            i = where[key] = len(known)+len(new)
        entry = new.setdefault(i, dict(name=vendor, cves=set(), last=0, products=defaultdict(set)))
        entry['cves'].add(cve)
        entry['last'] = max(entry['last'], int(year or 0))
        product = analysis.product_core(product)
        if analysis.norm(product) and len(product) <= 80:
            entry['products'][product].add(cve)
    result = list(known)
    for i, entry in new.items():
        old = known[i] if i < len(known) else None
        have = {analysis.norm(p) for p in old['products']} if old else set()
        # Ein führender Herstellername zählt nicht: „Microsoft Exchange Server“ steht schon als „Exchange Server“ in der Liste.
        fresh = {}
        for product, cves in entry['products'].items():
            text = analysis.norm(product)
            short = next((text[len(n)+1:] for n in (old['names'] if old else ()) if text.startswith(n+' ')), text)
            if text not in have and short not in have:
                have.add(text)
                fresh[product] = len(cves)
        if old:
            last = max(old['last'], entry['last'])
            result[i] = vendor_entry(old['name'], old['count'], last, {**old['products'], **fresh}, old['names'][1:], old['initials']) if fresh else dict(old, last=last)
        else:
            result.append(vendor_entry(entry['name'], len(entry['cves']), entry['last'] or int(window()[1][:4]), fresh))
    return dict(stand=stand, vendors=result, products=sum(len(v['products']) for v in result))


@lru_cache(maxsize=1)
def statistics():
    """Mitgelieferte Jahreswerte aus allen CVEs, erzeugt von hersteller.py."""
    return json.loads(sources.gunzip((ROOT/'statistik.json.gz').read_bytes()))


def history(params):
    """Jahreswerte seit 1999, mit vendor zusätzlich der Verlauf eines Herstellers."""
    data, vendor = statistics(), analysis.norm(params.get('vendor','')[:80])
    if not params.get('vendor'):
        return dict(stand=data['stand'], years=data['jahre'])
    keys = {analysis.joined(vendor), analysis.joined(analysis.vendor_key(vendor))}
    name = next((v['name'] for v in catalogue()[1] if keys & v['joined']), '')
    return dict(vendor=name, years=data['verlauf'].get(name, {}))


def match_rank(words, name):
    text = ' '+name+' '
    return 1 if ' '+words+' ' in text else 2 if ' '+words in text else 3


def vendors(params):
    """Suchliste für die Watchlist. Jedes Wort muss im Hersteller oder im Produkt vorkommen: „cisco asa“, „exchange“, „dlink“."""
    data, words = cached('vendors', load_vendors), analysis.norm(params.get('q','')[:80]).split()
    q, whole, found = ' '.join(words), params.get('all',''), []
    if params.get('q','').strip() and not words:
        return dict(stand=data['stand'], known=len(data['vendors']), products=data['products'], total=0, vendors=[])
    for v in data['vendors']:
        rest = [w for w in words if w not in v['text']]
        if any(w not in v['blob'] for w in rest):
            continue
        hits = v['products']
        # Zuerst der genaue Herstellername, dann Treffer am Wortanfang, dann mitten im Wort. Innerhalb davon zählt die Menge der CVEs.
        if not words:
            rank, weight = 0, v['count']
        elif not rest:
            rank, weight = 0 if analysis.joined(q) in v['joined'] else min(match_rank(q, n) for n in v['names']), v['count']
        else:
            hits = {p: n for p, n in hits.items() if all(w in v['texts'][p] for w in rest)}
            if not hits:
                continue
            ranks = {p: match_rank(' '.join(rest), v['texts'][p]) for p in hits}
            rank = min(ranks.values())
            weight = max(n for p, n in hits.items() if ranks[p] == rank)
            hits = {p: hits[p] for p in sorted(hits, key=lambda p: (ranks[p], -hits[p], p))}
        # Ganzes Wort und Wortanfang zählen gleich, sonst stünde bei „micro“ jedes Micro-Produkt vor Microsoft.
        found.append(((0, 1, 1, 2)[rank], -weight, v['name'], v, hits))
    found.sort(key=lambda f: f[:3])
    start = int(params['offset']) if re.fullmatch(r'\d{1,6}', params.get('offset','')) else 0
    shown = [f for f in found if f[2] == whole] if whole else found[start:start+20]
    return dict(stand=data['stand'], known=len(data['vendors']), products=data['products'], total=len(found), vendors=[
        dict(name=v['name'], count=v['count'], last=v['last'], more=0 if whole else max(0, len(hits)-8), also=v['names'][1:4],
             products=list(hits.items())[:None if whole else 8]) for _, _, _, v, hits in shown])


def products(params):
    """Eingabehilfe im Formular: passende Hersteller oder, wenn einer genannt ist, dessen Produkte."""
    q, vendor = analysis.norm(params.get('q','')[:80]), params.get('vendor','')[:80]
    known = cached('vendors', load_vendors)['vendors']
    if vendor:
        keys = {analysis.joined(analysis.vendor_key(vendor)), analysis.joined(analysis.norm(vendor))}
        entry = next((v for v in known if keys & v['joined']), dict(products={}))
        fits = [(p, n, entry['texts'][p]) for p, n in entry['products'].items() if q in entry['texts'][p]]
    else:
        # Für den Verlauf nur Hersteller anbieten, zu denen es einen gibt.
        fits = [(v['name'], v['count'], min(v['names'], key=lambda n: not n.startswith(q))) for v in known if q in v['text'] and (not params.get('history') or v['name'] in statistics()['verlauf'])]
    return dict(names=[name for name, _, _ in sorted(fits, key=lambda f: (not f[2].startswith(q), -f[1], f[0]))[:15]])


def watch_add(data):
    """Eintrag anlegen. Mit id wird ein vorhandener geändert: Er behält Kritikalität und Art, auch wenn die Version erst später dazukommt."""
    values, number = [], data.get('id')
    if number is not None and type(number) is not int:
        raise ValueError('Ungültiger Eintrag')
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
            if number is None and db.execute('SELECT count(*) FROM watch').fetchone()[0] >= 100:
                raise ValueError('Die Watchlist ist auf 100 Einträge begrenzt')
            try:
                if number is None:
                    db.execute('INSERT INTO watch(vendor,product,version,created) VALUES(?,?,?,?)', (*values, now()))
                elif not db.execute('UPDATE watch SET vendor=?,product=?,version=? WHERE id=?', (*values, number)).rowcount:
                    raise ValueError('Dieser Eintrag ist nicht mehr vorhanden')
            except sqlite3.IntegrityError:
                raise ValueError('Dieser Eintrag ist bereits vorhanden')
        refresh_matches()
        save_briefing()


def watch_rate(data):
    """Kritikalität und Art eines Eintrags. Ohne Angabe gilt „hoch“, siehe profil.UNSET."""
    number, value, category = data.get('id'), data.get('weight'), data.get('category', '')
    if type(number) is not int or set(data)-{'id', 'weight', 'category'} or not isinstance(category, str) or category not in profil.TECHNOLOGIES:
        raise ValueError('Ungültiger Eintrag')
    with watch_lock, database() as db:
        if not db.execute('UPDATE watch SET weight=?,category=? WHERE id=?', (None if value is None else profil.weight(value), category, number)).rowcount:
            raise ValueError('Dieser Eintrag ist nicht mehr vorhanden')
    save_day()


def watch_delete(data):
    if type(data.get('id')) is not int:
        raise ValueError('Ungültiger Eintrag')
    with watch_lock:
        with database() as db:
            db.execute('DELETE FROM watch WHERE id=?', (data['id'],))
        refresh_matches()
        save_briefing()


# --- Lieferbeziehungen ----------------------------------------------------

def prepare(n):
    """Eine Vergabe mit Schlüsseln nach den heutigen Regeln, None ohne Beteiligte. Gleiche Texte liegen nur einmal im Speicher."""
    def read(part, rule):
        found = {}
        for name in n[part]:
            hit = rule(name if isinstance(name, str) else name[1])
            if hit:
                # Allerweltsnamen gelten je Land als eigene Firma.
                key = hit[0]+' '+n['country'].lower() if rule is ketten.firm and hit[0] in ketten.GENERIC else hit[0]
                if rule is ketten.firm:
                    key = ketten.spelled(key)
                found.setdefault(sys.intern(key), sys.intern(hit[1]))
        return tuple(found.items())

    buyers, winners = read('buyers', ketten.house), read('winners', ketten.firm)
    if not buyers or not winners:
        return None
    helpers = tuple(h for h in read('helpers', ketten.firm) if h[0] not in dict(winners))
    return dict({k: sys.intern(n.get(k) or 'Gesundheitswesen') for k in ('country','kind','sector')}, id=n['id'], day=n['day'], title=n['title'], buyers=buyers, winners=winners, helpers=helpers, mark=n.get('mark') or '', replaces=n.get('replaces') or '')


@lru_cache(maxsize=1)
def shipped_awards():
    """(Stand, Vergaben, Nummern überholter Fassungen): mitgeliefert seit 2018, erzeugt von lieferanten.py."""
    data = json.loads(sources.gunzip((ROOT/'lieferketten.json.gz').read_bytes()))
    rows = [prepare(dict(zip(('id','day','country','title','kind','sector','buyers','winners','helpers','mark'), row))) for row in data.pop('vergaben')]
    return data['stand'], [r for r in rows if r], frozenset(data['ersetzt'])


def current_awards():
    """(mitgelieferte, nachgeladene, Nummern überholter Fassungen). Überholtes bleibt gespeichert, zählt aber nirgends mit."""
    with database() as db:
        fresh = [json.loads(r[0]) for r in db.execute('SELECT data FROM awards')]
    _, known, gone = shipped_awards()
    fresh = [n for n in map(prepare, fresh) if n]
    gone = gone | ketten.outdated([*known, *fresh])
    return [n for n in known if n['id'] not in gone], [n for n in fresh if n['id'] not in gone], gone


def awards():
    """Neue Vergaben von TED holen. Fünf Tage Überlappung, weil Bekanntmachungen nachträglich erscheinen."""
    with database() as db:
        since = get_meta(db, 'awards_until') or shipped_awards()[0]
    since = (dt.date.fromisoformat(since)-dt.timedelta(days=5)).isoformat()
    token, found, page = None, [], 0
    while True:
        rows, token, count = ketten.ted(fetch(ketten.TED, body=ketten.request(since, token)))
        found += rows
        page += 1
        status['detail'] = 'Seite {}'.format(page)
        # Auch eine leere Seite liefert eine Marke, das Ende ist die leere Liste.
        if not count or not token:
            break
        if page > 200:
            raise ValueError('TED liefert ungewöhnlich viele Seiten')
        time.sleep(.3)
    with database() as db:
        db.executemany('INSERT OR REPLACE INTO awards VALUES(?,?,?)', ((n['id'], n['day'], json.dumps(n, ensure_ascii=False)) for n in found))
        set_meta(db, 'awards_until', window()[1])
        track(db, 'TED', {})
        db.execute('INSERT OR REPLACE INTO feeds VALUES(?,?)', ('TED', window()[1]))


# Branche der Vergabe -> Branche der Meldungen
NEWS_SECTORS = {'Gesundheitswesen': 'Gesundheitswesen', 'Öffentliche Verwaltung': 'Behörden', 'Bildung': 'Bildung', 'Energie und Wasser': 'Energie', 'Verkehr und Post': 'Verkehr und Logistik', 'Wirtschaft und Finanzen': 'Finanzwesen'}


def load_supply():
    """Vergaben nach Lieferant und Einrichtung ordnen und mit Vorfällen und CVEs der letzten 30 Tage verbinden."""
    with database() as db:
        until = get_meta(db, 'awards_until')
        headlines = db.execute("SELECT title,day,url,source,topic,coalesce(sector,'') FROM reports LEFT JOIN report_meta USING(title) ORDER BY coalesce(published,day) DESC").fetchall()
        severe = db.execute("SELECT DISTINCT vendor,cve FROM affected JOIN n ON n.id=cve WHERE vendor<>'' AND score>=9").fetchall()
    stand, (known, fresh, _) = shipped_awards()[0], current_awards()
    firms, houses, notices = {}, {}, {}

    def entry(store, key, name, land):
        e = store.setdefault(key, dict(key=key, names=Counter(), notices=[], country=Counter(), land=land))
        e['names'][name] += 1
        return e

    for n in {n['id']: n for n in [*known, *fresh]}.values():
        notices[n['id']] = n
        for store, part in ((firms, 'winners'), (houses, 'buyers')):
            for key, name in n[part]:
                e = entry(store, key, name, n['country'])
                e['notices'].append(n)
                e['country'][n['country']] += 1
        for key, name in n['helpers']:
            entry(firms, key, name, n['country']).setdefault('helping', []).append(n)
    names = {}
    for part, store in (('firms', firms), ('houses', houses)):
        for e in store.values():
            e['part'], e['alerts'], e['critical'] = part, [], 0
            e['name'] = part == 'firms' and ketten.LABELS.get(e['key']) or max(e['names'], key=lambda n: (e['names'][n], -len(n), n))
            e['notices'].sort(key=lambda n: (n['day'], n['id']), reverse=True)
            e['called'] = ketten.aliases(e['key'], e['names']) if part == 'firms' else {e['key']}
            # Bei Allerweltsnamen muss auch das Land passen.
            e['common'] = part == 'firms' and e['key'] not in ketten.LABELS and any(n in ketten.GENERIC for n in e['called'])
            for name in e['called']:
                names.setdefault(name, []).append(e)
    # Vorfälle nur bei übereinstimmendem ganzen Namen, nie über einen gemeinsamen Wortanfang.
    for case in incidents():
        if case.get('headline'):
            continue  # Schlagzeilen ohne bekanntes Opfer folgen unten mit eigener Prüfung.
        called = ketten.forms(case['victim'])
        site = re.fullmatch(r'(?:www\.)?([\w-]{5,})\.(?:[a-z]{2,3}\.)?[a-z]{2,}', case['victim'].strip().lower())
        if site:
            called.add(ketten.bare(site[1]))
        for e in {id(e): e for name in called for e in names.get(name, ())}.values():
            # „BWI Group“ aus China ist nicht die BWI der Bundeswehr: Auch bei kurzen Namen muss das Land passen, außer bei bekannten Konzernen.
            short = e['key'] not in ketten.LABELS and all(len(n) <= 4 for n in called & e['called'])
            if (short or e['common'] or called & ketten.GENERIC) and case['country'] not in (e['country'] or {e['land']}):
                continue
            # Eine Schlagzeile, die den Namen nur erwähnt, macht aus der Behauptung der Täter keinen Bericht.
            reports = [r for r in case['reports'] if any(ketten.victim(r['title'], n) for n in e['called'])]
            state = case['status'] if reports or any(s.get('press') for s in case['sources']) else 'behauptet'
            # Behaupten es nur die Täter und passt nur ein einzelnes Wort, kann es eine gleichnamige Firma sein.
            unsure = e['key'] in ketten.LABELS and called & e['called'] <= ketten.EVERYDAY and case['country'] not in e['country'] or state == 'behauptet' and e['part'] == 'firms' and e['key'] not in ketten.LABELS and all(' ' not in n for n in called & e['called'])
            e['alerts'].append(dict(title=case['victim'], day=case['day'], country=case['country'], groups=case['groups'], status=state, sources=(reports+case['sources'])[:2], unsure=unsure,
                proof=[claim_proof(s['id'], s['name'], case['victim'], s['group'], s['day'], s['url'], s['press']) for s in case['sources']]+[report_proof(r) for r in reports]))
    cves = defaultdict(set)
    for vendor, cve in severe:
        # Ohne Kürzung um das Land: „Linux Polska“ ist nicht der Linux-Kernel.
        for e in names.get(ketten.bare(vendor), ()):
            if e['part'] == 'firms' and (e['key'] in ketten.LABELS or len(ketten.bare(vendor)) >= 4 and any(ketten.cut(ketten.RIGHTS, ketten.plain(n)) == ketten.bare(vendor) for n in e['names'])):
                cves[e['key']].add(cve)
    for key, found in cves.items():
        firms[key]['critical'] = len(found)
    # In Überschriften zählen nur unverwechselbare Namen: mehrere Wörter, bekannte Konzerne oder Lieferanten mit vielen Vergaben.
    # Ein Name kann für mehrere Einträge stehen: Manche Lieferanten vergeben auch selbst Aufträge.
    telling = {name: [e for e in found if ' ' in name and len(name) >= 8 or len(name) >= 3 and e['key'] in ketten.LABELS or len(name) >= 5 and len(e['notices']) >= 10]
               for name, found in names.items() if name not in ketten.GENERIC and name not in analysis.COMMON and name not in ('rise', 'epic')}
    news = []
    for title, day, url, source, topic, sector in headlines:
        # Beide Schreibweisen haben dieselben Wörter an denselben Stellen, deshalb zählen ihre Treffer zusammen.
        spans = [(i, i+size, e, ' '.join(tokens[i:i+size])) for tokens in (analysis.norm(t).split() for t in ketten.spellings(title)) for size in range(1, 7) for i in range(len(tokens)-size+1)
                 if ' '.join(tokens[i:i+size+1]) not in ketten.WHOLE for e in telling.get(' '.join(tokens[i:i+size]), ())]
        # „CompuGroup Medical“ schlägt einen kürzeren Namen, der darin steckt.
        found = {(e['part'], e['key']): (e, name) for a, b, e, name in spans if not any(c <= a and b <= d and d-c > b-a for c, d, _, _ in spans)}
        if topic in ('Ransomware','Datenabfluss','Angriff'):
            for e, name in found.values():
                if ketten.victim(title, name) and not any(title == s.get('title') for a in e['alerts'] for s in a['sources']):
                    e['alerts'].append(dict(title=title, day=day, groups=[], status='berichtet', sources=[dict(title=title, source=source, url=url)], proof=[report_proof(dict(title=title, day=day, url=url, source=source))]))
        if sector in NEWS_SECTORS.values() or found and topic in ('Ransomware','Datenabfluss','Angriff'):
            news.append(dict(title=title, day=day, url=url, source=source, topic=topic, sector=sector, names=[dict(key=e['key'], part=e['part'], name=e['name']) for e, _ in found.values()][:4]))
    for store in (firms, houses):
        for e in store.values():
            e['alerts'].sort(key=lambda a: a['day'], reverse=True)
    return dict(until=until or stand, firms=firms, houses=houses, news=news, notices=list(notices.values()))


def warning(e):
    """Leer, „behauptet“ oder „berichtet“. Eine reine Behauptung der Täter darf nicht wie ein gemeldeter Vorfall aussehen."""
    return '' if not e['alerts'] else 'behauptet' if all(a['status'] == 'behauptet' for a in e['alerts']) else 'berichtet'


def shown_alerts(e):
    """Ohne die ausführlichen Belege, die nur die eigene Lieferantenliste braucht."""
    return [{k: v for k, v in a.items() if k != 'proof'} for a in e['alerts']]


REGION = {'DACH': {'DEU','AUT','CHE'}}


def running_since():
    """Rahmenverträge laufen in der Regel höchstens vier Jahre. Was davor vergeben wurde, gilt als frühere Beziehung."""
    return (dt.date.fromisoformat(window()[1])-dt.timedelta(days=4*365+1)).isoformat()


def supply(params):
    """Suchliste der Lieferanten oder Einrichtungen, mit id die Kette eines Eintrags."""
    data, part = cached('supply', load_supply), 'houses' if params.get('part') == 'houses' else 'firms'
    area = REGION.get(params.get('country','')) or ({params['country']} if params.get('country') else None)
    branch = params.get('sector','')
    inside = lambda n: (not area or n['country'] in area) and (not branch or n['sector'] == branch)
    if params.get('id'):
        return supply_chain(data, part, params['id'][:200], inside)
    words, rows = analysis.norm(params.get('q','')[:80]).split(), []
    for e in data[part].values():
        text = ' '.join([e['key'], *map(analysis.norm, e['names'])])
        if any(w not in text for w in words):
            continue
        found, helping = [n for n in e['notices'] if inside(n)], [n for n in e.get('helping', ()) if inside(n)]
        # Reine Unterauftragnehmer nur auf Suche, sie haben keine eigene Vergabe.
        if found or words and helping:
            rows.append(supply_row(e, found, part, helping))
    rows.sort(key=lambda r: (-r['current'], -r['partners'], -r['count'], -r['helping'], r['name']))
    start = int(params['offset']) if re.fullmatch(r'\d{1,6}', params.get('offset','')) else 0
    alerts = [dict(supply_row(e, found, kind, helping), alerts=shown_alerts(e)) for kind in ('firms','houses') for e in data[kind].values() if e['alerts']
              for found, helping in [([n for n in e['notices'] if inside(n)], [n for n in e.get('helping', ()) if inside(n)])] if found or helping]
    alerts.sort(key=lambda a: (a['alerts'][0]['day'], a['current']), reverse=True)
    chosen = [n for n in data['notices'] if inside(n)]
    # Meldungen der Branche und solche, die einen Lieferanten oder Auftraggeber der Auswahl nennen.
    news = [n for n in data['news'] if (n['sector'] in NEWS_SECTORS.values() if not branch else n['sector'] == NEWS_SECTORS.get(branch))
            or any(any(map(inside, data[x['part']][x['key']]['notices'])) for x in n['names'])]
    # Beim Kürzen bleiben Meldungen mit genanntem Namen, die Reihenfolge ist trotzdem nach Datum.
    kept = {id(n) for n in sorted(news, key=lambda n: not n['names'])[:40]}
    return dict(until=data['until'], notices=len(chosen), firms=len({w[0] for n in chosen for w in n['winners']}), houses=len({b[0] for n in chosen for b in n['buyers']}),
                sectors=Counter(n['sector'] for n in data['notices'] if not area or n['country'] in area).most_common(), total=len(rows), rows=rows[start:start+20], alerts=alerts, news=[n for n in news if id(n) in kept], news_total=len(news))


def supply_row(e, found, part, helping=()):
    """partners zählt alle Geschäftspartner seit 2018, current nur die der letzten vier Jahre."""
    other, since = 'buyers' if part == 'firms' else 'winners', running_since()
    return dict(key=e['key'], part=part, name=e['name'], count=len(found), helping=len(helping), partners=len({p[0] for n in found for p in n[other]}), current=len({p[0] for n in found if n['day'] >= since for p in n[other]}),
                last=max((n['day'] for n in found or helping), default=''), country=e['country'].most_common(1)[0][0] if e['country'] else '',
                kinds=[k for k, _ in Counter(n['kind'] for n in found or helping).most_common(3)], critical=e['critical'], warned=warning(e))


def supply_chain(data, part, key, inside):
    e = data[part].get(key)
    if not e:
        raise ValueError('Dieser Eintrag ist nicht vorhanden')
    other, store = ('buyers', data['houses']) if part == 'firms' else ('winners', data['firms'])
    found, helping, partners, since = [n for n in e['notices'] if inside(n)], [n for n in e.get('helping', ()) if inside(n)], {}, running_since()
    for n in found:
        for p, _ in n[other]:
            partners.setdefault(p, []).append(n)
    brief = lambda n: dict(id=n['id'], day=n['day'], title=n['title'], kind=n['kind'], url=ketten.NOTICE+n['id'], joint=len(n['buyers']) > 1 and len(n['winners']) > 1)
    rows = [dict(key=p, name=store[p]['name'], count=len(ns), last=ns[0]['day'], old=ns[0]['day'] < since, country=ns[0]['country'], critical=store[p]['critical'], warned=warning(store[p]), notices=[brief(n) for n in ns[:6]]) for p, ns in partners.items()]
    rows.sort(key=lambda r: (not r['warned'], r['old'], -r['count'], r['name']))
    # Zweite Stufe: Bei einem Lieferanten, wen dessen Kunden noch beauftragen. Bei einer Einrichtung, wer dieselben Lieferanten nutzt.
    # Nur laufende Beziehungen auf beiden Seiten, sonst verbindet das Bild Verträge, die Jahre auseinanderliegen.
    back, shared = 'winners' if part == 'firms' else 'buyers', {}
    for p, ns in partners.items():
        for q in {q[0] for n in store[p]['notices'] if ns[0]['day'] >= since and n['day'] >= since and inside(n) for q in n[back]} - {key}:
            shared.setdefault(q, []).append(p)
    second = sorted(((q, ps) for q, ps in shared.items() if len(ps) > 1), key=lambda s: (-len(s[1]), data[part][s[0]]['name']))[:12]
    helpers = Counter(h for n in found for h, _ in n['helpers']) if part == 'firms' else Counter()
    leads = Counter(w for n in e.get('helping', []) if inside(n) for w, _ in n['winners'])
    small = lambda q, count: dict(key=q, name=data['firms'][q]['name'], count=count, warned=warning(data['firms'][q]))
    base = supply_row(e, found, part, helping)
    return dict(base, everywhere=len(e['notices']), spellings=[n for n, _ in e['names'].most_common(6)], alerts=shown_alerts(e), rows=rows[:200], more=max(0, len(rows)-200),
                second=[dict(key=q, name=data[part][q]['name'], count=len(ps), through=ps[:60], warned=warning(data[part][q])) for q, ps in second],
                helpers=[small(q, c) for q, c in helpers.most_common(12)], leads=[small(q, c) for q, c in leads.most_common(12)])


# --- Eigene Lieferanten ---------------------------------------------------
# Regeln und Grenzen stehen in eigene.py. Die Liste bleibt in dieser Datenbank: Persönliche Briefings, Berichte und Dashboards nennen betroffene Lieferanten, Suchindex und Security Briefing nicht. An eine KI gehen sie nur im eigenen Netz und nur mit Freigabe, siehe ai_personal.

OWN_TOPICS = ('Ransomware','Datenabfluss','Angriff')


def own_index():
    """Öffentliche Lieferanten nach Schreibweise und nach Wort, zum Vorschlagen und Wiederfinden einer Zuordnung."""
    spelled, words = defaultdict(set), defaultdict(set)
    for key, e in cached('supply', load_supply)['firms'].items():
        for name in e['names']:
            spelled[ketten.plain(name)].add(key)
            for word in ketten.bare(name).split():
                if len(word) >= 4 and word not in ketten.GENERIC and word not in analysis.COMMON:
                    words[word].add(key)
    return spelled, words


def own_resolve(ref, name):
    """Schlüssel können sich mit neuen Namensregeln ändern. Dann zählt die Schreibweise, unter der die Zuordnung bestätigt wurde."""
    firms, plain = cached('supply', load_supply)['firms'], ketten.plain(name)
    # Konzerne heißen in der Anzeige anders als in den Vergaben, ihr Schlüssel ist dafür fest.
    if ref in firms and (ref in ketten.LABELS or any(ketten.plain(n) == plain for n in firms[ref]['names'])):
        return ref
    found = cached('own_index', own_index)[0].get(plain, ())
    return next(iter(found)) if len(found) == 1 else None


def own_proposals(name, rejected):
    """Bis zu fünf öffentliche Einträge, die gemeint sein könnten. Zugeordnet wird nie von selbst."""
    firms, (spelled, words) = cached('supply', load_supply)['firms'], cached('own_index', own_index)
    exact, hit = spelled.get(ketten.plain(name), set()), ketten.firm(name)
    keys = [*sorted(exact), *([hit[0], ketten.SPELLED.get(hit[0].replace(' ', ''), '')] if hit else [])]
    rare = sorted((len(words[w]), w) for w in ketten.bare(name).split() if w in words and len(words[w]) <= 8)
    keys += [k for _, w in rare[:1] for k in sorted(words[w], key=lambda k: -len(firms[k]['notices']))[:3]]
    result = []
    for key in dict.fromkeys(keys):
        if key in firms and key not in rejected:
            e = firms[key]
            notices = e['notices'] or e.get('helping', [])
            result.append(dict(ref=key, name=e['name'], country=e['country'].most_common(1)[0][0] if e['country'] else notices[0]['country'], count=len(e['notices']),
                               customers=list(dict.fromkeys(b[1] for n in notices for b in n['buyers']))[:2], url=ketten.NOTICE+notices[0]['id'],
                               exact=exact == {key} and key not in ketten.LABELS, group=key in ketten.LABELS))
    return result[:5]


def names_itself(p, own, entry):
    """Nennt der Beleg den Lieferanten mit vollem Namen, obwohl der abgelehnte Eintrag anders heißt? Dann gilt das Nein nicht für ihn. own sind seine Schreibweisen."""
    if not own or entry['key'] in own or entry['key'] not in ketten.LABELS and own & entry['called']:
        return False
    if p['victim']:
        return bool(ketten.forms(p['victim']) & own)
    return any(ketten.victim(p['title'], o) and not any(n != o and ' '+o+' ' in ' '+n+' ' and ketten.victim(p['title'], n) for n in entry['called']) for o in own)


def own_meant(p, names, home):
    """Ist wirklich eine dieser Firmen gemeint und keine Schwester in einem anderen Land oder mit längerem Namen?"""
    if p['victim']:
        return not ketten.lands(p['victim'])-home
    return any(ketten.victim(p['title'], n) and not ketten.sister(p['title'], n, home) for n in names)


def own_evidence(supplier, links, claims, reports):
    """Belege aus den laufenden Meldungen: {Kennung: Beleg}. via nennt den Weg der Zuordnung und wie sicher er ist: 0 fraglich, 1 sicher, 2 auch die Webseite passt."""
    firms, own, forms, found = cached('supply', load_supply)['firms'], eigene.comparable(supplier['name']), ketten.forms(supplier['name']), {}
    called = forms if own else set()

    def add(item, way, sure):
        kept = found.setdefault(item['ref'], dict(item, via={}))
        kept['via'][way] = max(int(sure), kept['via'].get(way, 0))

    blocked, named_home, brief = set(), ketten.lands(supplier['name']), ''
    for link in links:
        key = own_resolve(link['ref'], link['name'])
        if not key:
            continue
        home = named_home or {c for c, _ in firms[key]['country'].most_common(1)} or {'DEU'}
        # Bei einem bekannten Konzern prüft load_supply seinen kurzen Namen schon selbst.
        if link['state'] == 'ja' and not own and not (key in ketten.LABELS and forms & firms[key]['called']):
            brief = eigene.brief(supplier['name'])
        for alert in firms[key]['alerts']:
            for p in alert['proof']:
                if link['state'] == 'nein':
                    if not names_itself(p, called, firms[key]):
                        blocked.add(p['ref'])
                    continue
                # Hinter einem Konzern stehen viele Firmen. Ein Vorfall bei einer Schwester ist kein Vorfall beim eigenen Lieferanten.
                group = key in ketten.LABELS
                names = forms | ({key} if group else firms[key]['called'])
                add(p, 'link '+link['ref'], not alert.get('unsure') and own_meant(p, names, home) and not (group and p['victim'] and not ketten.forms(p['victim']) & names))
    # Mehrere Wörter sind unverwechselbar genug. Ein einzelnes Wort kann eine gleichnamige Firma sein.
    telling, site, home = ' ' in own and len(own) >= 8, supplier['data']['domain'], named_home or {'DEU'}
    for p in {id(p): p for p in [*(p for n in called for p in claims['name'].get(n, ())), *(claims['domain'].get(site, ()) if site else ())]}.values():
        named, hosted = bool(ketten.forms(p['victim']) & called), bool(site) and p['domain'] == site
        if p['ref'] not in blocked:
            add(p, 'name', 2 if hosted and (named or set(' '.join(ketten.forms(p['victim'])).split()) & set(' '.join(forms).split())) else named and telling and own_meant(p, called, home))
    for text, p in reports if own else ():
        if p['ref'] not in blocked and any(' '+n+' ' in text and ketten.victim(p['title'], n) for n in called):
            add(p, 'name', telling and own_meant(p, called, home))
    for text, p in reports if brief else ():
        if p['ref'] not in blocked and ' '+brief+' ' in text and eigene.briefly(p['title'], brief):
            add(p, 'name', False)
    return found


def collect_cases(only=None):
    """Meldungen zu den eigenen Lieferanten als offene Fälle festhalten. Sie bleiben, auch wenn die Meldung nach 30 Tagen verschwindet."""
    with database() as db:
        db.row_factory = sqlite3.Row
        suppliers = own_rows(db, only)
        if not suppliers:
            return
        links = defaultdict(list)
        for r in db.execute('SELECT * FROM supplier_links'):
            links[r['supplier']].append(dict(r))
        claims = dict(name=defaultdict(list), domain=defaultdict(list))
        for r in db.execute('SELECT * FROM claims'):
            p = claim_proof(r['id'], r['source'], r['victim'], r['grp'], r['discovered'][:10], r['url'], r['press'])
            p['domain'] = re.sub(r'^www\.', '', (r['domain'] or '').strip().lower())
            for name in ketten.forms(r['victim']):
                claims['name'][name].append(p)
            claims['domain'][p['domain']].append(p)
        reports = [(''.join(' '+analysis.norm(t)+' ' for t in ketten.spellings(r['title'])), report_proof(r)) for r in db.execute('SELECT * FROM reports WHERE topic IN ('+in_list(OWN_TOPICS)+')')]
        def reopen(case, level, sure):
            """Aus einer geklärten Behauptung der Täter ist ein Bericht geworden. Es zählt der ganze Fall, nicht der einzelne Beleg."""
            if case['state'] == 'geklaert' and case['level'] == 1 < level and (sure > 0 or case['sure'] <= 0):
                db.execute("UPDATE supplier_cases SET state='',settled='',settled_by='' WHERE id=?", (case['id'],))
                case.update(state='', settled='')
            case['level'] = max(case['level'], level)

        for s in suppliers:
            found = own_evidence(s, links[s['id']], claims, reports)
            known = {r['ref']: dict(r, via=json.loads(r['via'])) for r in db.execute('SELECT * FROM supplier_proofs WHERE supplier=?', (s['id'],))}
            cases = {r['id']: dict(r, sure=-1, level=0) for r in db.execute('SELECT * FROM supplier_cases WHERE supplier=?', (s['id'],))}
            for p in known.values():
                case = cases[p['fall']]
                case.update(sure=max([case['sure'], *(v for w, v in p['via'].items() if w != 'eigene')]), level=max(case['level'], p['level']))
            for ref, p in sorted(found.items(), key=lambda x: (x[1]['day'], x[0])):
                old, sure = known.get(ref), max(p['via'].values())
                # Was jemand als falsche Firma abgelehnt hat, behält seine Stärke von damals. Sonst verschluckte es später auch stärkere Belege.
                if old and cases[old['fall']]['state'] == 'falsch':
                    continue
                # Dieselbe Gruppe nennt dieselbe Firma lange nach dem Klären erneut: ein neuer Vorfall unter alter Kennung.
                if old and cases[old['fall']]['state'] == 'geklaert' and eigene.days(p['day'], old['day']) > eigene.SPAN:
                    db.execute("UPDATE supplier_proofs SET ref=ref||' '||day WHERE supplier=? AND ref=?", (s['id'], ref))
                    old = None
                if old:
                    via, level = {**old['via'], **p['via']}, max(old['level'], p['level'])
                    if (via, level) != (old['via'], old['level']):
                        db.execute('UPDATE supplier_proofs SET via=?,level=?,url=?,medium=? WHERE supplier=? AND ref=?', (json.dumps(via), level, p['url'], p['medium'], s['id'], ref))
                    reopen(cases[old['fall']], level, sure)
                    continue
                case = eigene.place(cases.values(), dict(p, sure=sure))
                if case is None:
                    number = db.execute('INSERT INTO supplier_cases(supplier,first) VALUES(?,?)', (s['id'], p['day'])).lastrowid
                    case = cases[number] = dict(id=number, first=p['day'], state='', settled='', sure=sure, level=p['level'])
                reopen(case, p['level'], sure)
                case['sure'] = max(case['sure'], sure)
                db.execute('INSERT INTO supplier_proofs VALUES(?,?,?,?,?,?,?,?,?)', (s['id'], ref, case['id'], p['level'], p['day'], p['medium'], p['title'], p['url'], json.dumps(p['via'])))


def claim_proof(key, source, victim, group, day, url, press):
    """Beleg aus der Leak-Beobachtung. Erst ein verlinkter Pressebericht macht aus der Behauptung der Täter eine Meldung."""
    return dict(ref='taeter '+key, level=2 if press else 1, day=day, medium=urlparse(press).hostname or source if press else source, title=victim+(' ('+group+')' if group else ''), url=press or url, victim=victim)


def report_proof(r):
    return dict(ref='bericht '+r['url'], level=3 if analysis.confirms(r['title']) else 2, day=r['day'], medium=r['source'], title=r['title'], url=r['url'], victim='')


def own_rows(db, only=None):
    rows = db.execute('SELECT id,name,data,unlisted,changed FROM suppliers'+(' WHERE id=?' if only else '')+' ORDER BY name COLLATE NOCASE', (only,) if only else ()).fetchall()
    blank = dict.fromkeys(eigene.FIELDS, '')
    return [dict(id=r[0], name=r[1], data=dict(blank, **json.loads(r[2])), unlisted=r[3], changed=r[4]) for r in rows]


def own_list(params):
    """Alle eigenen Lieferanten mit Zuordnung und Fällen. kurz=1 liefert nur, was die Startseite braucht."""
    with database() as db:
        db.row_factory = sqlite3.Row
        suppliers, fresh = own_rows(db), fresh_sources(db)
        links, proofs, cases = defaultdict(list), defaultdict(list), defaultdict(list)
        for r in db.execute('SELECT * FROM supplier_links ORDER BY decided'):
            links[r['supplier']].append(dict(r))
        for r in db.execute('SELECT * FROM supplier_proofs ORDER BY level DESC,day DESC'):
            proofs[r['fall']].append(dict(r, via=json.loads(r['via']), sure=any(json.loads(r['via']).values())))
        for r in db.execute('SELECT * FROM supplier_cases ORDER BY first DESC,id DESC'):
            cases[r['supplier']].append(dict(r))
    order, rows = ('gemeldet','behauptet','pruefen','zuordnen','ruhig'), []
    rejected = {s: {own_resolve(l['ref'], l['name']) or l['ref'] for l in found if l['state'] == 'nein'} for s, found in links.items()}
    for s in suppliers:
        confirmed = [dict(ref=l['ref'], name=l['name'], key=own_resolve(l['ref'], l['name'])) for l in links[s['id']] if l['state'] == 'ja']
        listed = []
        for c in cases[s['id']]:
            found = proofs[c['id']]
            # Nach „Ja, unsere Firma“ zählen auch spätere Belege, die genau diesen Namen nennen.
            ours = any('bestaetigt' in p['via'] for p in found)
            sure = [p for p in found if p['sure'] or ours and 'name' in p['via'] and (p['ref'].startswith('taeter ') or not any(ketten.sister(p['title'], n, ketten.lands(s['name']) or {'DEU'}) for n in ketten.forms(s['name'])))]
            listed.append(dict(id=c['id'], first=c['first'], last=max((p['day'] for p in found), default=c['first']), state=c['state'], settled=c['settled'], settled_by=c['settled_by'], sure=bool(sure),
                               status=eigene.LEVELS[max((p['level'] for p in sure or found), default=1)], count=len(found),
                               proofs=[{k: p[k] for k in ('day','medium','title','url','level')} for p in found[:6]]))
        for c in listed:
            c['kind'] = 'pruefen' if not c['sure'] else 'behauptet' if c['status'] == 'behauptet' else 'gemeldet'
        # Der stärkste Fall steht vorn und bestimmt die Marke des Lieferanten.
        opened = sorted((c for c in listed if not c['state']), key=lambda c: order.index(c['kind']))
        # Nach dem Klären kam etwas Neues: Das soll auffallen.
        for c in opened:
            c['again'] = any(o['state'] == 'geklaert' and o['first'] <= c['first'] for o in listed)
        linked = any(l['key'] for l in confirmed)
        proposals = [] if linked or s['unlisted'] else own_proposals(s['name'], rejected.get(s['id'], ()))
        # Ohne passenden öffentlichen Eintrag gibt es nichts zu entscheiden. Dann zählen Name und Webseite, sofern sie etwas taugen.
        matched = linked or not proposals and bool(s['data']['domain'] or eigene.comparable(s['name']))
        state = opened[0]['kind'] if opened else 'ruhig' if matched else 'zuordnen'
        named = bool(eigene.comparable(s['name']))
        # Zugeordnet, aber in Schlagzeilen kaum zu erkennen. Bei einem bekannten Konzern zählt dessen Name.
        vague = linked and eigene.vague(s['name']) and not any(l['key'] in ketten.LABELS for l in confirmed)
        rows.append(dict(s, **s.pop('data'), links=confirmed, matched=matched, named=named, vague=vague, proposals=proposals, state=state, open=opened, past=[c for c in listed if c['state']]))
    weight = {'hoch': 0, 'mittel': 1, '': 2, 'gering': 3}
    rows.sort(key=lambda r: (order.index(r['state']), weight[r['weight']], analysis.norm(r['name'])))
    result = dict(total=len(rows), counts={**dict.fromkeys(order, 0), **Counter(r['state'] for r in rows)}, unmatched=sum(not r['matched'] for r in rows),
                  # Ohne frische Daten wäre „keine Meldung“ eine Behauptung ins Blaue.
                  stale=[n for n in ('ransomware.live','RansomLook','Google News','Google News Deutsch') if n not in fresh])
    if params.get('kurz'):
        return dict(result, rows=[{k: r[k] for k in ('id','name','state','weight','open')} for r in rows if r['open']][:8])
    return dict(result, rows=rows)


def own_id(db, data):
    if type(data.get('id')) is not int or not db.execute('SELECT 1 FROM suppliers WHERE id=?', (data['id'],)).fetchone():
        raise ValueError('Dieser Lieferant ist nicht mehr vorhanden')
    return data['id']


def own_store(db, number, name, fields):
    """Anlegen oder ändern. Name und Lieferantennummer gibt es nur einmal."""
    others = [r for r in own_rows(db) if r['id'] != number]
    if any(ketten.plain(r['name']) == ketten.plain(name) for r in others):
        raise ValueError('Diesen Lieferanten gibt es schon')
    if fields['number'] and any(r['data']['number'] == fields['number'] for r in others):
        raise ValueError('Diese Lieferantennummer ist schon vergeben')
    row = (name, ketten.plain(name), json.dumps({k: v for k, v in fields.items() if v}, ensure_ascii=False), now()+' '+secrets.token_hex(4))
    if number:
        before = db.execute('SELECT plain FROM suppliers WHERE id=?', (number,)).fetchone()[0]
        db.execute('UPDATE suppliers SET name=?,plain=?,data=?,changed=? WHERE id=?', (*row, number))
        if before != row[1]:
            db.execute("UPDATE suppliers SET unlisted='' WHERE id=?", (number,))
        return number
    if len(others) >= eigene.MOST:
        raise ValueError('Die Liste ist auf {} Lieferanten begrenzt'.format(eigene.MOST))
    return db.execute('INSERT INTO suppliers(name,plain,data,changed,created) VALUES(?,?,?,?,?)', (*row, now())).lastrowid


def own_link(db, number, ref, state='ja'):
    firms = cached('supply', load_supply)['firms']
    if not isinstance(ref, str) or ref not in firms:
        raise ValueError('Dieser öffentliche Eintrag ist nicht vorhanden')
    db.execute('INSERT OR REPLACE INTO supplier_links VALUES(?,?,?,?,?)', (number, ref, firms[ref]['name'], state, now()))


def own_save(data, user):
    number, ref, changed, other = data.pop('id', None), data.pop('ref', None), data.pop('changed', None), data.pop('andere', None)
    name, fields = eigene.check(data)
    cached('supply', load_supply)  # vorab, damit die Schreibsperre kurz bleibt
    with watch_lock:
        with database() as db:
            if number is not None:
                number = own_id(db, {'id': number})
                before, stamp = db.execute('SELECT name,changed FROM suppliers WHERE id=?', (number,)).fetchone()
                if stamp != changed:
                    raise ValueError('Dieser Lieferant wurde inzwischen geändert. Bitte neu öffnen')
                # An der 409 erkennt das Formular, dass es nachfragen soll.
                if other is not True and not eigene.same(before, name):
                    raise konto.Denied('Das ist eine andere Firma als bisher. Zuordnung und Meldungen gehen auf sie über. Stimmt das?', 409)
            # Der Knopf auf der öffentlichen Karte schickt nur Name und Eintrag. Steht die Firma schon in der Liste, bestätigt er die Zuordnung.
            same = db.execute('SELECT id FROM suppliers WHERE plain=?', (ketten.plain(name),)).fetchone() if ref is not None and number is None and not any(fields.values()) else None
            number = same[0] if same else own_store(db, number, name, fields)
            if ref is not None:
                own_link(db, number, ref)
        collect_cases(number)
    return dict(id=number)


def own_delete(data, user):
    with watch_lock, database() as db:
        own_forget(db, own_id(db, data))


def own_forget(db, number=None):
    own_unname(db, number)
    for table, column in (('supplier_proofs','supplier'),('supplier_cases','supplier'),('supplier_links','supplier'),('suppliers','id')):
        db.execute(f'DELETE FROM {table}'+(f' WHERE {column}=?' if number else ''), (number,) if number else ())


def own_unname(db, number):
    """Der Verlauf nennt eigene Risiken beim Namen des Lieferanten. Was es nur seinetwegen gab, verschwindet dort, ein öffentlicher Vorfall behält seinen öffentlichen Titel."""
    names = dict(db.execute('SELECT id,name FROM suppliers').fetchall())
    gone, others = {n for i, n in names.items() if number in (None, i)}, {ketten.plain(n) for i, n in names.items() if number not in (None, i)}
    cases = {'fall {}'.format(i): s in names and number not in (None, s) for i, s in db.execute('SELECT id,supplier FROM supplier_cases')}
    # Ist der Bericht aus dem Zeitraum gefallen, steht der Name auch an einem öffentlichen Vorfall, nach einer Umbenennung womöglich noch der alte.
    linked = {k for k, s in db.execute('SELECT key,supplier FROM archive_refs JOIN supplier_proofs USING(ref)') if s not in names or number in (None, s)}

    def rename(key, title):
        """Titel ohne den Namen, None heißt: ganz entfernen."""
        if key.startswith('fall '):
            # Fälle ohne Eintrag gehören zu Gelöschten, außer der Titel nennt jemanden aus der Liste.
            return title if cases.get(key, ketten.plain(title) in others) else None
        if key.startswith(('vorfall ','meldung ')) and (key in linked or title in gone) and ketten.plain(title) not in others:
            known = db.execute('SELECT data FROM archive WHERE key=?', (key,)).fetchone()
            return json.loads(known[0])['title'] if known else None if title in gone else title
        return title
    titles = {}
    for key, first, title in db.execute('SELECT key,first,title FROM risk_log ORDER BY first').fetchall():
        titles[key], now_ = title, rename(key, title)
        if now_ is None:
            db.execute('DELETE FROM risk_log WHERE key=? AND first=?', (key, first))
        elif now_ != title:
            db.execute('UPDATE risk_log SET title=? WHERE key=? AND first=?', (now_, key, first))
    for day, raw in db.execute('SELECT day,data FROM days').fetchall():
        data = json.loads(raw)
        top = [dict(r, title=t) for r, t in ((r, rename(r['key'], r['title'])) for r in data['top']) if t is not None]
        rest = {k: s for k, s in data.get('rest', {}).items() if rename(k, titles.get(k, '')) is not None}
        if (top, rest) != (data['top'], data.get('rest', {})):
            # Tageswerte bis Version 2.6 der früheren Zählung ergänzt day_risks aus risk_log, wenn Risiken fehlen. Hier fehlt nur das eben Entfernte.
            if 'rest' in data or data['risks'] <= len(data['top']):
                data['rest'] = rest
            db.execute('UPDATE days SET data=? WHERE day=?', (json.dumps(dict(data, top=top), ensure_ascii=False), day))


def own_clear(data, user):
    if data.get('sure') is not True:
        raise ValueError('Ungültige Anfrage')
    with watch_lock, database() as db:
        own_forget(db)


def own_assign(data, user):
    """Zuordnung zum öffentlichen Eintrag: ja, nein oder „Keine davon“. all bestätigt alle, deren voller Name genau einmal vorkommt."""
    if data.get('all') is True:
        with watch_lock:
            chosen = [(r['id'], p['ref']) for r in own_list({})['rows'] for p in r['proposals'] if p['exact']]
            with database() as db:
                for number, ref in chosen:
                    own_link(db, number, ref)
            collect_cases()
        return dict(done=len(chosen))
    cached('supply', load_supply)
    with watch_lock:
        with database() as db:
            number = own_id(db, data)
            if data.get('unlisted') is True:
                db.execute('UPDATE suppliers SET unlisted=? WHERE id=?', (window()[1], number))
            elif data.get('state') in ('ja','nein'):
                ref, gone = data.get('ref'), 0
                # Alte Zuordnungen, deren Eintrag nicht mehr zu finden ist, verschwinden mit. Lösen geht auch für sie.
                for old, name in db.execute("SELECT ref,name FROM supplier_links WHERE supplier=? AND state='ja'", (number,)).fetchall():
                    key = own_resolve(old, name)
                    if data['state'] == 'nein' and ref in (old, key) or data['state'] == 'ja' and key is None:
                        own_unlink(db, number, old, key, data['state'] == 'ja')
                        db.execute('DELETE FROM supplier_links WHERE supplier=? AND ref=?', (number, old))
                        ref, gone = key if key and data['state'] == 'nein' else ref, gone+1
                public = ref in cached('supply', load_supply)['firms'] if isinstance(ref, str) else False
                if data['state'] == 'ja' or public or not gone:
                    own_link(db, number, ref, data['state'])
                if data['state'] == 'ja':
                    db.execute("UPDATE suppliers SET unlisted='' WHERE id=?", (number,))
                elif public:
                    own_unlink(db, number, ref, ref)
            else:
                raise ValueError('Ungültige Anfrage')
        collect_cases(number)


def own_unlink(db, number, ref, key, followed=False):
    """Belege, die nur über diesen Eintrag kamen, gehören nicht zum Lieferanten. Alles andere bleibt. key ist der heutige Schlüssel des Eintrags oder None. followed heißt: Ein neuer Eintrag tritt an seine Stelle."""
    firms, name = cached('supply', load_supply)['firms'], db.execute('SELECT name FROM suppliers WHERE id=?', (number,)).fetchone()[0]
    own = ketten.forms(name) if eigene.comparable(name) else set()
    foreign = {p['ref'] for a in firms[key]['alerts'] for p in a['proof'] if not names_itself(p, own, firms[key])} if key else set()
    # Einen Namen aus eigene.brief() darf nur eine Zuordnung in Schlagzeilen suchen. Mit der letzten gehen auch diese Belege.
    brief = '' if own or followed or db.execute("SELECT 1 FROM supplier_links WHERE supplier=? AND state='ja' AND ref<>?", (number, ref)).fetchone() else eigene.brief(name)
    for proof, title, via in db.execute('SELECT ref,title,via FROM supplier_proofs WHERE supplier=?', (number,)).fetchall():
        via = json.loads(via)
        left = {w: s for w, s in via.items() if w != 'link '+ref and not (w == 'name' and (proof in foreign or brief and proof.startswith('bericht ') and eigene.briefly(title, brief)))}
        if not left:
            db.execute('DELETE FROM supplier_proofs WHERE supplier=? AND ref=?', (number, proof))
        elif left != via:
            db.execute('UPDATE supplier_proofs SET via=? WHERE supplier=? AND ref=?', (json.dumps(left), number, proof))
    db.execute('DELETE FROM supplier_cases WHERE supplier=? AND id NOT IN (SELECT fall FROM supplier_proofs)', (number,))


def own_case(data, user):
    """Fall klären, als falsche Firma markieren, wieder öffnen oder selbst eine Meldung des Lieferanten eintragen."""
    action = data.get('action')
    with watch_lock, database() as db:
        if action == 'melden':
            number, day = own_id(db, data), window()[1]
            # Ein Doppelklick ist kein zweiter Vorfall.
            if db.execute("SELECT 1 FROM supplier_cases c JOIN supplier_proofs p ON p.fall=c.id WHERE c.supplier=? AND c.state='' AND p.ref LIKE 'eigene %' AND p.day=?", (number, day)).fetchone():
                return
            case = db.execute('INSERT INTO supplier_cases(supplier,first) VALUES(?,?)', (number, day)).lastrowid
            db.execute('INSERT INTO supplier_proofs VALUES(?,?,?,3,?,?,?,?,?)', (number, 'eigene {}'.format(case), case, day, '', 'Der Lieferant hat uns informiert', '', json.dumps({'eigene': 1})))
            return
        if type(data.get('case')) is not int or not db.execute('SELECT 1 FROM supplier_cases WHERE id=?', (data['case'],)).fetchone():
            raise ValueError('Dieser Fall ist nicht mehr vorhanden')
        if action == 'unsere':
            for ref, via in db.execute('SELECT ref,via FROM supplier_proofs WHERE fall=?', (data['case'],)).fetchall():
                db.execute('UPDATE supplier_proofs SET via=? WHERE fall=? AND ref=?', (json.dumps(dict(json.loads(via), bestaetigt=1)), data['case'], ref))
        elif action in ('geklaert','falsch','offen'):
            db.execute('UPDATE supplier_cases SET state=?,settled=?,settled_by=? WHERE id=?', ('' if action == 'offen' else action, '' if action == 'offen' else now(), '' if action == 'offen' else user['name'] or user['mail'], data['case']))
        else:
            raise ValueError('Ungültige Anfrage')


def own_compare(db, raw):
    rows = own_rows(db)
    return dict(eigene.compare(raw, [dict(r['data'], id=r['id'], name=r['name']) for r in rows]), digest=digest([[r['id'], r['changed']] for r in rows]))


def own_check(data, user):
    """Vorschau, speichert nichts."""
    with database() as db:
        return own_compare(db, data.get('text'))


def own_import(data, user):
    with watch_lock:
        with database() as db:
            found = own_compare(db, data.get('text'))
            if found['digest'] != data.get('digest'):
                raise ValueError('Die Liste wurde inzwischen geändert. Bitte noch einmal prüfen')
            done, known = Counter(), {r['id']: r for r in own_rows(db)}
            for row in found['rows']:
                if row['state'] in ('neu','geaendert') or row['state'] == 'aehnlich' and data.get('similar') is True:
                    old = known[row['id']]['data'] if 'id' in row else dict.fromkeys(eigene.FIELDS, '')
                    own_store(db, row.get('id'), row['name'], dict(old, **row['fields']))
                    done['geaendert' if 'id' in row else 'neu'] += 1
        collect_cases()
    return dict(new=done['neu'], changed=done['geaendert'])


def own_export():
    with database() as db:
        return eigene.export([dict(r['data'], name=r['name']) for r in own_rows(db)])


def own_search(q):
    """Treffer in der eigenen Liste, frisch gelesen statt aus dem Index. So bleibt nach dem Löschen nichts zurück."""
    wanted, without, _ = suche.terms(q)
    if not wanted:
        return []
    with database() as db:
        rows = own_rows(db)
    found = []
    for r in rows:
        body = ' '.join(r['data'][f] for f in ('service','products','parent','domain','number','instead') if r['data'][f])
        text = suche.fold(r['name']), suche.fold(body)
        near = suche.grade(*text, json.dumps([wanted, without])) if all(w in ' '.join(text) for w in wanted) else -1
        if near >= 0:
            found.append((near, dict(ref=str(r['id']), day='', data=dict(id=r['id']), title=suche.excerpt(r['name'], wanted, whole=True), text=suche.excerpt(body, wanted) if body else [])))
    return [r for _, r in sorted(found, key=lambda f: f[0])]


# --- Volltextsuche --------------------------------------------------------

index_lock, index_wanted, index_broken = threading.Lock(), threading.Event(), threading.Event()


def index_file():
    return DB.with_name('suche.sqlite')


def fixed_rows():
    """Mitgelieferte Listen: Hersteller mit Produkten und die Vergaben."""
    for v in catalogue()[1]:
        yield 'hersteller', v['name'], str(v['last']), dict(count=v['count'], products=len(v['products'])), v['name'], ' · '.join([*v['names'][1:], *v['products'], *v['initials'].values()])
    for n in current_awards()[0]:
        yield award_row(n)


def award_row(n):
    people = lambda part: [dict(key=k, name=name) for k, name in n[part][:4]]
    return ('vergabe', n['id'], n['day'], dict(url=ketten.NOTICE+n['id'], kind=n['kind'], sector=n['sector'], country=n['country'], buyers=people('buyers'), winners=people('winners')),
            n['title'] or 'Vergabe '+n['id'], ' · '.join([*(name for part in ('buyers','winners','helpers') for _, name in n[part]), n['kind'], n['sector'], n['id']]))


def current_rows():
    """Alles aus den laufenden Abrufen."""
    with database() as db:
        db.row_factory = sqlite3.Row
        grouped = lambda sql: [(r[0], r[1]) for r in db.execute(sql)]
        gather = defaultdict(list)
        for key, text in grouped("SELECT DISTINCT cve,trim(vendor||' '||product) FROM affected") + grouped("SELECT cve,text FROM actions"):
            gather[key].append(text)
        cves = rows_of(db, 'SELECT c.id,c.pub,c.score,c.added,c.product,c.title,c.description,c.summary,names.name FROM combined c LEFT JOIN names USING(id)')
        old = rows_of(db, 'SELECT * FROM catalog WHERE id NOT IN (SELECT id FROM combined)')
        links = defaultdict(list)
        for kind, ref, cve in db.execute('SELECT kind,ref,cve FROM links'):
            links[kind, ref].append(cve)
        advisories = rows_of(db, 'SELECT id,source,title,url,updated,summary,severity FROM advisories')
        news = rows_of(db, 'SELECT r.*,sector FROM reports r LEFT JOIN report_meta USING(title)')
        leaks = rows_of(db, 'SELECT * FROM breaches')
        found = defaultdict(list)
        for system, name in db.execute('SELECT DISTINCT system,plugins.name FROM hits JOIN plugins ON plugins.id=plugin'):
            found[system].append(name or '')
        systems = rows_of(db, 'SELECT * FROM systems')
    join = lambda *values: ' · '.join(str(v) for v in values if v)
    for r in cves:
        yield 'cve', r['id'], r['pub'] or r['added'], dict(score=r['score'], kev=bool(r['added'])), join(r['id'], r['name'] or r['title']), join(r['description'], r['summary'], r['product'], *dict.fromkeys(gather[r['id']]))
    for r in old:
        yield 'cve', r['id'], r['added'], dict(score=None, kev=True), join(r['id'], r['title']), join(r['product'], r['action'])
    for r in advisories:
        yield 'warnung', r['id'], (r['updated'] or '')[:10], dict(url=r['url'], source=r['source'], severity=r['severity']), r['title'], join(r['id'], r['source'], r['summary'], *links['advisory', r['id']])
    for r in news:
        yield 'meldung', r['title'], r['day'], dict(url=r['url'], source=r['source']), r['title'], join(r['source'], r['topic'], r['sector'], *links['report', r['title']])
    used = Counter()
    for i in incidents():
        place = WORLD[i['country']][0] if i['country'] in WORLD else i['country']
        source = (i['reports']+i['sources'] or [{}])[0]
        # Namen in fremder Schrift bündelt der Abgleich nicht. Zwei Vorfälle dürfen dann nicht denselben Schlüssel haben.
        ref = i['victim']+' '+i['first']
        used[ref] += 1
        yield 'vorfall', ref+(' #{}'.format(used[ref]) if used[ref] > 1 else ''), i['day'], dict(url=source.get('url') or '', source=source.get('source') or source.get('name') or '', status=i['status'], groups=i['groups']), i['victim'], join(*i['groups'], i['sector'], place, *(r['title'] for r in i['reports']))
    for b in leaks:
        yield 'panne', b['id'], b['added'][:10], dict(url=b['url'], accounts=b['accounts']), b['title'], join(b['domain'], b['data'])
    shipped = {n['id'] for n in shipped_awards()[1]}
    for n in current_awards()[1]:
        if n['id'] not in shipped:
            yield award_row(n)
    supplies = cached('supply', load_supply)
    for part in ('firms','houses'):
        for e in supplies[part].values():
            yield 'partner', part+' '+e['key'], e['notices'][0]['day'] if e['notices'] else '', dict(part=part, key=e['key'], name=e['name'], count=len(e['notices']), warned=warning(e)), e['name'], join(*(n for n in e['names'] if n != e['name']))
    for r in systems:
        yield 'system', r['id'], '', dict(ip=r['ip'], os=r['os']), r['name'] or r['ip'], join(r['ip'], r['os'], r['repository'], *found[r['id']])


def index_soon():
    """Den Index im Hintergrund auffrischen. Kommt währenddessen ein neuer Auftrag, läuft danach noch eine Runde."""
    index_wanted.set()
    threading.Thread(target=index_run, daemon=True).start()


def index_drop():
    """Der Index enthält nichts, was es nicht auch anderswo gibt."""
    for suffix in ('','-wal','-shm'):
        index_file().with_name('suche.sqlite'+suffix).unlink(missing_ok=True)


def index_build():
    have = suche.stamps(index_file())
    if not have or index_broken.is_set():
        index_drop()
        index_broken.clear()
        have = {}
    fixed = digest(*(hashlib.sha256((ROOT/name).read_bytes()).hexdigest() for name in ('hersteller.json.gz','lieferketten.json.gz','ketten.py')),
                   # Berichtigt ein Abruf eine mitgelieferte Vergabe, verschwindet die alte Fassung auch aus der Suche.
                   sorted(current_awards()[2]))
    if have.get('fest') != suche.VERSION+' '+fixed:
        suche.build(index_file(), 'fest', fixed, fixed_rows())
    suche.build(index_file(), 'laufend', now(), current_rows())


def damaged(exc):
    """Beschädigt, nicht nur gesperrt oder ohne Platz."""
    return isinstance(exc, sqlite3.DatabaseError) and not isinstance(exc, sqlite3.OperationalError)


def index_run():
    with index_lock:
        while index_wanted.is_set():
            index_wanted.clear()
            try:
                try:
                    index_build()
                except sqlite3.DatabaseError as exc:
                    if not damaged(exc):
                        raise
                    index_broken.set()
                    index_build()
                status['errors'].pop('Volltextsuche', None)
            except Exception as exc:
                status['errors']['Volltextsuche'] = 'Der Suchindex konnte nicht aufgebaut werden: '+str(exc)
                print('Volltextsuche:', repr(exc), file=sys.stderr, flush=True)


def search(params):
    kind = params.get('kind','')
    if kind and kind not in suche.KINDS:
        raise ValueError('Unbekannter Filter')
    offset = int(params['offset']) if re.fullmatch(r'\d{1,6}', params.get('offset','')) else 0
    have, found = suche.stamps(index_file()), dict(total=0, counts={}, groups=[], ignored=[])
    if have:
        try:
            found = suche.search(index_file(), params.get('q',''), '' if kind == 'eigener' else kind, offset)
        except sqlite3.DatabaseError as exc:
            if not damaged(exc):
                raise
            have = {}
            index_broken.set()
            index_soon()
    mine = own_search(params.get('q',''))
    if mine:
        found.update(total=found['total']+len(mine), counts={'eigener': len(mine), **found['counts']})
        if kind in ('','eigener'):
            found['groups'] = [dict(kind='eigener', total=len(mine), rows=mine[offset:offset+suche.PAGE] if kind else mine[:5]), *([] if kind else found['groups'])]
    elif kind == 'eigener':
        found['groups'] = []
    # Ohne Fehlertext, der könnte Pfade verraten. Die Einzelheiten stehen im Protokoll.
    return dict(found, ready=set(have) >= set(suche.PARTS), failed='Volltextsuche' in status['errors'])


# --- Ablauf „Alles aktualisieren“ -----------------------------------------

HANDLERS = {'modified': nvd, 'Microsoft': msrc, 'GitHub Advisories': github, 'Cisco': cisco, 'Fortinet': fortinet,
            'BSI / CERT-Bund': bsi, 'CERT-EU': cert_eu, 'CERT.at': cert_at, 'CERT-FR': cert_fr, 'CERT@VDE': cert_vde, 'AWS': aws, 'NHS England': nhs,
            'Have I Been Pwned': breaches, 'FIRST EPSS': epss, 'ransomware.live': ransomware_live, 'RansomLook': ransomlook, 'TED': awards,
            TIMELINES: nist_timelines, **{name: partial(guidance_news, name) for name in GUIDANCE}}
SOURCES = ['CISA','modified','CVE List','Microsoft','GitHub Advisories','Cisco','Fortinet','BSI / CERT-Bund','CERT-EU','CERT.at','CERT-FR','CERT@VDE','AWS','NHS England','FIRST EPSS',
           'ransomware.live','RansomLook','Have I Been Pwned','TED',TIMELINES,*GUIDANCE,*RSS]
# Diese Anbieter begrenzen Abrufe. Innerhalb der Frist gilt der letzte Stand als aktuell. Auch ein gescheiterter Abruf zählt.
COOLDOWN = {'ransomware.live': 30, 'RansomLook': 30, 'GitHub Advisories': 15}


# Der automatische Abruf richtet sich nach dem Rhythmus der Anbieter. Häufiger gäbe es dort nichts Neues, nur unnötige Last.
# Abgezogen werden zwei Minuten Spielraum. Bei ransomware.live sind sie aufgeschlagen, weil 30 Minuten dort Pflicht sind.
PACE = {'GitHub Advisories': 15, 'ransomware.live': 32, 'RansomLook': 30, 'CISA': 60, 'modified': 120, 'CVE List': 60, 'Microsoft': 120, 'Cisco': 60, 'Fortinet': 60, 'BSI / CERT-Bund': 30, 'CERT-EU': 60,
        'CERT.at': 60, 'CERT-FR': 60, 'CERT@VDE': 240, 'AWS': 120, 'NHS England': 60, 'Have I Been Pwned': 60, 'CERT-EU Analysen': 240, 'SANS ISC': 30, 'FIRST EPSS': 240, 'BornCity': 60, 'Google News Deutsch': 30, 'CISA ICS Medical': 240, 'TED': 720,
        TIMELINES: 720, **dict.fromkeys(GUIDANCE, 240)}


def cooling(name, limits=COOLDOWN):
    if name not in limits:
        return False
    with database() as db:
        row = db.execute('SELECT ok,tried FROM fetches WHERE source=?', (name,)).fetchone()
    last = row and max(row[0] or '', row[1] or '' if name in COOLDOWN else '')
    return bool(last and last > now(-limits[name]))


def start_sync(auto=False):
    if not lock.acquire(False):
        return False
    # Der automatische Abruf überspringt Quellen. Deren Fehler und Hinweise gelten weiter.
    kept = {k: {n: v for n, v in status.get(k, {}).items() if auto and n in (*SOURCES, SCAN)} for k in ('errors', 'notes')}
    status.update(job='Start', detail='', plan=[], **kept)
    threading.Thread(target=sync, name='Abruf', args=(auto,), daemon=True).start()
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


# --- Versionscheck --------------------------------------------------------

VERSION_PACE = 720  # Minuten


def version_key(text):
    """Vergleichbar gemacht, eine Vorabversion steht vor ihrer fertigen. Alles andere als 1.2.3 oder 1.2.3-rc.1 ist keine Version."""
    found = re.fullmatch(r'v?(\d{1,5})\.(\d{1,5})\.(\d{1,5})(-[0-9A-Za-z.-]{1,40})?', text or '', re.A)
    return (*(int(n) for n in found.groups()[:3]), not found[4]) if found else None


def version_wanted():
    return bool(status.get('interval')) and os.environ.get('LAGEBILD_VERSIONSCHECK') != '0'


def version_check():
    """Fragt GitHub zweimal täglich nach der neuesten Fassung. Die Anfrage enthält nichts über diese Installation."""
    if not version_wanted():
        return
    with database() as db:
        last = db.execute("SELECT value FROM meta WHERE key='version_checked'").fetchone()
        if last and now(-VERSION_PACE) < last[0] <= now():
            return
        set_meta(db, 'version_checked', now())  # Vorher, damit auch ein gescheiterter Versuch die Pause einhält.
    try:
        tag = json.loads(fetch('https://api.github.com/repos/'+PROJECT+'/releases/latest', limit=1000000, until=time.monotonic()+20)).get('tag_name')
        if not isinstance(tag, str) or not version_key(tag):
            raise ValueError('unerwartete Antwort')
    except (FetchError, ValueError, AttributeError) as exc:
        return print('Versionscheck', exc, flush=True)
    with database() as db:
        set_meta(db, 'version_latest', tag.lstrip('v'))


def version_state():
    """Laufende Version und, falls es sie gibt, die neuere. Die Adressen entstehen hier und nicht aus der Antwort."""
    with database() as db:
        row = db.execute("SELECT value FROM meta WHERE key='version_latest'").fetchone()
    new = row[0] if row and version_wanted() and (version_key(row[0]) or (0,)) > (version_key(VERSION) or (0,)) else ''
    page = 'https://github.com/'+PROJECT
    return dict(now=VERSION, new=new, notes=page+'/releases/tag/v'+new if new else '', guide=page+'/blob/v'+new+'/README.md#aktualisieren' if new else '')


def scheduler():
    """Vergleicht mit der Uhrzeit, damit nach dem Ruhezustand des Rechners sofort aktualisiert wird."""
    checked = now()
    while not stopping.wait(10):
        try:
            version_check()
            deliver_soon()  # Verschobenes nach der Ruhezeit und Eskalationen warten nicht auf den nächsten Abruf.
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
        # Etwas Spielraum, sonst fiele jeder zweite Abruf wegen weniger Sekunden aus.
        pace = {k: v-2 for k, v in PACE.items()}
        due = [name for name in SOURCES if not (auto and cooling(name, pace)) or name=='CISA' and no_catalog()]
        # Der Ablauf steht vorab fest, damit die Oberfläche zeigen kann, wie viel ansteht.
        status['plan'] = [*due, *([SCAN] if scan_due(auto) else []), REVIEW]
        for name in due:
            status.update(job=name, detail='')
            try:
                for kind in ('errors', 'notes'):
                    status.setdefault(kind, {}).pop(name, None)
                if not auto and cooling(name):
                    with database() as db:
                        failed = db.execute('SELECT error FROM fetches WHERE source=?', (name,)).fetchone()[0]
                    status['notes'][name] = ('Letzter Abruf gescheitert' if failed else 'Noch aktuell')+', der Anbieter erlaubt höchstens einen Abruf in {} Minuten'.format(COOLDOWN[name])
                elif name in RSS:
                    reports(name,*(fetch(url,limit=MAX_DOCUMENT) for url in [RSS[name],*MORE.get(name,[])]))
                elif name=='CVE List':
                    delta()
                elif name in HANDLERS:
                    HANDLERS[name]()
                else:
                    ingest(name,fetch(KEV))
                status['errors'].pop(name,None)
            except Exception as exc:
                status['errors'][name] = str(exc)
                print(name,exc,exc.__cause__ or '',flush=True)
                with database() as db:
                    db.execute("""INSERT INTO fetches VALUES(?,NULL,NULL,?,?) ON CONFLICT(source) DO UPDATE SET
                        tried=excluded.tried,error=excluded.error""", (name, now(), str(exc)[:300]))
            changed()
        if scan_due(auto):  # Neu geprüft, weil der Abruf eine gefundene CVE dringend gemacht haben kann.
            if SCAN not in status['plan']:
                status['plan'] = [*due, SCAN, REVIEW]
            scan_fetch()
        status.update(job=REVIEW, detail='')
        evaluate()
    except Exception as exc:
        status['errors']['Datenbank'] = str(exc)
        print('Datenbank',exc,flush=True)
    finally:
        finish()
    start_ai()


def then_rate(change):
    """Nach einer Änderung an Lieferanten oder Watchlist gilt die eigene Bewertung sofort neu, nicht erst nach dem nächsten Abruf."""
    def run(*args):
        result = change(*args)
        save_day()
        return result
    return run


def finish():
    status['finished'] = dt.datetime.now(dt.timezone.utc).isoformat()
    status['job'] = ''
    lock.release()


# --- Abgleich mit dem eigenen Tenable Security Center ---------------------

SCAN, REVIEW = 'Tenable', 'Auswertung'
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


def scan_due(auto):
    return tenable.ready(tenable.load(DB)) and not (auto and cooling(SCAN, {SCAN: 58}) and not scan_outdated())


def scan_fetch():
    """Zuerst alle gefundenen CVEs mit Anzahl, dann die betroffenen Systeme zu denen, die nach Lagebild dringend sind."""
    settings = tenable.load(DB)
    status.update(job=SCAN, detail='')

    def progress(text):
        status['detail'] = text
        if tenable.load(DB) != settings:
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
            if tenable.load(DB) != settings:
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
            if tenable.ready(tenable.load(DB)):
                scan_fetch()
            status.update(job=REVIEW, detail='')
            evaluate()
        except Exception as exc:
            status['errors']['Datenbank'] = str(exc)
            print('Datenbank',exc,flush=True)


@contextmanager
def lock_when_free():
    """Wartet auf einen laufenden Abruf. Mehrere Aufträge in dieser Zeit werden zu einem zusammengefasst."""
    lock.acquire()
    scan_waiting.release()
    status.update(job=SCAN, plan=[SCAN, REVIEW], detail='')
    try:
        yield
    finally:
        finish()


def start_scan(data=None):
    if data is not None and not tenable.ready(tenable.load(DB)):
        raise ValueError('Die Verbindung zu Tenable ist nicht eingerichtet oder ausgeschaltet')
    if scan_waiting.acquire(False):
        threading.Thread(target=scan_worker, daemon=True).start()


def scan_save(data):
    """Speichert erst, wenn die Anmeldung gelingt. Ein unbekanntes Zertifikat geht zur Bestätigung an die Oberfläche."""
    with scan_guard:
        old = tenable.load(DB)
        new = dict(tenable.DEFAULTS) if data.get('forget') is True else tenable.update(old, data)
    if new['enabled']:
        try:
            tenable.check(new)
        except tenable.UnknownCertificate as exc:
            return dict(ok=False, fingerprint=exc.fingerprint, changed=bool(new['pin']))
    with scan_guard:
        if data.get('forget') is not True and tenable.load(DB) != old:
            raise ValueError('Die Einstellungen wurden inzwischen geändert. Bitte noch einmal speichern')
        tenable.save(DB, new)
        # Ergebnisse eines anderen Servers oder einer abgeschalteten Verbindung sind keine Aussage über den jetzigen Stand.
        if not new['enabled'] or tenable.ki.origin(old['url']) != tenable.ki.origin(new['url']):
            with database() as db:
                scan_clear(db)
                db.execute('DELETE FROM fetches WHERE source=?', (SCAN,))
                set_meta(db, 'scan_moved', '1')
            status.setdefault('errors', {}).pop(SCAN, None)
            changed()
            index_soon()  # Die Systeme sollen auch aus der Suche sofort verschwinden.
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
    settings = tenable.load(DB)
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


GERMAN_PATTERNS = deutsch.land_patterns(WORLD)


@lru_cache(maxsize=16384)
def mentions(title):
    """Genannte Länder. Ohne Land und Ort zählt der Sitz einer bekannten Firma, aber nur in Meldungen über Angriffe."""
    codes = [code for code,pattern in (GERMAN_PATTERNS if deutsch.german(title) else PATTERNS).items() if pattern.search(title)]
    home = deutsch.firm(title)
    # Nennt die Überschrift nur das Land der Täter, bleibt der Sitz der Firma die bessere Angabe.
    return codes+[home[0]] if home and home[0] not in codes and not set(codes)-set(origins(title)) else codes


@lru_cache(maxsize=16384)
def origins(title):
    return deutsch.origins(title, GERMAN_PATTERNS) if deutsch.german(title) else analysis.origins(title, PATTERNS)


# --- Abfragen für die Oberfläche ------------------------------------------

def rows_of(db, statement, args=()):
    return [dict(r) for r in db.execute(statement, args)]


def load_incidents():
    with database() as db:
        db.row_factory = sqlite3.Row
        claims = rows_of(db, 'SELECT c.*,(SELECT state FROM seen s WHERE s.source=c.source AND s.id=c.id) state FROM claims c')
        news, excluded = press_reports(db)
    return analysis.bundle(claims, news, excluded)


def press_reports(db):
    """Presseberichte mit Ländern und betroffener Stelle, dazu die Wörter, die nie eine Stelle benennen."""
    # Fachbeiträge nennen oft Produkte und Hersteller. Sie belegen keinen Vorfall bei einer Organisation dieses Namens.
    news = rows_of(db, "SELECT r.*,published,coalesce(sector,'Unbekannt') sector,(SELECT max(state) FROM seen s WHERE s.id=r.title AND s.source IN ("
                   +in_list(RSS)+")) state FROM reports r LEFT JOIN report_meta USING(title) WHERE topic<>'"+ANALYSIS+"'")
    for r in news:
        r['codes'], r['origins'] = mentions(r['title']), origins(r['title'])
    excluded = {w for names in ALIASES.values() for n in names for w in analysis.norm(n).split()}
    excluded |= {w for data in WORLD.values() for w in analysis.norm(data[1]).split()}
    lands = list(GERMAN_PATTERNS.values())
    for r in news:
        if deutsch.german(r['title']):
            r['subject'] = deutsch.subject(r['title'], lands)
    return news, excluded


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
    wanted = params.get('q','')[:100].casefold()
    state = {'':'','new':"='new'",'changed':"='changed'",'any':"<>''"}[params.get('state','')]
    watch = params.get('watch','')
    if watch and watch not in STATES:
        raise ValueError('Unbekannter Filter')
    if kind not in ('all','kev','critical','ransom','news','advisory'):
        raise ValueError('Unbekannter Filter')
    cases = incidents()  # Vor der eigenen Transaktion laden, damit nie zwei Verbindungen verschachtelt sind.
    least, by_rank, risks = least_relevance(params), params.get('sort')=='relevance', current_risks()
    ratings = risks['ratings']
    with database() as db:
        db.row_factory = sqlite3.Row
        if least or by_rank:
            # Die Relevanz entsteht im Programm. Nur für diese Abfrage liegt sie als Hilfstabelle in der Verbindung.
            db.execute('CREATE TEMP TABLE rank(id TEXT PRIMARY KEY, value INTEGER)')
            db.executemany('INSERT INTO rank VALUES(?,?)', ((k, v['score']) for part in (ratings, risks['by_note']) for k, v in part.items()))
            db.commit()
        # LIKE kennt Platzhalter und unterscheidet bei Umlauten Groß und Klein. So gilt überall dieselbe Regel wie bei den Meldungen.
        db.create_function('contains', -1, lambda *texts: any(wanted in t.casefold() for t in texts if t))
        db.execute('BEGIN')
        feeds = dict(db.execute('SELECT name,stamp FROM feeds').fetchall())
        base = """ FROM combined c LEFT JOIN epss USING(id) LEFT JOIN names USING(id) WHERE coalesce(added,pub) BETWEEN ? AND ?"""
        if wanted:
            base += " AND (contains(id,product,title,description,summary,name) OR id IN (SELECT cve FROM affected WHERE contains(vendor||' '||product)))"
        args = [start,until]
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
        if least:
            base += ' AND id IN (SELECT id FROM rank WHERE value>={})'.format(least)
        if state:
            base += ' AND id IN (SELECT id FROM seen WHERE state'+state+' AND source IN ('+in_list(CVE_SOURCES)+'))'
        if params.get('vendor'):
            key = analysis.vendor_key(params['vendor'][:100])
            names = [r[0] for r in db.execute('SELECT DISTINCT vendor FROM affected') if analysis.vendor_key(r[0])==key]
            base += ' AND id IN (SELECT cve FROM affected WHERE vendor IN ('+','.join('?'*len(names))+'))'
            args += names
        counts = db.execute('SELECT count(*),sum(added IS NOT NULL),sum(score>=9),sum(ransom)'+base,args).fetchone()
        counts = [x or 0 for x in counts]
        publishers = [r[0] for r in db.execute('SELECT source FROM reports WHERE day BETWEEN ? AND ? GROUP BY source COLLATE NOCASE ORDER BY source COLLATE NOCASE',(start,until))]
        news = """ FROM reports LEFT JOIN report_meta USING(title) WHERE day BETWEEN ? AND ?"""
        values=[*shown]
        if kind=='news' and params.get('source'):
            news+=' AND source=? COLLATE NOCASE'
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
            if wanted and wanted not in ' '.join((r['title'],r['source'],r['topic'])).casefold():
                continue
            rated=risks['by_url'].get(r['url'])
            if least and (not rated or rated['score']<least):
                continue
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
                articles.append(dict(r,codes=mentions(r['title']),origins=origins(r['title']),place=codes,relevance=graded(rated)))
        if by_rank:
            articles.sort(key=lambda r: -(r['relevance'] or dict(score=-1))['score'])
        if layer=='incident':
            # Nur Orte, die eine Quelle ausdrücklich angibt. Aus Überschriften abgeleitete Länder zählen hier nicht.
            locations=Counter(i['country'] for i in cases if i['status']!='behauptet' and i['country_origin']=='Angabe der Quelle' and start<=i['day']<=until)
        else:
            locations=Counter(code for r in articles for code in r['place'])
        counts.append(len(articles))
        advisory = """ FROM advisories WHERE substr(updated,1,10) BETWEEN ? AND ?"""
        if wanted:
            advisory += " AND (contains(id,title,summary,source) OR id IN (SELECT ref FROM links WHERE kind='advisory' AND contains(cve)))"
        advisory_args=[start,until]
        for field in ('severity',)+(('source',) if kind=='advisory' else ()):
            if params.get(field):
                advisory+=' AND '+field+'=?'
                advisory_args.append(params[field])
        if watch and watch!='excluded':
            advisory += ' AND id IN ('+matched('advisory', watch)+')'
        if state:
            advisory += ' AND id IN (SELECT id FROM seen WHERE state'+state+' AND source=advisories.source)'
        if least:
            advisory += " AND id IN (SELECT id FROM rank WHERE value>={0} UNION SELECT ref FROM links JOIN rank ON rank.id=cve WHERE kind='advisory' AND value>={0})".format(least)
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
                           'seen.source=advisories.source) state'+advisory+' ORDER BY '+("(SELECT max(value) FROM rank WHERE id=advisories.id OR id IN (SELECT cve FROM links WHERE kind='advisory' AND ref=advisories.id)) DESC," if by_rank else '')+'updated DESC,id LIMIT 30 OFFSET ?',advisory_args+[offset])
            for r in rows:
                r['cves']=[x[0] for x in db.execute("SELECT cve FROM links WHERE kind='advisory' AND ref=? ORDER BY cve",(r['id'],))]
                r['relevance']=graded(max((x for x in [*(ratings.get(c) for c in r['cves']), risks['by_note'].get(r['id'])] if x), key=lambda x: x['score'], default=None))
                r['named']=[n for _, n in risks['notes'].get(r['id'], ())]
        else:
            total = counts[list(filters).index(kind)]
            daily = dict(db.execute('SELECT coalesce(added,pub),count(*)'+base+
                                    ' AND '+filters[kind]+' GROUP BY 1',[*shown,*args[2:]]).fetchall())
            order = {'':'','score':'score DESC,','epss':'epss DESC,','relevance':'(SELECT value FROM rank WHERE rank.id=c.id) DESC,'}[params.get('sort','')]
            rows = rows_of(db,'SELECT c.*,name,epss,percentile,epss_day,'+BEST.format('cve','c.id')+' watch,'+STATE.format('c.id',in_list(CVE_SOURCES))+
                " state,(SELECT min(CASE kind WHEN 'update' THEN 1 WHEN 'workaround' THEN 2 ELSE 3 END) FROM actions WHERE cve=c.id) patch,(SELECT hosts FROM scan WHERE cve=c.id) hosts"+
                base+' AND '+filters[kind]+' ORDER BY '+order+
                'coalesce(added,pub) DESC, added IS NOT NULL DESC, score DESC,id LIMIT 30 OFFSET ?',args+[offset])
            for r in rows:
                r['relevance']=graded(ratings.get(r['id']))
        result = dict(total=total,rows=rows,locations=locations,around=around,located=sum(bool(r['place']) for r in articles),publishers=publishers,
                      counts=counts,advisory_count=advisory_count,feeds=feeds,start=shown[0],end=end,to=until,day=start if params.get('day') else None,daily=daily,topics=dict(topics.most_common()),
                      sectors=dict(sectors.most_common()),all_sectors=analysis.SECTORS,epss_day=assessed,sources=SOURCES,next=next_sync(),ai=ai_progress(),alerts=alert_state(),**snapshot)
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
    ranks, least = current_risks()['by_case'], least_relevance(params)
    rated = lambda i: ranks.get(case_key(i))
    anywhere = [i for i in every if (not least or (rated(i) or dict(score=-1))['score']>=least) and (not group or group in i['groups']) and (not sector or sector==i['sector']) and (not state or state==i['status'] or state=='belegt' and i['status']!='behauptet') and
                (not news or news==i['state'] or news=='any' and i['state']) and
                (not q or q in analysis.norm(' '.join([i['victim'],*i['groups'],*(r['title'] for r in i['reports'])])))]
    matching = [i for i in anywhere if not country or country==i['country'] or country=='none' and not i['country']]
    chosen = [i for i in matching if start<=i['day']<=until]
    if params.get('sort','') not in ('','relevance'):
        raise ValueError('Unbekannter Filter')
    if params.get('sort'):
        chosen.sort(key=lambda i: -(rated(i) or dict(score=-1))['score'])
    return dict(total=len(chosen),rows=[dict(i,relevance=graded(rated(i))) for i in chosen[offset:offset+30]],start=shown[0],end=end,to=until,day=start if params.get('day') else None,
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


def settling(db):
    """Titel, die nur aus der deutschen Suche stammen, solange sie noch keine 30 Tage läuft.

    Google liefert rückwirkend vor allem frische Meldungen. Im Wochenvergleich sähe das wie eine Welle von Angriffen aus.
    """
    since = get_meta(db, 'german_since')
    if not since or since <= window()[0]:
        return frozenset()
    found = lambda condition, *names: {r[0] for r in db.execute('SELECT id FROM seen WHERE source '+condition, names)}
    return found('=?', GERMAN)-found('IN ('+in_list(set(RSS)-{GERMAN})+')')


def threat_facts(db):
    """Zählwerte für die weltweite Lage. Watchlist und Tenable gehören nicht dazu, siehe own_facts."""
    start, end = window()
    week = (dt.date.fromisoformat(end)-dt.timedelta(days=6)).isoformat()
    one = lambda statement, *args: db.execute(statement, args).fetchone()[0]
    split = lambda days: (sum(d>=week for d in days), sum(start<=d<week for d in days))
    pair = lambda table, column, extra='': split([r[0] for r in db.execute(f'SELECT {column} FROM {table} WHERE {column}>=?{extra}', (start,))])
    fresh, young = fresh_sources(db), settling(db)
    # Fällt eine Quelle aus, fehlen ihre Meldungen nur in der letzten Woche. Deshalb zählt sie dann in beiden Zeiträumen nicht mit.
    channels = defaultdict(set)
    for title, source in db.execute('SELECT id,source FROM seen WHERE source IN ('+in_list(RSS)+')'):
        channels[title].add(source)
    lost = lambda names: [n for n in names if n not in fresh and db.execute('SELECT 1 FROM fetches WHERE source=? AND ok IS NOT NULL', (n,)).fetchone()]
    current = lambda title: title not in young and (title not in channels or bool(channels[title] & fresh))
    reports = [(r[0], r[1]) for r in db.execute("SELECT title,day FROM reports WHERE topic IN ('Angriff','Ausnutzung')")]
    news = split([day for title, day in reports if current(title)])
    ransom = split([i['day'] for i in incidents() if any(s['name'] in fresh for s in i['sources']) or not i['sources'] and any(current(r['title']) for r in i['reports'])])
    missing = dict(news=lost(RSS), ransom=lost(('ransomware.live','RansomLook')))
    return dict(news_skipped=sum(day>=week and title in young for title, day in reports), missing=missing,
                kev7=one('SELECT count(*) FROM k WHERE added>=?', week), epss10=one('SELECT count(*) FROM epss WHERE epss>=.1'),
                critical=pair('n','pub',' AND score>=9'), news=news, ransom=ransom,
                # Mit weniger als zehn Artikeln aus den übrigen Quellen wäre der Wochenvergleich Zufall.
                fresh=dict(kev='CISA' in fresh, epss='FIRST EPSS' in fresh, critical='modified' in fresh,
                           news=bool(fresh & (set(RSS)-{GERMAN})) and (not missing['news'] or sum(news)>=10), ransom=bool(fresh & {'ransomware.live','RansomLook'})))


def scan_gap(db):
    """Warum die Daten von Tenable fehlen oder nicht aktuell sind. Leer ohne Lücke und ohne Verbindung."""
    if not tenable.ready(tenable.load(DB)):
        return ''
    ok, error = db.execute('SELECT ok,error FROM fetches WHERE source=?', (SCAN,)).fetchone() or (None, None)
    if not ok:
        return 'Tenable hat noch keine Daten geliefert'
    if SCAN not in fresh_sources(db):
        return 'Der letzte Abgleich mit Tenable ist vom {} und muss erneuert werden'.format('.'.join(reversed(ok[:10].split('-'))))
    if not db.execute('SELECT 1 FROM scan LIMIT 1').fetchone():
        return 'Tenable liefert keine CVEs'
    return 'Der letzte Abgleich mit Tenable ist gescheitert' if error else ''


def own_facts(db):
    """Zählwerte zur eigenen Betroffenheit aus Watchlist und Tenable, samt dem, was sich nicht prüfen ließ."""
    one = lambda statement, *args: db.execute(statement, args).fetchone()[0]
    fresh, watch = fresh_sources(db), {}
    for name, condition in (('kev', 'ref IN (SELECT id FROM k)'), ('critical', 'ref IN (SELECT id FROM n WHERE score>=9)')):
        for state in ('confirmed', 'possible'):
            watch[name+'_'+state] = one('SELECT count(DISTINCT ref) FROM ('+matched('cve', state)+') WHERE '+condition)
    scanned = db.execute('SELECT ok FROM fetches WHERE source=?', (SCAN,)).fetchone()
    return dict(entries=one('SELECT count(*) FROM watch'), **watch,
                unversioned=sum(not analysis.checkable(*r) for r in db.execute('SELECT product,version FROM watch')),
                current={'CISA', 'modified'} <= fresh, scan=tenable.ready(tenable.load(DB)), scan_ok=scanned[0] if scanned else None, scan_stale=SCAN not in fresh,
                scan_cves=one('SELECT count(*) FROM scan'), scan_kev=one('SELECT count(*) FROM scan WHERE hosts>0 AND cve IN (SELECT id FROM catalog)'))


def watch_metrics(db):
    """Vier Kennzahlen der Watchlist. Mögliche und bestätigte Treffer werden getrennt gezählt."""
    result = {}
    everything = matched('cve','all')
    for name, condition in (('critical','id IN (SELECT id FROM n WHERE score>=9)'), ('kev','id IN (SELECT id FROM k)'),
                            ('updates',"id IN (SELECT cve FROM actions WHERE kind='update')")):
        ids = [r[0] for r in db.execute(f'SELECT DISTINCT ref AS id FROM ({everything}) JOIN combined ON combined.id=ref WHERE {condition}')]
        marks = ','.join('?'*len(ids)) if len(ids) < 900 else None
        confirmed = {r[0] for r in db.execute(matched('cve','confirmed'))}
        no_version = {r[0] for r in db.execute("SELECT ref FROM matches WHERE kind='cve' AND reason LIKE 'Keine Version%' OR reason LIKE 'Nur der Hersteller%' OR reason LIKE 'Die Jahreszahl gehört%'")}
        result[name] = dict(total=len(ids), confirmed=len(confirmed & set(ids)), no_version=len((no_version-confirmed) & set(ids)))
    new = changes(db, True, 0)
    result['new'] = dict(total=new['total'], confirmed=new['confirmed'], no_version=0)
    return result


ADVISORIES = ('GitHub Advisories','Cisco','Fortinet','BSI / CERT-Bund','CERT-EU','CERT.at','CERT-FR','CERT@VDE','AWS','NHS England')
KINDS = [('cve', CVE_SOURCES), ('advisory', ADVISORIES), ('report', tuple(RSS)),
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


def zero_evidence(db):
    """(Belege je CVE, Schlagzeilen ohne eindeutige CVE). Tracker und Regeln nutzen dieselben Belege."""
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
    return evidence, headlines


def zero_days(db):
    """Nur dokumentierte Fälle. Jeder Eintrag nennt mindestens einen Beleg."""
    evidence, headlines = zero_evidence(db)
    rows = []
    ids = sorted(evidence)
    for r in cve_rows(db, 'c.id IN ({})'.format(','.join('?'*len(ids))), ids) if ids else []:
        action = next((a for a in r['actions'] if a['kind']=='update' and a['url']), None)
        rows.append(dict(id=r['id'], title=label(r), pub=r['pub'], added=r['added'], score=r['score'], epss=r['epss'], watch=r['watch'],
                         evidence=evidence[r['id']], patch=action))
    return sorted(rows, key=lambda r: (r['pub'] or '', r['id']), reverse=True), headlines


def heatmap(db, without=frozenset()):
    start, end = window()
    first = dt.date.fromisoformat(start)
    days = [(first+dt.timedelta(days=i)).isoformat() for i in range(30)]
    count = lambda statement: dict(db.execute(statement+' GROUP BY 1').fetchall())
    rows = [('CVEs veröffentlicht', count('SELECT pub,count(*) FROM n')), ('Davon kritisch', count('SELECT pub,count(*) FROM n WHERE score>=9')),
            ('KEV-Aufnahmen', count('SELECT added,count(*) FROM k')),
            ('Sicherheitshinweise', count('SELECT substr(updated,1,10),count(*) FROM advisories')),
            ('Ransomware-Vorfälle', Counter(i['day'] for i in incidents())),  # derselbe Tag wie im Radar und auf der Startseite
            ('Datenpannen', count('SELECT substr(added,1,10),count(*) FROM breaches'))]
    reports = Counter((r[1], r[2]) for r in db.execute('SELECT title,topic,day FROM reports') if r[0] not in without)
    rows += [('Berichte: '+topic, {d: n for (t, d), n in reports.items() if t == topic}) for topic in [*(t for t, _ in TOPICS), ANALYSIS]]
    return dict(days=days, rows=[dict(name=name, values=[values.get(d,0) for d in days]) for name, values in rows])


def source_status(db):
    fetches = {r['source']: dict(r) for r in db.execute('SELECT * FROM fetches')}
    feeds = dict(tuple(r) for r in db.execute('SELECT name,stamp FROM feeds'))
    counts = defaultdict(Counter)
    for r in db.execute("SELECT source,state,count(*) c FROM seen WHERE state<>'' GROUP BY 1,2"):
        counts[r['source']][r['state']] = r['c']
    empty = dict(ok=None, previous=None, tried=None, error=None)
    numbers = {r[0][5:]: json.loads(r[1]) for r in db.execute("SELECT key,value FROM meta WHERE key LIKE 'feed:%'")}
    return [dict(fetches.get(name, empty), **numbers.get(name, {}), source=name, stamp=feeds.get(name), new=counts[name]['new'], changed=counts[name]['changed'],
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
        news = rows_of(db, """SELECT 'report' kind,title id,title,source,url,published at,day FROM reports LEFT JOIN report_meta USING(title)
            ORDER BY day DESC,at DESC LIMIT 25""")
        warnings = rows_of(db, """SELECT 'advisory' kind,id,title,source,url,updated at,substr(updated,1,10) day FROM advisories WHERE severity IN ('kritisch','hoch')
            UNION ALL SELECT 'breach',id,'Datenpanne: '||title,'Have I Been Pwned',url,added,substr(added,1,10) FROM breaches
            ORDER BY day DESC,at DESC LIMIT 25""")
        # Höchstens 10 Plätze sind für Warnungen reserviert, sonst verdrängen an vollen Nachrichtentagen Berichte jede Warnung.
        warnings = warnings[:max(10, 25-len(news))]
        ticker = sorted(news[:25-len(warnings)]+warnings, key=lambda r: (r['day'], r['at'] or ''), reverse=True)
        briefing = db.execute('SELECT data FROM briefings ORDER BY created DESC LIMIT 1').fetchone()
        reported, excluded = press_reports(db)
        start, end = window()
        return dict(start=start, end=end, threat=analysis.threat(threat_facts(db)), own=analysis.exposure(own_facts(db)), metrics=watch_metrics(db),
                    watch=[dict(w, checkable=analysis.checkable(w['product'], w['version']), known=any(n in analysis.KNOWN for n in analysis.vendor_names(w['vendor']))) for w in rows_of(db, """SELECT watch.*,(SELECT count(*) FROM matches WHERE watch=watch.id AND kind='cve' AND status='bestaetigt') confirmed,
                        (SELECT count(*) FROM matches WHERE watch=watch.id AND kind='cve' AND status='moeglich') possible,
                        (SELECT count(*) FROM matches WHERE watch=watch.id AND kind='cve' AND status='nicht') excluded,
                        (SELECT count(*) FROM matches WHERE watch=watch.id AND kind<>'cve' AND status<>'nicht') mentions
                        FROM watch ORDER BY vendor,product,version""")],
                    changes=changes(db, False), watch_changes=changes(db, True), briefing=json.loads(briefing[0]) if briefing else None,
                    ticker=ticker, top=wichtig.top(reported, excluded=excluded), heatmap=heatmap(db), vendors=analysis.vendor_ranking(ranking),
                    vendors_missing=critical-len({r[0] for r in ranking}), critical=critical, zero_days=cases, zero_headlines=headlines[:20],
                    breaches=rows_of(db, 'SELECT b.*,(SELECT state FROM seen WHERE seen.id=b.id AND source=?) state FROM breaches b ORDER BY added DESC', ('Have I Been Pwned',)),
                    scan=scan_overview(db),
                    fetches=source_status(db))


def with_names(data):
    """Wichtige Namen an die Listen der Übersicht schreiben. Wichtigkeit und Reihenfolge bleiben, wie sie sind."""
    risks = current_risks()
    names = lambda rated: (rated or {}).get('names') or []
    of = dict(cve=lambda i: names(risks['ratings'].get(i['id'])), report=lambda i: names(risks['by_url'].get(i['url'])), advisory=lambda i: [n for _, n in risks['notes'].get(i['id'], ())], breach=lambda i: names(risks['by_breach'].get(i['id'])))
    mark = lambda part: dict(part, items=[dict(i, names=of[i['kind']](i) if i['kind'] in of else []) for i in part['items']])
    return dict(data, top=[dict(r, names=list(dict.fromkeys(n for a in r['reports'] for n in names(risks['by_url'].get(a['url']))))) for r in data['top']], changes=mark(data['changes']), watch_changes=mark(data['watch_changes']),
                breaches=[dict(b, names=names(risks['by_breach'].get(b['id']))) for b in data['breaches']])


def overview(params):
    return dict(with_names(cached('overview', build_overview)), mine=own_level(), job=status['job'], ai=ai_state(), tenable=scan_state())


def cve(params):
    rated = current_risks()['ratings']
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
        r['relevance'] = graded(rated.get(key))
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
        level, own = analysis.threat(threat_facts(db)), analysis.exposure(own_facts(db))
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
        for r in rows_of(db, """SELECT title,url,source FROM advisories WHERE severity='kritisch' AND source IN ('BSI / CERT-Bund','CERT-EU','CERT.at','CERT-FR')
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
        return dict(created=now(), data_from=fetched[0], data_to=fetched[-1], start=start, end=end, threat=level, own=own, metrics=metrics, watch_entries=entries, points=points, products=products,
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


def report_pdf(params, user=None):
    kind = params.get('kind','technik')
    if kind not in ('leitung','technik'):
        raise ValueError('Unbekannte Fassung')
    data = for_person(overview({}), False, user) if user else overview({})
    if not data['briefing']:
        raise LookupError('Noch kein Briefing vorhanden. Bitte zuerst aktualisieren.')
    return pdf.briefing(data['briefing'], data, kind, params.get('lang') == 'en')


# --- KI-Zusammenfassungen -------------------------------------------------

AI_TASKS = {
    'uebersicht': 'Schreibe für die Geschäftsführung höchstens vier kurze Sätze zur Lage der letzten 7 Tage: Wie ernst ist sie, was hat sich verändert, welche Lieferanten sind betroffen, '
                  'was ist jetzt zu entscheiden? Keine CVE-Nummern und keine Fachbegriffe.',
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
    own = bool(data['watch'])
    with database() as db:
        db.row_factory = sqlite3.Row
        exploited = [dict(id=r['id'], title=label(r), added=r['added'], epss=analysis.percent(r['epss']) if r['epss'] is not None else None,
                          ransomware=bool(r['ransom']), advice=analysis.recommend(r)[0])
                     for r in cve_rows(db, "added>=? ORDER BY added DESC,epss DESC LIMIT 12", (week,))]
        likely = [dict(id=r['id'], title=label(r), epss=analysis.percent(r['epss'])) for r in cve_rows(db, 'epss>=.1 AND added IS NULL ORDER BY epss DESC LIMIT 5')]
        advisories = rows_of(db, """SELECT title,source,substr(updated,1,10) day,unpatched FROM advisories WHERE severity='kritisch'
                                    ORDER BY updated DESC LIMIT 12""")
        weekly = heatmap(db, settling(db))['rows']
    threat = data['threat']
    names = lambda pairs: {WORLD[k][0] if k in WORLD else k: n for k, n in pairs}
    totals = lambda values: dict(letzte_7_tage=sum(values[-7:]), sieben_tage_davor=sum(values[-14:-7]))
    facts = {
        'uebersicht': dict(# Die Stufe beschreibt nur die weltweite Lage und verrät nichts über eigene Systeme.
                           bedrohungsstufe_weltweit=dict(stufe=threat['level'], punkte_von_100=threat['score']),
                           faktoren=[f['name']+': '+f['value'] for f in threat['factors']],
                           neu_als_ausgenutzt_bestaetigt=exploited, ausnutzung_wahrscheinlich=likely, kritische_warnungen=advisories[:5],
                           # Auch hier nur Namen, über die Medien berichten.
                           lieferanten_mit_belegtem_vorfall=[dict(name=a['name'], oeffentliche_auftraggeber=a['current']) for a in supply({'country':'DACH'})['alerts'] if a['part']=='firms' and a['warned']=='berichtet'][:6]),
        'meldungen': dict(berichte=[dict(titel=r['title'], quelle=r['source'], tag=r['day'], thema=r['topic']) for r in news['rows'][:30]],
                          berichte_je_thema_30_tage=news['topics'], kritische_hinweise=advisories),
        # Namen angeblich Betroffener gehen nicht mit, solange nur die Täter sie nennen.
        'ransomware': dict(vorfaelle_7_tage=ransom['total'], vorfaelle_woche_davor=sum(before<=i['day']<week for i in incidents()),
                           belegstatus=ransom['statuses'], gruppen=dict(ransom['groups'][:8]), branchen=dict(ransom['sectors'][:8]),
                           laender=names(ransom['locations'].most_common(8)),
                           berichte=[r['title'] for i in incidents() if i['status']!='behauptet' and i['day']>=week for r in i['reports'][:1]][:12]),
        'auswertung': dict(kategorien={r['name']: totals(r['values']) for r in weekly},
                           kritische_cves_je_hersteller=[dict(hersteller=v['vendor'], anzahl=v['count'], davon_ausgenutzt=v['kev']) for v in data['vendors'][:10]],
                           zero_days=[dict(id=z['id'], titel=z['title'], beleg=z['evidence'][0]['text'], update='dokumentiert' if z['patch'] else 'nicht dokumentiert')
                                      for z in data['zero_days'][:10]],
                           datenpannen=[dict(dienst=b['title'], aufgenommen=b['added'][:10], vorfall=b['happened'], konten=b['accounts'], status=b['status'])
                                        for b in data['breaches'][:10]])}
    if watch and own and data['briefing']:
        briefing = data['briefing']
        facts['watchlist'] = dict(produkte=[dict(name=p['name'], bestaetigt=p['confirmed'], moeglich=p['possible'], ausgenutzt=p['kev'], kritisch=p['critical'])
                                            for p in briefing['products'][:30]],
                                  zuerst=[dict(id=u['id'], titel=u['title'], grund=u['why'], empfehlung=u['advice'], befund=u['finding'])
                                          for u in briefing.get('watch_updates', ()) if u['finding']])
    return facts


PERSONAL = 'persoenlich'
PERSONAL_TASK = 'Schreibe aus diesem Morgenbriefing höchstens sechs kurze Sätze: Was betrifft uns, was ist heute zuerst zu tun und was ist unsicher?'


def ai_personal(settings):
    """Das eigene Morgenbriefing, nur für ein Modell im eigenen Netz. Geprüft wird unmittelbar vor dem Senden noch einmal."""
    if not settings['personal'] or not ki.is_local(ki.urlsplit(settings['url']).hostname):
        return {}
    return {PERSONAL: [dict(abschnitt=s['title'], punkte=[' – '.join(filter(None, (i['text'], i['detail']))) for i in s['items']]) for s in personal_briefing({})['sections']]}


def ai_presets():
    return {ki.GENERAL: ki.RULES, **AI_TASKS, PERSONAL: PERSONAL_TASK}


def ai_prompts(params):
    own = ki.load(DB)['prompts']
    return dict(always=ki.ALWAYS, most=ki.MAX_PROMPT, prompts=[dict(part=k, text=own.get(k, text), own=k in own) for k, text in ai_presets().items()])


def ai_prompt_save(data):
    if set(data) != {'teil', 'text'}:
        raise ValueError('Ungültige Anfrage')
    with ai_guard:
        ki.save(DB, ki.update_prompt(ki.load(DB), data['teil'], data['text'], ai_presets()))
    start_ai()
    return ai_prompts({})


def summarize(settings, force):
    """Eine Anfrage je Seite, aber nur, wenn sich deren Daten seit der letzten Zusammenfassung geändert haben."""
    facts, tasks = {**ai_facts(settings['watch']), **ai_personal(settings)}, {**ai_presets(), **settings['prompts']}
    with database() as db:
        db.executemany('DELETE FROM summaries WHERE part=?', ((p,) for p in ai_presets() if p not in facts))
        old = dict(db.execute('SELECT part,hash FROM summaries').fetchall())
    ai_work['parts'] = {}
    for part, values in facts.items():
        if ki.load(DB) != settings:
            return  # Zwischendurch geändert oder abgeschaltet. Mit den alten Einstellungen geht nichts mehr hinaus.
        data = json.dumps(values, ensure_ascii=False)
        mark = digest(data, tasks[part], ki.system(settings), settings['url'], settings['model'])
        if old.get(part) == mark and not force:
            with database() as db:
                db.execute('UPDATE summaries SET checked=? WHERE part=?', (now(), part))
            continue
        try:
            text = ki.clean(ki.ask(settings, tasks[part]+'\n\nDaten (Stand {} UTC):\n'.format(now()[:10])+data), data)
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
            settings = ki.load(DB)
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
    if not ki.ready(ki.load(DB)):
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
    settings = ki.load(DB)
    active = ki.ready(settings)
    with database() as db:
        db.row_factory = sqlite3.Row
        texts = {r['part']: dict(r) for r in db.execute('SELECT part,text,model,created,checked FROM summaries')} if active else {}
    return dict(ai_progress(), active=active, enabled=settings['enabled'], url=settings['url'], model=settings['model'], key=bool(settings['key']),
                watch=settings['watch'], personal=settings['personal'], local=bool(settings['url']) and ki.is_local(ki.urlsplit(settings['url']).hostname), error=ai_work['error'] if active else '',
                errors=ai_work['parts'] if active else {}, texts=texts)


def ai_save(data):
    with ai_guard:
        ki.save(DB, ki.update(ki.load(DB), data))
    ai_work.update(error='', parts={})
    start_ai()


def ai_run(data):
    if not ki.ready(ki.load(DB)):
        raise ValueError('Die KI ist nicht eingerichtet oder ausgeschaltet')
    start_ai(True)


# --- Risikoprofil und eigene Bedrohungsstufe ------------------------------
# Regeln und Gewichte stehen in profil.py und risiko.py. Das Profil gilt für die ganze Organisation und verlässt das eigene Netz nie.

KEPT_PROFILES = 50


def load_profile(db):
    row = db.execute('SELECT data,mark,created,author FROM profiles ORDER BY id DESC LIMIT 1').fetchone()
    data = dict(profil.blank(), **json.loads(row[0])) if row else profil.standard()
    return dict(data=data, mark=row[1] if row else 'standard', created=row[2] if row else None, author=row[3] if row else '')


def profile_page(params):
    with database() as db:
        known = load_profile(db)
        count = db.execute('SELECT count(*) FROM profiles').fetchone()[0]
        kept, since = keep_days(db), get_meta(db, 'archive_since')
    return dict(known, versions=count, keep=kept, keeps=[[k, v] for k, v in archiv.KEEP.items()], since=since, templates=profil.templates(), rules=risiko.explain(), steps=list(profil.STEPS.items()), branches=[[n, p] for n, (p, _) in profil.BRANCHES.items()]+[[profil.CRITICAL, '']],
                supply=sorted(profil.SUPPLY), kinds=list(profil.KINDS), regions=[[k, name] for k, (name, _) in profil.REGIONS.items()], sizes=profil.SIZES, frameworks=profil.RULES, lists={k: v[0] for k, v in profil.LISTS.items()}, technologies=profil.TECHNOLOGIES)


def profile_save(data, user):
    """Jede Fassung bleibt mit Zeitpunkt erhalten, damit ein Sprung im Verlauf erklärbar ist."""
    if set(data) != {'data', 'mark'}:
        raise ValueError('Ungültige Anfrage')
    fresh = profil.check(data['data'], WORLD)
    mark = digest(fresh)
    with database() as db:
        db.execute('BEGIN IMMEDIATE')
        known = load_profile(db)
        if known['mark'] != data['mark']:
            raise konto.Denied('Das Risikoprofil wurde inzwischen geändert. Bitte die Seite neu laden', 409)
        if mark != known['mark']:
            db.execute('INSERT INTO profiles(created,author,mark,data) VALUES(?,?,?,?)', (now(), user['name'] or user['mail'], mark, json.dumps(fresh, ensure_ascii=False)))
            db.execute('DELETE FROM profiles WHERE id NOT IN (SELECT id FROM profiles ORDER BY id DESC LIMIT ?)', (KEPT_PROFILES,))
    save_day()
    return dict(mark=mark)


NOTES = 'hinweis name '  # Schlüssel des Risikos aus allen Sicherheitshinweisen zu einem wichtigen Namen


def case_key(i):
    return 'vorfall '+(i['sources'][0]['id'] if i['sources'] else digest(i['victim'], i['first']))


def load_risks():
    """Alle bewerteten Sachverhalte: gebündelte eigene Risiken, Vorfälle im Umfeld und die Werte je CVE."""
    cases, systems, mine = incidents(), cached('systems', load_systems), own_list({})['rows']
    today = window()[1]
    with database() as db:
        db.row_factory = sqlite3.Row
        db.execute('BEGIN')
        known, reported_fresh = load_profile(db), fresh_sources(db)
        profile = known['data']
        org = profile['organisation']
        watch = {r['id']: dict(r) for r in db.execute('SELECT * FROM watch')}
        name_of = lambda w: ' '.join(filter(None, (w['vendor'], w['product'], w['version'])))
        found = defaultdict(list)
        for r in db.execute("SELECT watch,ref,status FROM matches WHERE kind='cve'"):
            w = watch[r['watch']]
            found[r['ref']].append((r['status'], w['weight'], name_of(w), w['id']))
        listed = defaultdict(list)
        for r in db.execute("SELECT cve,vendor,product,data FROM affected WHERE cve IN (SELECT ref FROM matches WHERE kind='cve' AND status='nicht')") if profile['begriffe'] else ():
            listed[r['cve']].append((r['vendor'], r['product'], r['data']))
        zero = set(zero_evidence(db)[0])
        kept_refs = dict(db.execute('SELECT ref,key FROM archive_refs').fetchall())
        leaks_named = rows_of(db, 'SELECT id,title,domain,summary,url,added,status FROM breaches') if profile['begriffe'] else []
        flags = {r['cve']: r['text'] for r in db.execute("SELECT cve,text FROM flags WHERE kind IN ('zeroday','exploited')")}
        scanned = tenable.ready(tenable.load(DB)) and db.execute('SELECT 1 FROM fetches WHERE source=? AND ok IS NOT NULL', (SCAN,)).fetchone()
        # Zur Datenlage zählt Tenable nur mit aktuellen Funden. Ein toter Zugang oder eine leere Antwort prüft nichts.
        tested, gap = bool(scanned and SCAN in reported_fresh and db.execute('SELECT 1 FROM scan LIMIT 1').fetchone()), scan_gap(db)
        rows = rows_of(db, """SELECT c.id,score,epss,added,ransom,coalesce(added,pub) day,coalesce(title,name,substr(description,1,200)) title,product,description,
            pub,(SELECT hosts FROM scan WHERE cve=c.id) hosts FROM combined c LEFT JOIN epss USING(id) LEFT JOIN names USING(id)""")
        # Alte Lücken aus dem Katalog zählen, sobald sie auf eigenen Systemen gefunden sind.
        rows += rows_of(db, """SELECT cve id,NULL score,NULL epss,added,ransom,added day,title,product,'' description,NULL pub,hosts FROM scan JOIN catalog ON catalog.id=cve
                               WHERE hosts>0 AND cve NOT IN (SELECT id FROM combined)""")
        news, excluded = press_reports(db)
        advisories = rows_of(db, 'SELECT id,title,summary,url,source,updated,(SELECT group_concat(cve) FROM links WHERE kind=\'advisory\' AND ref=advisories.id) cves,id IN (SELECT ref FROM flags WHERE kind IN (\'zeroday\',\'exploited\')) used FROM advisories') if profile['begriffe'] else []
        marks = actor_notes(db)
        updated = {n: r for n, r in ((r['source'], r['ok']) for r in db.execute('SELECT source,ok FROM fetches'))}
    checked = bool(watch or scanned)
    critical = {s['id'] for s in systems['systems'] if any(analysis.has(analysis.norm(t), analysis.norm(' '.join(map(str, (s['name'], s['ip']))))) for t in org['systeme'])}
    # Prüfungen, die auf einem als kritisch benannten System angeschlagen haben
    vital = {cve for s in systems['systems'] if s['id'] in critical for c in s['checks'] for cve in systems['plugins'][c[0]]['cves']}
    ratings, own, find, facts = {}, {}, profil.finder(profile), []

    def cleared(cve, name):
        """Meint der wichtige Name nur eingesetzte Produkte, die laut Datensatz nicht betroffen sind?

        Nennt der Datensatz ein weiteres Produkt, das der Name oder sein Hersteller meint, kann auch das im Haus sein. Dann bleibt der Treffer."""
        if {h[0] for h in found.get(cve, ())} != {'nicht'}:
            return False
        meant, mine = lambda *text: any(n == name for _, n in find(' '.join(text))), [watch[h[3]] for h in found[cve]]
        makers = [w for w in mine if meant(w['vendor'])]
        return any(meant(w['vendor'], w['product']) for w in mine) and not any(
            (meant(p[0], p[1]) or any(analysis.vendor_hit(w, p[0], p[1]) for w in makers)) and not any(analysis.same_product(w, *p) for w in mine) for p in listed[cve])

    for r in rows:
        names = find(' '.join(filter(None, (r['title'], r['product'], r['description'])))) if profile['begriffe'] else ()
        names = names if r['hosts'] else [n for n in names if not cleared(r['id'], n[1])]
        word = profil.named(org['schluesselwoerter'], ' '.join(filter(None, (r['title'], r['product'], r['description'])))) if org['schluesselwoerter'] else ''
        rated = risiko.cve(dict(r, hits=[h[:3] for h in found.get(r['id'], ())], flag=flags.get(r['id']), critical=r['id'] in vital, word=word, names=names), today, checked)
        ratings[r['id']] = rated
        states = {h[0] for h in found.get(r['id'], ())}
        facts.append(('cve '+r['id'], dict(art='schwachstelle', relevanz=rated['score'], cvss=r['score'], epss=None if r['epss'] is None else 100*r['epss'], ausgenutzt='ja' if r['added'] else 'nein', zeroday='ja' if r['id'] in zero else 'nein',
            # Bekannt heißt: mindestens einen Tag vor der Aufnahme in den KEV-Katalog veröffentlicht.
            neu_ausgenutzt='ja' if r['added'] and r['added'] >= archiv.shift(today, -2) and (r['pub'] or '0') < r['added'] else 'nein', watchlist=['treffer', 'bestaetigt'] if 'bestaetigt' in states else ['treffer'] if 'moeglich' in states else ['kein'],
            systeme='ja' if r['hosts'] else 'nein', name='ja' if names else 'nein', stichwort=' '.join(filter(None, (r['title'], r['product'])))), r['id'], r['title'] or r['id'], ''))
        hits = [h for h in found.get(r['id'], ()) if h[0] in ('bestaetigt', 'moeglich')]
        # Ein bestätigter Treffer ohne CVSS-Wert zählt mit: Neue Lücken bekommen ihn oft erst nach Tagen.
        if not (hits or r['hosts'] or names) or not (r['added'] or r['id'] in flags or (r['score'] or 0) >= 7 or (r['epss'] or 0) >= .1 or r['hosts'] or r['score'] is None and 'bestaetigt' in states):
            continue
        # Alle Lücken eines Produkts sind ein Risiko: Behoben werden sie mit demselben Update. Ohne Eintrag in der Watchlist zählt die einzelne CVE.
        w = min(hits, key=lambda h: (h[0] != 'bestaetigt', -(h[1] if h[1] is not None else profil.UNSET), h[3])) if hits else None
        # Der Schlüssel nennt das Produkt ohne Version. So bleibt es nach einem Update dasselbe Risiko, und der Verlauf zeigt, wann es behoben war.
        key = 'produkt '+analysis.norm(' '.join((watch[w[3]]['vendor'], watch[w[3]]['product']))) if w else 'name '+names[0][1] if names and not r['hosts'] else 'cve '+r['id']
        risk = own.setdefault(key, dict(key=key, kind='produkt' if w or key.startswith('name ') else 'cve', title=w[2] if w else names[0][1] if names and not r['hosts'] else r['title'] or r['id'], cves=[], score=-1, hosts=0, confirmed=0))
        risk['cves'].append((rated['score'], r['id']))
        risk['hosts'] = max(risk['hosts'], r['hosts'] or 0)
        risk['confirmed'] += any(h[0] == 'bestaetigt' for h in hits)
        if (rated['score'], r['day'] or '') > (risk['score'], risk.get('day') or ''):
            risk.update(score=rated['score'], rating=rated, cve=r['id'], cve_title=r['title'], day=r['day'])
    for risk in own.values():
        risk['cves'] = [c for _, c in sorted(risk['cves'], reverse=True)]
    aliases, followed = aliases_of(marks), {k for k, n in marks.items() if n['watched']}
    around, by_url, by_case, stored, taken = [], {}, {}, [], set()

    def judge(key, title, reports, sector, codes, origin, topic, status, day, extra=(), victim='', groups=()):
        """Ein Vorfall. Gehört er zu einem eigenen Lieferanten, wird daraus ein eigenes Risiko."""
        refs = {'bericht '+r['url'] for r in reports}
        # Der Schlüssel bleibt, auch wenn eine Quelle dazukommt oder wegfällt. Sonst gälte derselbe Vorfall als neu und würde noch einmal gemeldet.
        case, old = key, {kept_refs[r] for r in refs | set(extra) if r in kept_refs}-taken
        key = min(old) if old else key if key not in taken else key+' '+digest(sorted(refs | set(extra)))
        taken.add(key)
        # Es zählt der stärkste Fall, der zu diesem Vorfall gehört. Offene Fälle stehen nach Stärke, deshalb rückwärts.
        hit = {s['name']: (s, c['kind']) for s in mine for c in reversed(s['open']) if (refs | set(extra)) & supplier_refs[c['id']]}
        vital_names = {ketten.plain(n) for n in org['dienstleister']}
        links = [(kind, 100 if ketten.plain(n) in vital_names else risiko.WEIGHTS.get(s['weight']), n) for n, (s, kind) in hit.items()]
        rated = risiko.case(profile, dict(title=title, text=' · '.join([victim, *(r['title'] for r in reports)]), sector=sector, codes=codes, origins=origin, topic=topic, status=status, day=day), today, links, find(' · '.join([victim, *(r['title'] for r in reports)])))
        row = dict(key=key, kind='vorfall', title=title, score=rated['score'], rating=rated, day=day, status=status, sector=sector, codes=list(codes), suppliers=sorted(hit),
                   names=rated.get('names', []), reports=[{k: r[k] for k in ('title', 'url', 'source', 'day')} for r in reports[:6]])
        (own.__setitem__(key, row) if rated['parts'][0]['points'] and not rated.get('off') else around.append(row))
        by_case[case] = rated
        if not rated.get('off'):
            wide = ' · '.join([victim, *(r['title'] for r in reports)])
            facts.append((key, dict(art='vorfall', relevanz=rated['score'], name='ja' if rated.get('names') else 'nein', lieferant=['ja', 'kritisch'] if any((w or 0) >= 100 for _, w, _ in links) else ['ja'] if links else ['nein'], branche=[*profil.branches_of(wide, sector)[0], *([profil.CRITICAL] if sector in profil.SUPPLY else [])],
                                    land=list(codes), angriffsart=profil.kinds_of(wide, topic), beleg=status, stichwort=wide, gruppe='ja' if any(aliases.get(archiv.plain(g), archiv.plain(g)) in followed for g in groups) else 'nein'), None, title, reports[0]['url'] if reports else ''))
        by_url.update((r['url'], rated) for r in reports)
        text = ' · '.join([victim, *(r['title'] for r in reports)])
        branches, exact = profil.branches_of(text, sector)
        # Fürs Archiv: nur öffentliche Angaben, nichts über eigene Lieferanten oder die eigene Bewertung.
        stored.append((key, [*extra, *('bericht '+r['url'] for r in reports)], dict(day=day, title=title, headline=not victim or not extra, sector=sector, branches=branches, exact=exact, countries=list(codes), groups=list(groups), kinds=profil.kinds_of(text, topic), status=status,
                                                                                  url=reports[0]['url'] if reports else archiv.LEAKS)))

    with database() as db:
        supplier_refs = defaultdict(set)
        for ref, number in db.execute('SELECT ref,fall FROM supplier_proofs'):
            supplier_refs[number].add(ref)
    used = {r['url'] for i in cases for r in i['reports']}
    # Berichte, die schon zu einem Ransomware-Vorfall gehören, zählen dort und nicht noch einmal.
    attack = lambda r: r['topic'] in ('Angriff', 'Datenabfluss', 'Kampagne', 'Ransomware') and not wichtig.guide(r['title'])
    rest = [r for r in news if r['url'] not in used and (attack(r) or find(r['title']))]
    # Kennt nur die Presse den Vorfall, fehlen dort Berichte, die Ransomware nicht erwähnen. Sie gehören über den Namen der betroffenen Stelle dazu.
    loose = {r['url']: n for n, i in enumerate(cases) for r in i['reports'] if not wichtig.guide(r['title'])}
    entries = [{kept_refs.get('bericht '+r['url']) for r in i['reports']}-{None} for i in cases]

    def belongs(r, n):
        """Andere Branche, anderer Vorfall: Klinikum und Stadtwerke einer Stadt teilen nur den Ortsnamen. Nennt eine Leak-Seite das Opfer, bleibt nur dabei, was schon dazugehörte."""
        return attack(r) and len({r['sector'], cases[n]['sector']}-{'', 'Unbekannt'}) < 2 and (not cases[n]['sources'] or kept_refs.get('bericht '+r['url']) in entries[n])
    joined, others = defaultdict(list), []
    for g in wichtig.groups(rest+[r for r in news if r['url'] in loose], excluded):
        known_as = next((loose[r['url']] for r in g['reports'] if r['url'] in loose), None)
        free = [r for r in g['reports'] if r['url'] not in loose]
        mine_too = [r for r in free if known_as is not None and belongs(r, known_as)]
        joined[known_as] += mine_too
        apart = [r for r in free if r not in mine_too]
        if apart:
            others.append(apart)
    for n, i in enumerate(cases):
        key = case_key(i)
        if joined[n]:
            i = dict(i, reports=list(i['reports']))  # Der Vorfall liegt im Zwischenspeicher und bleibt dort, wie er ist.
            for r in joined[n]:
                analysis._attach(i, r)
        codes = [i['country']] if i['country'] else sorted({c for r in i['reports'] for c in r['codes'] if c not in r['origins']})
        judge(key, i['victim'], i['reports'], i['sector'], codes, sorted({c for r in i['reports'] for c in r['origins']}), 'Ransomware', i['status'], i['day'],
              ['taeter '+s['id'] for s in i['sources']], i['victim'], i['groups'])
    for reports in others:
        sector = next((s for s, _ in Counter(r['sector'] for r in reports if r['sector'] != 'Unbekannt').most_common(1)), 'Unbekannt')
        judge('meldung '+digest(min(r['url'] for r in reports)), reports[-1]['title'], reports, sector, sorted({c for r in reports for c in r['codes'] if c not in r['origins']}), sorted({c for r in reports for c in r['origins']}),
              Counter(r['topic'] for r in reports).most_common(1)[0][0], 'bestaetigt' if any(analysis.confirms(r['title']) for r in reports) else 'berichtet', max(r['day'] for r in reports))
    def single(key, title, text, topic, status, day, url, source, names, links=(), kind='vorfall', suppliers=()):
        """Eigenes Risiko außerhalb der gebündelten Vorfälle. Es kommt nicht ins Archiv, denn dort steht nur Öffentliches."""
        rated = risiko.case(profile, dict(title=title, text=text, sector='Unbekannt', codes=[], origins=[], topic=topic, status=status, day=day), today, links, names)
        reports = [dict(title=title, url=url, source=source, day=day)] if url else []
        if rated.get('off'):
            return rated
        if key not in own:
            own[key] = dict(key=key, kind=kind, title=title, score=rated['score'], rating=rated, day=day, status=status, sector='Unbekannt', codes=[], suppliers=sorted(suppliers), names=rated['names'], reports=reports)
            facts.append((key, dict(art='vorfall', relevanz=rated['score'], name='ja' if names else 'nein', lieferant=['ja', 'kritisch'] if any((w or 0) >= 100 for _, w, _ in links) else ['ja'] if links else ['nein'], angriffsart=profil.kinds_of(text, topic), beleg=status, stichwort=text, gruppe='nein'), None, title, url))
        return rated

    # Offene Fälle eigener Lieferanten bleiben ein Risiko, auch wenn die Meldung älter als 30 Tage ist oder jemand den Fall von Hand eingetragen hat.
    judged = {ref for _, refs, _ in stored for ref in refs}
    for s in mine:
        for c in s['open']:
            if not judged & supplier_refs[c['id']]:
                kept = sorted({kept_refs[r] for r in supplier_refs[c['id']] if r in kept_refs}-taken)
                key, proof = kept[0] if kept else 'fall {}'.format(c['id']), next((p for p in c['proofs'] if p['url'].startswith('https://')), None)
                taken.add(key)
                weight = 100 if ketten.plain(s['name']) in {ketten.plain(n) for n in org['dienstleister']} else risiko.WEIGHTS.get(s['weight'])
                single(key, s['name'], ' · '.join([s['name'], *(p['title'] for p in c['proofs'])]), 'Angriff', c['status'] if c['status'] in risiko.PROOF else 'berichtet', c['last'], proof['url'] if proof else '', proof['medium'] if proof else '', find(s['name']), [(c['kind'], weight, s['name'])], suppliers=[s['name']])
    # Wichtige Namen auch in Datenpannen und Sicherheitshinweisen finden.
    named = lambda: {n for r in own.values() for n in r.get('names', ())}
    by_breach, by_note, covered = {}, {}, named()
    for r in leaks_named:
        hit = find(' '.join(filter(None, (r['title'], r['domain'], (r['domain'] or '').split('.')[0], r['summary']))))
        if hit and r['status'] != 'erfunden':
            state = 'bestaetigt' if r['status'] == 'bestätigt' else 'behauptet'
            row = ('panne '+r['id'], 'Datenpanne: '+r['title'], r['title']+' '+(r['summary'] or ''), 'Datenabfluss', state, r['added'][:10], r['url'], 'Have I Been Pwned', hit)
            # Berichtet die Presse schon über denselben Namen, bleibt es ein Risiko und wird kein zweites.
            by_breach[r['id']] = risiko.case(profile, dict(title=row[1], text=row[2], sector='Unbekannt', codes=[], origins=[], topic=row[3], status=state, day=row[5]), today, (), hit) if {n for _, n in hit} <= covered else single(*row)
    notes, bundles = {}, defaultdict(list)
    for r in advisories:
        text = r['title']+' '+(r['summary'] or '')
        hit, linked = find(text), [c for c in (r['cves'] or '').split(',') if c]
        if hit:
            notes[r['id']] = hit
            hit = [h for h in hit if not linked or not all(ratings.get(c, {}).get('off') and cleared(c, h[1]) for c in linked)]
            if hit and not any(ratings.get(c, {}).get('names') for c in linked):
                case = dict(title=r['title'], text=text, sector='Unbekannt', codes=[], origins=[], topic='Ausnutzung' if r['used'] else '', status='bestaetigt', day=r['updated'][:10])
                by_note[r['id']] = risiko.case(profile, case, today, (), hit, 0)
                bundles[hit[0][1]].append((by_note[r['id']], case, r))
                # Regeln melden weiter jeden Hinweis. Sonst bliebe ein neuer, schwererer unbemerkt, weil das gemeinsame Risiko schon bekannt ist.
                facts.append(('hinweis '+r['id'], dict(art='vorfall', relevanz=by_note[r['id']]['score'], name='ja', lieferant=['nein'], angriffsart=profil.kinds_of(text, case['topic']), beleg='bestaetigt', stichwort=text, gruppe='nein'), None, r['title'], r['url']))
    # Mehrere Hinweise zum selben Namen sind ein Risiko, es zählt der stärkste. Der Schlüssel hängt am Namen, denn die Hinweise wechseln.
    for name, parts in bundles.items():
        parts.sort(key=lambda p: (p[0]['score'], p[1]['day'], p[2]['id']), reverse=True)
        (rated, first, _), key = parts[0], NOTES+name
        own[key] = dict(key=key, kind='vorfall', title=first['title'], score=rated['score'], rating=rated, day=first['day'], status='bestaetigt', sector='Unbekannt', codes=[], suppliers=[], names=rated['names'],
                        reports=[dict(title=c['title'], url=r['url'], source=r['source'], day=c['day']) for _, c, r in parts], notes=[r['id'] for _, _, r in parts])
    versions = [w for w in watch.values() if analysis.checkable(w['product'], w['version'])]
    leaks, press = {'ransomware.live', 'RansomLook'} & reported_fresh, set(RSS) & reported_fresh
    coverage = [('CISA KEV', 20, 'CISA' in reported_fresh, 'Der KEV-Katalog ist nicht aktuell'), ('NVD', 15, 'modified' in reported_fresh, 'Die CVE-Daten sind nicht aktuell'), ('FIRST EPSS', 5, 'FIRST EPSS' in reported_fresh, 'Die EPSS-Werte sind nicht aktuell'),
                ('Ransomware', 15, bool(leaks), 'Es fehlen aktuelle Ransomware-Meldungen'), ('Berichte', 10, bool(press), 'Es fehlen aktuelle Presseberichte'),
                ('Eigene Produkte', 25, bool(watch or tested), 'Es sind keine Produkte hinterlegt und Tenable liefert keine aktuellen Daten'),
                ('Versionen', 10, tested or bool(watch) and len(versions) == len(watch), 'Bei einigen Produkten fehlt eine prüfbare Version')]
    result = risiko.level(list(own.values()), around, coverage)
    if not mine:
        result['missing'].append('Es sind keine eigenen Lieferanten hinterlegt')
    if gap:
        result['missing'].append(gap)
    if not org['branche'] and known['mark'] == 'standard':
        result['missing'].append('Es gilt das Standardprofil, ein eigenes Risikoprofil ist nicht hinterlegt')
    # Alle Schlüssel, zu denen noch ein Beleg gespeichert ist, auch wenn der Vorfall inzwischen unter einem anderen läuft.
    alive = {key for key, _, _ in stored} | {kept_refs[r] for _, refs, _ in stored for r in refs if r in kept_refs} | {NOTES+n for hit in notes.values() for _, n in hit}
    return dict(current=bool(leaks or press), level=dict(result, profile=known['mark'], until=max((v for v in updated.values() if v), default=None)), own=sorted(own.values(), key=lambda r: (-r['score'], r['key'])), around=sorted(around, key=lambda r: (-r['score'], r['key'])), ratings=ratings, by_url=by_url, by_case=by_case, stored=stored, alive=alive, notes=notes, facts=facts, by_note=by_note, by_breach=by_breach)


def save_day():
    """Tageswerte festhalten. Je Tag gilt der letzte Stand, mit Fassung der Formel und Kennung des Profils.

    Mit Sperre, sonst schriebe eine gleichzeitige Berechnung den Namen eines eben gelöschten Lieferanten wieder in den Verlauf."""
    with watch_lock:
        forget(*RATED)
        with database() as db:
            if not db.execute('SELECT 1 FROM fetches WHERE ok IS NOT NULL AND source<>?', (SCAN,)).fetchone():
                return
        risks = cached('risks', load_risks)
        finished_risks.clear()
        finished_risks[str(DB), window()] = risks
        # Wer in der Zwischenzeit etwas abgerufen hat, hat es noch mit dem alten Stand gebaut.
        forget(*(name for name in RATED if name != 'risks'))
        level = risks['level']
        with database() as db:
            db.row_factory = sqlite3.Row
            world = analysis.threat(threat_facts(db))
            data = dict(world=world['score'], world_level=world['level'], own=level['score'], own_level=level['level'], coverage=level['coverage'], formula=level['formula'], profile=level['profile'], risks=len(risks['own']),
                        # Belegt, dass es für diesen Tag Vorfälle gab, die jemand hätte melden können. Ein Tageswert entsteht auch, wenn kein Abruf gelingt.
                        covered=risks['current'],
                        # Ab Platz 51 genügen Schlüssel und Wert, den Titel kennt risk_log.
                        top=[dict(key=r['key'], title=r['title'], score=r['score']) for r in risks['own'][:50]], rest={r['key']: r['score'] for r in risks['own'][50:]})
            db.execute('INSERT OR REPLACE INTO days VALUES(?,?)', (window()[1], json.dumps(data, ensure_ascii=False)))
            save_archive(db, risks['stored'])
            log_risks(db, risks)


def save_archive(db, stored):
    """Vorfälle über die 30 Tage hinaus festhalten. Ändert die Bündelung den Schlüssel, bleibt es über die Belege derselbe Eintrag."""
    if not get_meta(db, 'archive_since'):
        set_meta(db, 'archive_since', window()[0])
    keys, taken = dict(db.execute('SELECT ref,key FROM archive_refs').fetchall()), set()
    # Verloren ist ein Beleg erst, wenn er nicht mehr gespeichert ist, nicht schon, wenn er zu einem anderen Vorfall gehört.
    current, proofs = {r for _, refs, _ in stored for r in refs} | {r[0] for r in db.execute("SELECT 'bericht '||url FROM reports UNION SELECT 'taeter '||id FROM claims")}, defaultdict(set)
    for r, k in keys.items():
        proofs[k].add(r)
    for key, refs, data in stored:
        # Zerfällt ein Bündel, behält der erste Teil den Eintrag. Der zweite bekommt einen eigenen, statt den ersten zu überschreiben.
        old = {keys[r] for r in refs if r in keys}-taken
        kept = min(old) if old else key if key not in taken else key+' '+digest(sorted(refs))
        taken.add(kept)
        lost = bool(set().union(*(proofs[k] for k in old))-current)
        for before, in db.execute('SELECT data FROM archive WHERE key IN ({})'.format(','.join('?'*len(old))), sorted(old)).fetchall():
            data = archiv.update(json.loads(before), data, lost)
        for double in old-{kept}:
            db.execute('DELETE FROM archive WHERE key=?', (double,))
            db.execute('UPDATE archive_refs SET key=? WHERE key=?', (kept, double))
            keys.update((r, kept) for r, k in list(keys.items()) if k == double)
        db.execute('INSERT OR REPLACE INTO archive VALUES(?,?,?)', (kept, data['day'], json.dumps(data, ensure_ascii=False)))
        fresh = [r for r in refs if keys.get(r) != kept]
        db.executemany('INSERT OR REPLACE INTO archive_refs VALUES(?,?)', ((r, kept) for r in fresh))
        keys.update(dict.fromkeys(fresh, kept))
    first = archiv.shift(window()[1], 1-keep_days(db))
    db.execute('DELETE FROM archive WHERE day<?', (first,))
    db.execute('DELETE FROM archive_refs WHERE key NOT IN (SELECT key FROM archive)')
    db.execute('DELETE FROM days WHERE day<?', (first,))
    if get_meta(db, 'archive_since') < first:
        set_meta(db, 'archive_since', first)


def adopt_notes(db, own):
    """Bis Fassung 1 der Formel war jeder Sicherheitshinweis ein eigenes Risiko. Verlauf und Maßnahmen gehen auf das gemeinsame über, sonst gälte es als neu."""
    moved, rows = {'hinweis '+n: r['key'] for r in own for n in r.get('notes', ())}, defaultdict(list)
    if not moved:
        return
    for key, first, peak in db.execute("SELECT key,first,peak FROM risk_log WHERE gone IS NULL AND key LIKE 'hinweis %'").fetchall():
        rows[moved.get(key, key)].append((first, key, peak))
    for new, found in rows.items():
        if any(key != new for _, key, _ in found):
            # Das älteste führt den Verlauf weiter, die übrigen gehen darin auf.
            _, kept, _ = min(found)
            db.executemany('DELETE FROM risk_log WHERE key=? AND gone IS NULL', ((key,) for _, key, _ in found if key != kept))
            db.execute('UPDATE OR REPLACE risk_log SET key=?,peak=? WHERE key=? AND gone IS NULL', (new, max(peak for _, _, peak in found), kept))
    for number, data in db.execute('SELECT id,data FROM tasks').fetchall():
        task = json.loads(data)
        if any(b['art'] == 'risiko' and b['ref'] in moved for b in task['bezug']):
            links = [dict(b, ref=moved.get(b['ref'], b['ref'])) if b['art'] == 'risiko' else b for b in task['bezug']]
            task['bezug'] = list({(b['art'], b['ref']): b for b in links}.values())
            db.execute('UPDATE tasks SET data=? WHERE id=?', (json.dumps(task, ensure_ascii=False), number))


def log_risks(db, risks):
    """Beginn, Ende und Grund je eigenem Risiko. Ohne vollständige Daten gilt nichts als beendet: Ein ausgefallener Abruf behebt keine Lücke."""
    adopt_notes(db, risks['own'])
    today, current = window()[1], {r['key']: r for r in risks['own']}
    open_rows = {r[0]: r for r in db.execute('SELECT key,first,kind,title,cve FROM risk_log WHERE gone IS NULL').fetchall()}
    for key, r in current.items():
        if key in open_rows:
            db.execute('UPDATE risk_log SET last=?,title=?,score=?,peak=max(peak,?),cve=? WHERE key=? AND gone IS NULL', (today, r['title'], r['score'], r['score'], r.get('cve'), key))
        else:
            db.execute('INSERT OR REPLACE INTO risk_log VALUES(?,?,?,NULL,NULL,?,?,?,?,?)', (key, today, today, r['title'], r['kind'], r['score'], r['score'], r.get('cve')))
    if risks['level']['score'] is None:
        return
    found = {'produkt '+analysis.norm(vendor+' '+product) for vendor, product in db.execute('SELECT vendor,product FROM watch').fetchall()}
    scan = db.execute('SELECT ok,error FROM fetches WHERE source=?', (SCAN,)).fetchone()
    moved = get_meta(db, 'scan_moved')
    # Eine leere oder gekürzte Liste sagt nichts über das, was in ihr fehlt.
    partial = not db.execute('SELECT 1 FROM scan LIMIT 1').fetchone() or (get_meta(db, 'scan_note') or '').startswith(tenable.CUT)
    stored = {r[0] for r in db.execute('SELECT id FROM combined')}
    wanted = {NOTES+t['name'] for t in load_profile(db)['data']['begriffe'] if t['gewicht']}
    for key, (_, first, kind, title, cve) in open_rows.items():
        if key in current:
            continue
        if kind == 'vorfall':
            settled = db.execute("SELECT 1 FROM supplier_proofs JOIN archive_refs USING(ref) JOIN supplier_cases ON supplier_cases.id=fall WHERE key=? AND state='geklaert'", (key,)).fetchone() or \
                key[:5] == 'fall ' and db.execute("SELECT 1 FROM supplier_cases WHERE id=? AND state='geklaert'", (key[5:],)).fetchone()
            # Ist der Vorfall noch gespeichert, haben sich Profil, Zuordnung oder Quellen geändert.
            there = key in risks.get('alive', ()) or key.startswith(NOTES) and key not in wanted or db.execute("""SELECT 1 FROM breaches WHERE 'panne '||id=? UNION SELECT 1 FROM advisories WHERE 'hinweis '||id=? UNION SELECT 1 FROM supplier_cases WHERE 'fall '||id=?
                UNION SELECT 1 FROM archive_refs WHERE key=? AND (ref IN (SELECT 'bericht '||url FROM reports) OR ref IN (SELECT 'taeter '||id FROM claims))""", (key,)*4).fetchone()
            reason = 'geklaert' if settled else 'neu bewertet' if there else 'abgelaufen'
        elif kind == 'produkt':
            # Behoben ist nur, was der Datensatz belegt: Die Lücke ist noch bekannt, und die eingetragene Version gilt nicht mehr als betroffen.
            states = {r[0] for r in db.execute("SELECT status FROM matches WHERE kind='cve' AND ref=?", (cve,))}
            reason = 'abgelaufen' if cve not in stored else 'neu bewertet' if not key.startswith('produkt ') else 'entfernt' if key not in found else 'behoben' if states == {'nicht'} else 'neu bewertet'
        elif not scan or scan[1]:
            continue  # Ohne gültigen Abgleich weiß niemand, ob Tenable die Lücke noch findet.
        else:
            known = key[4:] in stored or db.execute('SELECT 1 FROM catalog WHERE id=?', (key[4:],)).fetchone()
            listed = db.execute('SELECT 1 FROM scan WHERE cve=?', (key[4:],)).fetchone()
            if partial and not listed and not moved:
                continue
            # In der Liste fehlt auch, was in Tenable als Risiko akzeptiert ist. Das belegt keine Behebung, und ein anderer Server kennt die alten Funde gar nicht.
            reason = 'nicht mehr gemeldet' if known and not moved and not listed else 'neu bewertet' if known else 'abgelaufen'
        db.execute('UPDATE risk_log SET gone=?,reason=? WHERE key=? AND gone IS NULL', (today, reason, key))
    if scan and scan[0] and not scan[1]:
        db.execute("DELETE FROM meta WHERE key='scan_moved'")
    db.execute('DELETE FROM risk_log WHERE gone<?', (archiv.shift(today, 1-keep_days(db)),))


def day_row(db, day):
    row = db.execute('SELECT data FROM days WHERE day=?', (day,)).fetchone()
    return dict(json.loads(row[0]), day=day) if row else None


def day_risks(db, side):
    """Alle eigenen Risiken eines Tages. Tageswerte bis Version 2.6 der früheren Zählung nennen nur die ersten 50, den Rest ergänzt risk_log ohne den Wert jenes Tages."""
    found = {r['key']: r for r in side['top']}
    log = db.execute('SELECT key,title,score,first,gone FROM risk_log ORDER BY first').fetchall() if side['risks'] > len(found) else []
    if 'rest' in side:
        titles = {r['key']: r['title'] for r in log}
        found.update({k: dict(key=k, title=titles.get(k, k), score=s) for k, s in side['rest'].items()})
    else:
        for r in log:
            if r['first'] <= side['day'] < (r['gone'] or '9999'):
                found.setdefault(r['key'], dict(key=r['key'], title=r['title'], score=r['score'], later=True))
    return found


def course(params):
    """Verlauf der Stufen und Risiken, auf Wunsch der Vergleich zweier Stichtage."""
    span = int(params.get('tage', '90'))
    if span not in archiv.SPANS:
        raise ValueError('Unbekannter Filter')
    end = window()[1]
    start = archiv.shift(end, 1-span)
    with database() as db:
        db.row_factory = sqlite3.Row
        days = [dict(json.loads(v), day=d) for d, v in db.execute('SELECT day,data FROM days WHERE day>=? ORDER BY day', (start,)).fetchall()]
        first = db.execute('SELECT min(day) FROM days').fetchone()[0]
        log = rows_of(db, 'SELECT * FROM risk_log WHERE gone IS NULL OR gone>=? ORDER BY gone IS NOT NULL,score DESC,first', (start,))
        changes = rows_of(db, 'SELECT substr(created,1,10) day,author FROM profiles WHERE created>=? ORDER BY id DESC LIMIT 20', (start,))
        sides = [day_row(db, dt.date.fromisoformat(params[k]).isoformat()) if params.get(k) else None for k in ('a', 'b')]
        lists = {s['day']: day_risks(db, s) for s in sides if s}
    age = lambda r: (dt.date.fromisoformat(r['gone'] or end)-dt.date.fromisoformat(r['first'])).days
    result = dict(span=span, start=max(start, first or end), end=end, first=first, course=[dict(day=d['day'], own=d['own'], world=d['world'], profile=d['profile'], formula=d['formula'], risks=d['risks']) for d in days],
                  open=[dict(r, days=age(r)) for r in log if not r['gone']], gone=[dict(r, days=age(r)) for r in log if r['gone']][:100], fresh=sum(r['first'] >= archiv.shift(end, -6) and not r['gone'] for r in log), profiles=changes)
    if params.get('a') or params.get('b'):
        if not all(sides):
            raise LookupError('Zu einem der beiden Tage liegt kein Tageswert vor')
        old, new = sorted(sides, key=lambda s: s['day'])
        was, now_ = lists[old['day']], lists[new['day']]
        result['compare'] = dict(old={k: old[k] for k in ('day', 'own', 'world', 'risks', 'coverage')}, new={k: new[k] for k in ('day', 'own', 'world', 'risks', 'coverage')}, same=(old['formula'], old['profile']) == (new['formula'], new['profile']),
                                 added=[now_[k] for k in now_ if k not in was], removed=[was[k] for k in was if k not in now_], moved=[dict(now_[k], before=was[k]['score']) for k in now_ if k in was and was[k]['score'] != now_[k]['score'] and not was[k].get('later') and not now_[k].get('later')])
    return result


# --- Angreifergruppen -----------------------------------------------------

def actor_notes(db):
    return {r[0]: dict(watched=bool(r[1]), target=r[2]) for r in db.execute('SELECT key,watched,target FROM actors')}


def aliases_of(notes):
    return {k: n['target'] for k, n in notes.items() if n['target']}


def actor_ratings(key, aliases):
    """Relevanz der aktuellen Vorfälle dieser Gruppe nach dem eigenen Risikoprofil."""
    ranks = current_risks()['by_case']
    return [ranks[case_key(i)]['score'] for i in incidents() if case_key(i) in ranks and key in {aliases.get(archiv.plain(g), archiv.plain(g)) for g in i['groups']}]


def actor_page(params):
    since, rows = cached('archive', load_archive)
    with database() as db:
        notes = actor_notes(db)
    aliases = aliases_of(notes)
    if params.get('id'):
        key = aliases.get(archiv.plain(params['id'][:100]), archiv.plain(params['id'][:100]))
        found = archiv.actor(rows, aliases, key, since or window()[0], window()[1])
        scores = actor_ratings(key, aliases)
        return dict(found, watched=notes.get(key, {}).get('watched', False), aliases=sorted(k for k, t in aliases.items() if t == key), relevance=max(scores, default=None), relevant=sum(s >= 60 for s in scores), current=len(scores))
    found = archiv.actors(rows, aliases, window()[1])
    words = analysis.norm(params.get('q', '')[:60]).replace(' ', '')
    found = [dict(a, watched=notes.get(a['key'], {}).get('watched', False)) for a in found if words in a['key']]
    return dict(since=since, total=len(found), rows=sorted(found, key=lambda a: not a['watched'])[:100])


def actor_save(data, user):
    """Beobachten oder zwei Schreibweisen zusammenlegen. Eine Zusammenlegung ist immer als eigene Zuordnung gekennzeichnet."""
    key = archiv.plain(field(data, 'key')[:100])
    known = {a['key'] for a in archiv.actors(cached('archive', load_archive)[1], {}, window()[1])}
    if not key or key not in known or set(data)-{'key', 'watched', 'target'}:
        raise ValueError('Diese Gruppe ist nicht vorhanden')
    with database() as db:
        db.execute('BEGIN IMMEDIATE')
        notes = actor_notes(db)
        old = notes.get(key, dict(watched=False, target=''))
        watched, target = data.get('watched', old['watched']), archiv.plain(field(data, 'target')[:100]) if 'target' in data else old['target']
        if type(watched) is not bool or target and (target not in known or target == key or notes.get(target, {}).get('target') or any(n['target'] == key for n in notes.values())):
            raise ValueError('Diese Zuordnung ist nicht möglich')
        db.execute('INSERT OR REPLACE INTO actors VALUES(?,?,?,?,?)', (key, watched, target, now(), user['name'] or user['mail']))
    forget(*RATED)


# --- Abhängigkeit von Lieferanten -----------------------------------------

def dependencies(params, most=200):
    """Eigene Lieferanten nach Abhängigkeit, dazu Konzerne mit mehreren Lieferanten und auslaufende Verträge."""
    rows, today, parents = own_list({})['rows'], window()[1], defaultdict(list)
    result = []
    for r in rows:
        score, reasons, gaps = eigene.dependency(r)
        instead, parent = ('' if eigene.blank(f, r[f]) else r[f] for f in ('instead','parent'))
        soon = r['until'][:4].isdigit() and today <= r['until'] <= archiv.shift(today, 90)
        result.append(dict(id=r['id'], name=r['name'], score=score, reasons=reasons, gaps=gaps, state=r['state'], service=r['service'], instead=instead, parent=parent, until=r['until'] if soon else '', open=len(r['open'])))
        if parent:
            parents[ketten.plain(parent)].append(r)
    groups = [dict(name=found[0]['parent'], count=len(found), names=[f['name'] for f in found][:10], affected=sum(bool(f['open']) for f in found)) for found in parents.values() if len(found) > 1]
    result.sort(key=lambda r: (r['state'] not in ('gemeldet', 'behauptet'), -r['score'], r['name']))
    return dict(total=len(result), rows=result[:most], groups=sorted(groups, key=lambda g: -g['count']), alone=sum(r['score'] >= 60 and not r['instead'] for r in result), expiring=sum(bool(r['until']) for r in result))


def keep_days(db):
    return int(get_meta(db, 'archive_keep') or archiv.DEFAULT_KEEP)


def keep_save(data, user):
    """Aufbewahrung ändern. Eine kürzere Frist löscht Älteres sofort, deshalb verlangt sie eine Bestätigung."""
    days = data.get('days')
    if type(days) is not int or days not in archiv.KEEP:
        raise ValueError('Diese Aufbewahrungsdauer ist nicht möglich')
    with database() as db:
        db.execute('BEGIN IMMEDIATE')
        if days < keep_days(db) and data.get('sure') is not True:
            raise ValueError('Eine kürzere Aufbewahrung löscht ältere Daten endgültig. Bitte bestätigen')
        set_meta(db, 'archive_keep', str(days))
    save_day()


def load_archive():
    with database() as db:
        since = get_meta(db, 'archive_since')
        return since, [dict(json.loads(r[1]), key=r[0]) for r in db.execute('SELECT key,data FROM archive')]


def radar(params):
    """Branchenradar. branche ist eine Liste, durch | getrennt. Leer heißt alle Branchen."""
    chosen, span = [b for b in params.get('branche', '').split('|') if b], int(params.get('tage', '30'))
    if span not in archiv.SPANS or set(chosen)-set(profil.BRANCH_NAMES):
        raise ValueError('Unbekannter Filter')
    since, rows = cached('archive', load_archive)
    if not since:
        return dict(since=None)
    with database() as db:
        days = [d for d, data in db.execute('SELECT day,data FROM days') if json.loads(data).get('covered', True)]
    result, sectors = archiv.radar(rows, chosen, span, since, window()[1], days), {profil.BRANCHES[b][0] for b in chosen if b in profil.BRANCHES} | (profil.SUPPLY if profil.CRITICAL in chosen else set())
    risks = current_risks()
    result['suppliers'] = [dict(title=r['title'], day=r['day'], status=r['status'], suppliers=r['suppliers']) for r in risks['own'] if r.get('suppliers') and (not chosen or r['sector'] in sectors)][:10]
    return result


finished_risks = {}


def current_risks():
    """Bewertung für die Anzeige. Während eines Abrufs gilt der letzte fertige Stand: Sonst rechnete jede Statusabfrage nach jeder Quelle alles neu,
    und am Ende des Abrufs entsteht die Bewertung ohnehin frisch."""
    key = (str(DB), window())
    if status.get('job') and key in finished_risks:
        return finished_risks[key]
    risks = cached('risks', load_risks)
    finished_risks.clear()
    finished_risks[key] = risks
    return risks


# So dringend ist ein eigenes Risiko: Stufe der Relevanz -> Wort
URGENT = {4: 'Heute handeln', 3: 'Diese Woche', 2: 'Einplanen', 1: 'Beobachten'}


def load_affects(most=30, start=0):
    """„Was betrifft uns wirklich?“: eigene Risiken mit Begründung, Betroffenem, Maßnahme und Quellen.

    most=None liefert alle, dann ohne die Namen der Systeme: Bei Tausenden Risiken dauerte die Suche danach zu lange.
    """
    rows, systems, result = current_risks()['own'][start:][:most], cached('systems', load_systems), []
    with database() as db:
        db.row_factory = sqlite3.Row
        ids = [r['cve'] for r in rows if r.get('cve')]
        details = {r['id']: r for r in cve_rows(db, 'c.id IN ({})'.format(','.join('?'*len(ids))), ids)} if ids else {}
        reports = {key: rows_of(db, "SELECT title,url,source,day FROM reports WHERE title IN (SELECT ref FROM links WHERE kind='report' AND cve=?) ORDER BY day DESC LIMIT 3", (key,)) for key in ids}
        old = {r['id']: r for r in rows_of(db, 'SELECT id,action FROM catalog')} if set(ids)-set(details) else {}
    for r in rows:
        rated = r['rating']
        row = dict({k: r[k] for k in ('key', 'kind', 'title', 'score', 'day')}, level=rated['level'], step=rated['step'], urgency=URGENT[rated['step']], reasons=rated['reasons'], gaps=rated['gaps'], parts=rated['parts'],
                   products=[], systems=[], hosts=r.get('hosts', 0), names=rated.get('names', []), suppliers=r.get('suppliers', []), cve=r.get('cve'), cves=r.get('cves', [])[:20], count=len(r.get('cves', [])), status=r.get('status', ''))
        if r['kind'] == 'vorfall':
            row.update(advice='Beim Lieferanten nachfragen, ob eigene Daten oder Zugänge betroffen sind' if r['suppliers'] else 'Sicherheitshinweis{} zu „{}“ lesen und prüfen, ob ihr betroffen seid'.format('e' if len(r['reports']) > 1 else '', rated['names'][0]) if r['key'].startswith(NOTES) else 'Prüfen, ob bei „{}“ eigene Konten, Daten oder Verträge betroffen sind'.format(rated['names'][0]) if rated.get('names') else 'Meldung prüfen und klären, ob eigene Daten oder Zugänge betroffen sind',
                       note='Bis zur Klärung gemeinsame Zugänge, Schnittstellen und Fernwartung überprüfen.' if r['suppliers'] else '', sources=[dict(text=a['title'], url=a['url'], source=a['source']) for a in r['reports']] or [] if r['key'].startswith('fall ') else [dict(text=a['title'], url=a['url'], source=a['source']) for a in r['reports']] or [dict(text='Leak-Beobachtung', url='https://www.ransomware.live/', source='ransomware.live')])
        else:
            c = details.get(r['cve'])
            advice, note, url = analysis.recommend(c) if c else ('CISA-Vorgabe umsetzen', old.get(r['cve'], {}).get('action') or '', 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext='+r['cve'])
            row.update(advice=advice, note=sources.text(note, 220), products=[r['title']] if r['kind'] == 'produkt' else list(dict.fromkeys(analysis.full_name(p['vendor'], p['product']) for p in c['products']))[:3] if c else [],
                       subject=r['cve_title'] or r['cve'], sources=[dict(text='Empfehlung', url=url, source=urlparse(url).hostname), dict(text=r['cve'], url='https://nvd.nist.gov/vuln/detail/'+r['cve'], source='NVD'),
                                                                 *(dict(text=a['title'], url=a['url'], source=a['source']) for a in reports[r['cve']])])
            if r['hosts'] and most:
                wanted = {k for k, p in systems['plugins'].items() if set(r['cves']) & set(p['cves'])}
                row['systems'] = [dict(id=s['id'], name=s['name'] or s['ip']) for s in systems['systems'] if any(c[0] in wanted for c in s['checks'])][:8]
        result.append(row)
    return result


def affects(params):
    risks = current_risks()
    with database() as db:
        tasks = {b['ref']: dict(id=t['id'], status=t['status'], frist=t['frist']) for t in reversed(task_rows(db)) for b in t['bezug'] if b['art'] == 'risiko'}
    start = params.get('start', 0)  # Nur für den Zugang der KI-Programme, die Oberfläche zeigt die ersten 30.
    rows = load_affects(30, start) if type(start) is int and start else cached('affects', load_affects)
    return dict(rows=[dict(r, task=tasks.get(r['key'])) for r in rows], total=len(risks['own']), level={k: risks['level'][k] for k in ('level', 'score', 'step', 'missing', 'coverage')})


def graded(rated):
    """Kurzfassung der Relevanz an einer Meldung, None ohne Bewertung."""
    return rated and dict({k: rated[k] for k in ('score', 'level', 'step', 'reasons', 'gaps', 'parts')}, names=rated.get('names', []))


def least_relevance(params):
    value = params.get('relevance', '')
    if value not in ('', '35', '60', '80'):
        raise ValueError('Unbekannter Filter')
    return int(value or 0)


def own_level():
    """Eigene Stufe samt Veränderung zum Vortag und zur Vorwoche. Fehlt der Vergleichstag, bleibt die Veränderung leer."""
    risks, today = current_risks(), dt.date.fromisoformat(window()[1])
    level = risks['level']
    with database() as db:
        rows = {d: json.loads(v) for d, v in db.execute('SELECT day,data FROM days WHERE day>=?', ((today-dt.timedelta(days=29)).isoformat(),))}
    changes = {}
    for name, days in (('day', 1), ('week', 7)):
        before = rows.get((today-dt.timedelta(days=days)).isoformat())
        if before and before['own'] is not None and level['score'] is not None:
            # Ein anderes Profil oder eine andere Formel macht den Vergleich unscharf. Das steht dabei, statt den Sprung als Lage auszugeben.
            changes[name] = dict(value=level['score']-before['own'], same=(before['formula'], before['profile']) == (level['formula'], level['profile']))
    brief = lambda r: dict(key=r['key'], kind=r['kind'], title=r['title'], score=r['score'], day=r['day'], cve=r.get('cve'), reports=r.get('reports', [])[:2])
    return dict(level, changes=changes, course=[dict(day=d, own=v['own'], world=v['world'], profile=v['profile'], formula=v['formula']) for d, v in sorted(rows.items())], top=[brief(r) for r in risks['own'][:5]], near=[brief(r) for r in risks['around'][:5]])


# --- Benachrichtigungen ---------------------------------------------------
# Regeln stehen in regeln.py, der Versand in melden.py. In der Anwendung erscheint jeder Hinweis, nach außen geht nur, was ein Verwalter eingerichtet hat.

sending = threading.Lock()
KEEP_ALERTS, TRIES = 90, 3  # Tage, Versuche


def rule_rows(db):
    return [dict(json.loads(r[1]), id=r[0], changed=r[2], author=r[3]) for r in db.execute('SELECT id,data,changed,author FROM rules ORDER BY id')]


def rule_hits(rule, risks, world):
    """[(Schlüssel, CVE, Titel, Adresse, Text)] für alles, was die Regel gerade trifft."""
    level, hits = risks['level'], []
    if regeln.matches(rule, dict(eigene_stufe=level['score'], weltweite_stufe=world)):
        hits = [('stufe', None, 'Eigene Stufe {}, weltweite Stufe {}'.format('unbekannt' if level['score'] is None else level['score'], 'unbekannt' if world is None else world), '', '')]
    return hits+[(key, cve, title, url, 'Relevanz {} von 100'.format(facts['relevanz'])) for key, facts, cve, title, url in risks['facts'] if regeln.matches(rule, facts)]


def world_score():
    with database() as db:
        db.row_factory = sqlite3.Row
        return analysis.threat(threat_facts(db))['score']


def check_rules():
    """Nach jeder Auswertung: neue Treffer melden, jeden nur einmal."""
    with database() as db:
        rules = [r for r in rule_rows(db) if r['aktiv']]
    if not rules:
        return
    risks, world, moment, settings = cached('risks', load_risks), world_score(), dt.datetime.now(dt.timezone.utc), ki.load(DB, melden.NAME, melden.DEFAULTS)
    stamp = lambda value: value.strftime('%Y-%m-%dT%H:%M:%SZ')
    unknown = {k for k, v in (('eigene_stufe', risks['level']['score']), ('weltweite_stufe', world)) if v is None}
    with database() as db:
        for rule in rules:
            hits = rule_hits(rule, risks, world)
            known = {r[0] for r in db.execute('SELECT key FROM reported WHERE rule=?', (rule['id'],))}
            if 'stufe' in known and not any(h[0] == 'stufe' for h in hits) and not any(c['feld'] in unknown for g in rule['gruppen'] for c in g):
                # Fällt die Stufe wieder unter die Schwelle, darf ein neuer Anstieg erneut melden. Eine unbekannte Stufe belegt das nicht.
                db.execute("DELETE FROM reported WHERE rule=? AND key='stufe'", (rule['id'],))
            fresh = [h for h in hits if h[0] not in known]
            db.executemany('INSERT OR REPLACE INTO reported VALUES(?,?,?)', ((rule['id'], h[0], window()[1]) for h in hits))
            shown = fresh if len(fresh) <= regeln.FLOOD else fresh[:regeln.FLOOD-1]
            rows = [(title, text, cve, url) for _, cve, title, url, text in shown]
            if len(shown) < len(fresh):
                rows.append(('{} weitere Treffer dieser Regel'.format(len(fresh)-len(shown)), 'Zum Schutz vor einer Flut zusammengefasst', None, ''))
            for title, text, cve, url in rows:
                number = db.execute('INSERT INTO alerts(rule,rule_name,level,title,text,cve,url,created) VALUES(?,?,?,?,?,?,?,?)', (rule['id'], rule['name'], rule['stufe'], title, text, cve, url, now())).lastrowid
                db.executemany("INSERT INTO deliveries(alert,channel,stage,due,state) VALUES(?,?,1,?,'offen')", ((number, c, stamp(regeln.due(moment, rule, settings))) for c in rule['kanaele'] if settings[c+'_an']))
        # Was 60 Tage nicht mehr zutraf, ist aus dem Datenbestand verschwunden.
        db.execute('DELETE FROM reported WHERE day<?', (archiv.shift(window()[1], -60),))
        db.execute('DELETE FROM alerts WHERE created<?', (now(-KEEP_ALERTS*24*60),))
        db.execute('DELETE FROM deliveries WHERE alert NOT IN (SELECT id FROM alerts)')


def escalate(db, settings, state='offen'):
    """Unbestätigte Hinweise nach der eingestellten Frist noch einmal melden, an die Kanäle der zweiten Stufe."""
    for rule in rule_rows(db):
        later = rule['eskalation']
        channels = [c for c in later['kanaele'] if settings[c+'_an']]
        if rule['aktiv'] and later['stunden'] and channels:
            # Die Frist läuft ab der ersten Nachricht. Wartet die noch auf das Ende der Ruhezeit, wartet auch die Eskalation.
            limit, due = now(-later['stunden']*60), regeln.due(dt.datetime.now(dt.timezone.utc), dict(rule, takt='sofort'), settings).strftime('%Y-%m-%dT%H:%M:%SZ')
            # Was entfallen ist oder auf einem ausgeschalteten Kanal wartet, geht nicht hinaus und hält sie deshalb nicht auf.
            active = melden.active(settings)
            for (number,) in db.execute("""SELECT id FROM alerts WHERE rule=? AND done IS NULL AND created<? AND id NOT IN (SELECT alert FROM deliveries
                                           WHERE stage=2 OR state='offen' AND channel IN ({}) OR state NOT IN ('offen','entfallen') AND due>=?)""".format(','.join('?'*len(active))), (rule['id'], limit, *active, limit)).fetchall():
                db.executemany('INSERT INTO deliveries(alert,channel,stage,due,state) VALUES(?,?,2,?,?)', ((number, c, due, state) for c in channels))


def hold_back(db, channel, settings):
    """Fälliges wartet bis zum Ende der Ruhezeit, auch ein neuer Versuch. Nur eine tägliche Zusammenfassung, deren eigene Uhrzeit darin liegt, geht trotzdem hinaus."""
    moment = dt.datetime.now(dt.timezone.utc)
    if not regeln.quiet(moment, settings):
        return
    free = {r['id'] for r in rule_rows(db) if r['takt'] == 'taeglich' and regeln.quiet(regeln.due(moment, r, settings), settings)}
    for number, rule, stage, level in db.execute("SELECT deliveries.id,rule,stage,level FROM deliveries JOIN alerts ON alerts.id=alert WHERE channel=? AND deliveries.state='offen' AND due<=?", (channel, now())).fetchall():
        later = regeln.due(moment, dict(takt='sofort', stufe=level), settings)
        if later > moment and not (stage == 1 and rule in free):
            db.execute('UPDATE deliveries SET due=? WHERE id=?', (later.strftime('%Y-%m-%dT%H:%M:%SZ'), number))


def deliver():
    settings = ki.load(DB, melden.NAME, melden.DEFAULTS)
    if not melden.active(settings):
        return
    with database() as db:
        escalate(db, settings)
    for channel in melden.active(settings):
        settings = ki.load(DB, melden.NAME, melden.DEFAULTS)
        if channel not in melden.active(settings):
            continue  # Zwischendurch geändert oder abgeschaltet. Mit den alten Einstellungen geht nichts mehr hinaus.
        with database() as db:
            hold_back(db, channel, settings)
            db.row_factory = sqlite3.Row
            sent = db.execute("SELECT count(DISTINCT tried) FROM deliveries WHERE channel=? AND state='gesendet' AND tried>?", (channel, now(-60))).fetchone()[0]
            items = rows_of(db, """SELECT alerts.id,level,title,text,created,max(stage) stage,group_concat(deliveries.id) numbers FROM deliveries JOIN alerts ON alerts.id=alert
                                   WHERE channel=? AND deliveries.state='offen' AND due<=? AND done IS NULL GROUP BY alerts.id ORDER BY alerts.id""", (channel, now()))
        # Alles Fällige geht als eine Nachricht hinaus. Ist die Grenze je Stunde erreicht, wartet es.
        if not items or sent >= settings['stunde']:
            continue
        numbers, error, note = [int(n) for i in items for n in i['numbers'].split(',')], '', ''
        try:
            note = melden.send(channel, settings, items, now())
        except melden.SendError as exc:
            error = str(exc)
        except Exception as exc:
            error = 'Interner Fehler, Einzelheiten stehen im Protokoll'
            print('Versand', channel, type(exc).__name__, flush=True)  # Der Text könnte Zugangsdaten enthalten.
        with database() as db:
            if error:
                # Was während des Versuchs entfallen ist, bleibt es.
                db.executemany("UPDATE deliveries SET tries=tries+1,tried=?,error=?,due=?,state=CASE WHEN tries+1>=? THEN 'fehler' ELSE 'offen' END WHERE id=? AND state='offen'", ((now(), error, now(10), TRIES, n) for n in numbers))
            else:
                db.executemany("UPDATE deliveries SET state='gesendet',tries=tries+1,tried=?,error=? WHERE id=?", ((now(), note or '', n) for n in numbers))


def deliver_soon():
    """Der Versand läuft nebenher. Ein langsamer Mailserver hält weder Abruf noch Oberfläche auf."""
    with database() as db:
        waiting = db.execute("SELECT 1 FROM deliveries WHERE state='offen' AND due<=? LIMIT 1", (now(),)).fetchone() or db.execute('SELECT 1 FROM alerts WHERE done IS NULL LIMIT 1').fetchone()
    if waiting and sending.acquire(False):
        def work():
            try:
                deliver()
            except Exception as exc:
                print('Versand', type(exc).__name__, flush=True)
            finally:
                sending.release()
        threading.Thread(target=work, name='Versand', daemon=True).start()


def alert_state():
    with database() as db:
        # „last“ zählt auch Bestätigte mit. So sinkt die Nummer nur, wenn eine ältere Datenbank läuft, und der Browser merkt das.
        row = db.execute('SELECT coalesce(sum(done IS NULL),0),coalesce(max(id),0) FROM alerts').fetchone()
    return dict(open=row[0], last=row[1])


def alert_page(params):
    settings = ki.load(DB, melden.NAME, melden.DEFAULTS)
    active = melden.active(settings)
    with database() as db:
        db.row_factory = sqlite3.Row
        rows = rows_of(db, 'SELECT * FROM alerts ORDER BY done IS NOT NULL,id DESC LIMIT 200')
        done = {r['id'] for r in rows if r['done']}
        sent = defaultdict(list)
        for d in db.execute('SELECT alert,channel,stage,state,tried,due,error FROM deliveries WHERE alert>=?', (min((r['id'] for r in rows), default=0),)):
            # Ältere Fassungen ließen Wartendes liegen. Verschickt wird es nicht mehr.
            sent[d['alert']].append(dict(d, state='entfallen' if d['state'] == 'offen' and (d['alert'] in done or d['channel'] not in active) else d['state']))
        return dict(alert_state(), rows=[dict(r, sent=sent[r['id']]) for r in rows], rules=rule_rows(db), templates=regeln.templates(), channels=active, fields=[[k, n, kind, list(v.items()) if kind == 'wahl' else v] for k, (n, kind, v) in regeln.FIELDS.items()],
                    regions=list(regeln.REGION.items()), zones=list(regeln.ZONES.items()), settings=melden.shown(settings))


def alert_done(data, user):
    with database() as db:
        who = user['name'] or user['mail']
        if data.get('all') is True:
            db.execute('UPDATE alerts SET done=?,done_by=? WHERE done IS NULL', (now(), who))
        elif type(data.get('id')) is not int or not db.execute('UPDATE alerts SET done=?,done_by=? WHERE id=? AND done IS NULL', (now(), who, data['id'])).rowcount:
            raise ValueError('Dieser Hinweis ist schon bestätigt oder nicht mehr vorhanden')
        db.execute("UPDATE deliveries SET state='entfallen' WHERE state='offen' AND alert IN (SELECT id FROM alerts WHERE done IS NOT NULL)")


def rule_save(data, user):
    """Speichert die Regel. Was sie jetzt schon trifft, gilt als bekannt, sonst käme beim Anlegen sofort eine Flut."""
    number, mark = data.pop('id', None), data.pop('changed', None)
    rule = regeln.check(data, WORLD)
    hits = rule_hits(rule, cached('risks', load_risks), world_score())
    with watch_lock, database() as db:
        db.execute('BEGIN IMMEDIATE')
        row = (json.dumps(rule, ensure_ascii=False), now()+' '+secrets.token_hex(4), user['name'] or user['mail'])
        if number is None:
            if db.execute('SELECT count(*) FROM rules').fetchone()[0] >= regeln.MOST:
                raise ValueError('Möglich sind höchstens {} Regeln'.format(regeln.MOST))
            number = db.execute('INSERT INTO rules(data,changed,author) VALUES(?,?,?)', row).lastrowid
        else:
            old = db.execute('SELECT changed FROM rules WHERE id=?', (number,)).fetchone() if type(number) is int else None
            if not old:
                raise ValueError('Diese Regel ist nicht mehr vorhanden')
            if old[0] != mark:
                raise konto.Denied('Diese Regel wurde inzwischen geändert. Bitte die Seite neu laden', 409)
            db.execute('UPDATE rules SET data=?,changed=?,author=? WHERE id=?', (*row, number))
        db.executemany('INSERT OR REPLACE INTO reported VALUES(?,?,?)', ((number, h[0], window()[1]) for h in hits))
    return dict(id=number, known=len(hits))


def rule_delete(data, user):
    with watch_lock, database() as db:
        if type(data.get('id')) is not int or not db.execute('DELETE FROM rules WHERE id=?', (data['id'],)).rowcount:
            raise ValueError('Diese Regel ist nicht mehr vorhanden')
        db.execute('DELETE FROM reported WHERE rule=?', (data['id'],))
        db.execute("DELETE FROM deliveries WHERE state='offen' AND alert IN (SELECT id FROM alerts WHERE rule=?)", (data['id'],))


def rule_try(data, user):
    """Probelauf: zeigt, was die Regel gerade trifft. Gespeichert und verschickt wird nichts."""
    data.pop('id', None), data.pop('changed', None)
    hits = rule_hits(regeln.check(data, WORLD), cached('risks', load_risks), world_score())
    return dict(total=len(hits), rows=[dict(title=title, text=text, cve=cve) for _, cve, title, _, text in hits[:20]])


def sender_save(data, user):
    """Auf einem Kanal, der jetzt aus ist oder es bis eben war, entfällt das Wartende. Sonst bekäme ein später eingetragener Empfänger lauter Altes."""
    with ai_guard:
        old = ki.load(DB, melden.NAME, melden.DEFAULTS)
        new = melden.update(old, data)
        ki.save(DB, new, melden.NAME)
        kept = [c for c in melden.active(new) if c in melden.active(old)]
        with database() as db:
            db.execute("UPDATE deliveries SET state='entfallen' WHERE state='offen' AND channel NOT IN ({})".format(','.join('?'*len(kept))), kept)
            # Lief die Frist ab, während kein Kanal der zweiten Stufe eingeschaltet war, wird auch das nicht nachgeholt.
            escalate(db, dict(new, **{c+'_an': c in kept for c in regeln.CHANNELS}))
            escalate(db, new, 'entfallen')


def sender_try(data, user):
    settings, channel = ki.load(DB, melden.NAME, melden.DEFAULTS), data.get('kanal')
    if channel not in melden.active(settings):
        raise ValueError('Dieser Kanal ist nicht eingeschaltet')
    try:
        note = melden.send(channel, dict(settings, voll=True), [dict(id=0, level='info', title='Testnachricht', text='Der Versand funktioniert.', created=now())], now())
    except melden.SendError as exc:
        raise ValueError(str(exc)) from None
    if note:
        raise ValueError(note)


# --- Maßnahmen ------------------------------------------------------------
# Pflegen darf sie jeder Angemeldete, löschen nur ein Verwalter. Jede Änderung steht im Verlauf.

def person_key(owner):
    """Feste Kennung eines Kontos für die Oberfläche. Sie verrät weder Adresse noch Objekt-ID."""
    return hashlib.sha256(('person '+owner).encode()).hexdigest()[:16]


def person_names(db):
    """Alle Konten, denen sich eine Maßnahme zuweisen lässt: Kennung -> Name."""
    known = account(db)
    people = {person_key(oid): name or mail for oid, name, mail in db.execute("SELECT oid,name,mail FROM people WHERE oid IS NOT NULL AND state='aktiv'")}
    return dict({person_key(LOCAL): known['name']} if known else {}, **people)


def task_rows(db):
    today, names = window()[1], person_names(db)
    rows = [dict(massnahmen.EMPTY, **json.loads(r[1]), id=r[0], created=r[2], author=r[3], changed=r[4]) for r in db.execute('SELECT id,data,created,author,changed FROM tasks')]
    for r in rows:
        r['frist'], r['wieder'] = massnahmen.due(r, today), massnahmen.again(r, today)
        r['verantwortlich'] = names.get(r['person'], r['verantwortlich'])  # Wer umbenannt wurde, erscheint mit dem neuen Namen.
    return sorted(rows, key=massnahmen.rank)


def task_page(params, user):
    """Liste, Board (ansicht=board) oder mit id eine einzelne Maßnahme samt Verlauf."""
    me = person_key(user['owner'])
    with database() as db:
        rows, names = task_rows(db), person_names(db)
        accounts = dict(ich=me, konten=sorted(([k, n] for k, n in names.items()), key=lambda k: k[1].casefold()))
        if params.get('id'):
            found = next((r for r in rows if str(r['id']) == params['id']), None)
            if not found:
                raise LookupError('Diese Maßnahme ist nicht mehr vorhanden')
            log = [dict(at=r[0], who=r[1], kind=r[2], text=json.loads(r[3])) for r in db.execute('SELECT at,who,kind,text FROM task_log WHERE task=? ORDER BY id DESC', (found['id'],))]
            return dict(found, log=log, **accounts)
    board = params.get('ansicht') == 'board'
    fits = massnahmen.chooser(dict(params, status='') if board else params, me, names)
    chosen = massnahmen.ordered([r for r in rows if fits(r)], params.get('sort') or 'dringend', params.get('ab') == '1')
    active = [r for r in rows if r['status'] in massnahmen.ACTIVE]
    result = dict(accounts, total=len(chosen), counts=Counter(r['status'] for r in rows), late=sum(r['frist'] == 'ueberfaellig' for r in rows), soon=sum(r['frist'] == 'bald' for r in rows), again=sum(r['wieder'] for r in rows),
                  active=len(active), mine=sum(r['person'] == me for r in active), nobody=sum(not r['verantwortlich'] for r in active), people=sorted({r['verantwortlich'] for r in rows if r['verantwortlich']}, key=str.casefold),
                  others=sorted({r['verantwortlich'] for r in rows if r['verantwortlich'] and r['person'] not in names}, key=str.casefold), states=massnahmen.STATES, priorities=massnahmen.PRIORITIES)
    if board:
        # Offenes steht vollständig da. Von Erledigtem genügen zunächst die letzten, sonst wächst die Spalte ohne Ende.
        columns = {state: [r for r in chosen if r['status'] == state] for state in massnahmen.BOARD}
        decided = {state: [r for r in chosen if r['status'] == state] for state in massnahmen.STATES if state not in massnahmen.BOARD}

        def lane(state, found):
            if state not in massnahmen.ACTIVE:
                found = massnahmen.ordered(found, 'geaendert')[:None if params.get('alle') == '1' else TASK_DONE]
            return [{k: v for k, v in r.items() if k not in massnahmen.LONG} for r in found]

        lanes = lambda part: [dict(status=state, total=len(found), rows=lane(state, found)) for state, found in part.items()]
        return dict(result, spalten=lanes(columns), entscheidungen=lanes(decided))
    size = int(params.get('anzahl', 30))
    if size not in funktionen.SIZES:
        raise ValueError('Unbekannter Filter')
    offset = max(0, int(params.get('page', 0)))*size
    return dict(result, rows=chosen[offset:offset+size])


TASK_DONE = 50  # So viele behobene Maßnahmen zeigt das Board, bis jemand alle verlangt.


def task_names(db):
    """Vor dem Entfernen von Konten: den jetzigen Namen festhalten. Danach kennt ihn niemand mehr."""
    names = person_names(db)
    for number, data in db.execute('SELECT id,data FROM tasks').fetchall():
        task = json.loads(data)
        if task.get('person') in names and task['verantwortlich'] != names[task['person']]:
            db.execute('UPDATE tasks SET data=? WHERE id=?', (json.dumps(dict(task, verantwortlich=names[task['person']]), ensure_ascii=False), number))


def task_links(params):
    """Zu jeder Verknüpfung die Maßnahmen, für alle Quellen in einer Antwort. Offene stehen vorn."""
    found = defaultdict(list)
    with database() as db:
        for r in task_rows(db):
            for b in r['bezug']:
                found[b['art']+' '+b['ref']].append(dict(id=r['id'], titel=r['titel'], status=r['status'], frist=r['frist'], verantwortlich=r['verantwortlich']))
    return dict(rows=found)


def task_note(db, number, user, kind, text):
    db.execute('INSERT INTO task_log(task,at,who,kind,text) VALUES(?,?,?,?,?)', (number, now(), user['name'] or user['mail'], kind, json.dumps(text, ensure_ascii=False)))


def task_known(db, number):
    row = db.execute('SELECT data,changed FROM tasks WHERE id=?', (number,)).fetchone() if type(number) is int else None
    if not row:
        raise ValueError('Diese Maßnahme ist nicht mehr vorhanden')
    return dict(massnahmen.EMPTY, **json.loads(row[0])), row[1]


def task_save(data, user):
    number, mark, twice, stamp = data.pop('id', None), data.pop('changed', None), data.pop('doppelt', False), now()+' '+secrets.token_hex(4)
    with database() as db:
        db.execute('BEGIN IMMEDIATE')
        if number is None:
            old, task = {}, massnahmen.check(data)
        else:
            old, known = task_known(db, number)
            if known != mark:
                raise konto.Denied('Diese Maßnahme wurde inzwischen geändert. Bitte neu öffnen', 409)
            task = massnahmen.changed(old, data)
        if task['person'] and task['person'] != old.get('person'):
            names = person_names(db)
            if task['person'] not in names:
                raise ValueError('Diese Person ist unbekannt')
            task['verantwortlich'] = names[task['person']]
        value = json.dumps(task, ensure_ascii=False)
        if number is None:
            if twice is not True:
                same = massnahmen.twins(task_rows(db), task)
                if same:
                    raise konto.Denied('Dazu gibt es schon eine offene Maßnahme', 409, vorhanden=[{k: t[k] for k in ('id', 'titel', 'status', 'verantwortlich', 'faellig', 'frist')} for t in same[:5]])
            if db.execute('SELECT count(*) FROM tasks').fetchone()[0] >= massnahmen.MOST:
                raise ValueError('Möglich sind höchstens {} Maßnahmen'.format(massnahmen.MOST))
            number = db.execute('INSERT INTO tasks(data,created,author,changed) VALUES(?,?,?,?)', (value, now(), user['name'] or user['mail'], stamp)).lastrowid
            task_note(db, number, user, 'angelegt', '')
        else:
            moved = massnahmen.differences(old, task)
            if moved:
                db.execute('UPDATE tasks SET data=?,changed=? WHERE id=?', (value, stamp, number))
                task_note(db, number, user, 'geaendert', moved)
            else:
                stamp = mark
    return dict(id=number, changed=stamp)


def task_comment(data, user):
    text = massnahmen.long(data.get('text'), 4000, 'Kommentar')
    if not text or set(data) != {'id', 'text'}:
        raise ValueError('Der Kommentar ist leer')
    with database() as db:
        task_known(db, data['id'])
        task_note(db, data['id'], user, 'kommentar', text)


def task_delete(data, user):
    with database() as db:
        task_known(db, data.get('id'))
        db.execute('DELETE FROM tasks WHERE id=?', (data['id'],))
        db.execute('DELETE FROM task_log WHERE task=?', (data['id'],))


# --- Persönliche Briefings und Berichte -----------------------------------

def report_facts(kind='', span='30'):
    """Alle Angaben für berichte.py. Sie enthalten Vertrauliches und gehen nie an einen Dienst außerhalb des eigenen Netzes."""
    data = overview({})
    with database() as db:
        profile, tasks, fresh, gap = load_profile(db)['data'], task_rows(db), fresh_sources(db), scan_gap(db)
    org = profile['organisation']
    # Ohne eigene Branche im Profil zählen die am höchsten gewichteten.
    branches = [org['branche']] if org['branche'] in profil.BRANCH_NAMES else [n for n, w in profile['branchen'].items() if w >= 100][:5]
    return dict(report=kind, organisation=org, mine=data['mine'], threat=data['threat'], risks=affects({})['rows'], tasks=tasks, updates=(data['briefing'] or {}).get('updates', []), news=[i for i in data['watch_changes']['items'] if i['state'] == 'new'], suppliers=own_list({})['rows'],
                dependencies=dependencies({}), branches=branches, radar=radar(dict(branche='|'.join(branches), tage=span)), course=course(dict(tage=span)), stale=['NVD' if s == 'modified' else s for s in SOURCES if s not in fresh]+([SCAN] if gap else []))


def personal_briefing(params):
    kind = params.get('art', 'morgen')
    if kind not in berichte.BRIEFINGS:
        raise ValueError('Dieses Briefing ist unbekannt')
    title, sections = berichte.BRIEFINGS[kind]
    facts = cached('facts7' if kind == 'woche' else 'facts30', report_facts, '', '7' if kind == 'woche' else '30')
    with database() as db:
        facts = dict(facts, tasks=task_rows(db))  # Maßnahmen ändern sich zwischen zwei Abrufen.
    return dict(kind=kind, title=title, created=now(), kinds=[[k, v[0]] for k, v in berichte.BRIEFINGS.items()], sections=berichte.compose(sections, facts, kind == 'technik'),
                reports=[[k, v[0], list(v[1])] for k, v in berichte.REPORTS.items()], parts=list(berichte.SECTIONS.items()))


def report_of(params):
    kind = params.get('art', 'leitung')
    span = params.get('tage', '30')
    if span not in map(str, archiv.SPANS):
        raise ValueError('Unbekannter Filter')
    chosen = berichte.choose(kind, params.get('teile', '').split(',') if params.get('teile') else [])
    facts = report_facts(kind, span)
    return berichte.REPORTS[kind][0], facts['organisation']['name'], berichte.compose(chosen, facts)


def report_file(params):
    title, name, sections = report_of(params)
    return pdf.report(title, name, sections, now(), params.get('lang') == 'en')


def report_json(params):
    title, name, sections = report_of(params)
    return json.dumps(dict(source='lagebild', title=title, organisation=name, created=now(), sections=sections), ensure_ascii=False, indent=1).encode()


TABLES = {'massnahmen', 'risiken', 'verlauf', 'lieferanten'}


def table_file(params):
    """Tabellen für Excel. Zellen, die Excel ausführen würde, sind entschärft."""
    kind = params.get('art')
    if kind not in TABLES:
        raise ValueError('Diese Tabelle ist unbekannt')
    day = berichte.day
    if kind == 'massnahmen':
        with database() as db:
            rows = task_rows(db)
        head = ['Nummer', 'Titel', 'Status', 'Priorität', 'Verantwortlich', 'Fälligkeit', 'Wiedervorlage', 'Begründung', 'Verknüpfungen', 'Angelegt']
        body = [[r['id'], r['titel'], massnahmen.STATES[r['status']], massnahmen.PRIORITIES[r['prioritaet']], r['verantwortlich'], day(r['faellig']), day(r['wiedervorlage']), r['begruendung'], '; '.join(b['titel'] for b in r['bezug']), day(r['created'])] for r in rows]
    elif kind == 'risiken':
        head = ['Risiko', 'Relevanz', 'Dringlichkeit', 'Begründung', 'Maßnahme', 'Eigene Systeme', 'Lieferanten', 'Schwachstellen', 'Quelle', 'Stand']
        body = [[r['title'], r['score'], r['urgency'], '; '.join(r['reasons']), r['advice'], r['hosts'], ', '.join(r['suppliers']), ', '.join(r['cves']), r['sources'][0]['url'] if r['sources'] else '', day(r['day'])] for r in load_affects(None)]
    elif kind == 'verlauf':
        head = ['Tag', 'Eigene Stufe', 'Weltweite Stufe', 'Eigene Risiken', 'Fassung der Formel', 'Profil']
        body = [[day(d['day']), d['own'], d['world'], d['risks'], d['formula'], d['profile']] for d in course(dict(tage='365'))['course']]
    else:
        head = ['Lieferant', 'Abhängigkeit', 'Gründe', 'Offene Angaben', 'Offene Fälle', 'Ersatz', 'Konzern']
        body = [[r['name'], r['score'], '; '.join(r['reasons']), '; '.join(r['gaps']), r['open'], r['instead'], r['parent']] for r in dependencies({}, None)['rows']]
    return eigene.sheet(head, body)


# --- Dashboards -----------------------------------------------------------
# Jede Person sieht und ändert nur die eigenen. Regeln und Vorlagen stehen in tafeln.py.

def board_prefs(db, owner):
    row = db.execute('SELECT data FROM dashboard_prefs WHERE owner=?', (owner,)).fetchone()
    return dict(dict(start=None, wechsel=[], takt=60), **json.loads(row[0] if row else '{}'))


def board_list(params, user):
    with database() as db:
        rows = [dict(id=r[0], name=r[1], data=json.loads(r[2]), changed=r[3]) for r in db.execute('SELECT id,name,data,changed FROM dashboards WHERE owner=? ORDER BY id', (user['owner'],))]
        prefs = board_prefs(db, user['owner'])
    known = {r['id'] for r in rows}
    return dict(rows=rows, start=prefs['start'] if prefs['start'] in known else None, wechsel=[n for n in prefs['wechsel'] if n in known], takt=prefs['takt'], templates=tafeln.templates(), wahl=tafeln.CHOICES, namen={k: v[0] for k, v in berichte.BRIEFINGS.items()})


def board_own(db, user, number):
    """Fremde und gelöschte Dashboards sind nicht zu unterscheiden."""
    row = db.execute('SELECT changed FROM dashboards WHERE id=? AND owner=?', (number, user['owner'])).fetchone() if type(number) is int else None
    if not row:
        raise ValueError('Dieses Dashboard ist nicht mehr vorhanden')
    return row[0]


def board_save(data, user):
    """Anlegen, ändern, umbenennen und einlesen. changed verhindert, dass ein zweites Fenster neuere Änderungen überschreibt."""
    if set(data)-{'id', 'name', 'data', 'changed'}:
        raise ValueError('Ungültige Anfrage')
    name, board, number = tafeln.check_name(data.get('name')), tafeln.check(data.get('data')), data.get('id')
    mark = now()+' '+secrets.token_hex(4)
    with database() as db:
        db.execute('BEGIN IMMEDIATE')
        value = json.dumps(board, ensure_ascii=False)
        if number is not None:
            if board_own(db, user, number) != data.get('changed'):
                raise konto.Denied('Dieses Dashboard wurde inzwischen in einem anderen Fenster geändert', 409)
            db.execute('UPDATE dashboards SET name=?,data=?,changed=? WHERE id=?', (name, value, mark, number))
        else:
            if db.execute('SELECT count(*) FROM dashboards WHERE owner=?', (user['owner'],)).fetchone()[0] >= tafeln.MOST:
                raise ValueError('Möglich sind höchstens {} Dashboards'.format(tafeln.MOST))
            number = db.execute('INSERT INTO dashboards(owner,name,data,created,changed) VALUES(?,?,?,?,?)', (user['owner'], name, value, now(), mark)).lastrowid
    return dict(id=number, name=name, data=board, changed=mark)


def board_delete(data, user):
    with database() as db:
        db.execute('BEGIN IMMEDIATE')
        board_own(db, user, data.get('id'))
        db.execute('DELETE FROM dashboards WHERE id=?', (data['id'],))


def board_choose(data, user):
    """Standarddashboard und automatischer Wechsel im Vollbild."""
    start, order, pace = data.get('start'), data.get('wechsel'), data.get('takt')
    if set(data)-{'start', 'wechsel', 'takt'} or not isinstance(order, list) or len(order) > tafeln.MOST or type(pace) is not int or pace not in tafeln.INTERVALS:
        raise ValueError('Ungültige Anfrage')
    with database() as db:
        db.execute('BEGIN IMMEDIATE')
        for number in [*order, *([] if start is None else [start])]:
            board_own(db, user, number)
        db.execute('INSERT OR REPLACE INTO dashboard_prefs VALUES(?,?)', (user['owner'], json.dumps(dict(start=start, wechsel=list(dict.fromkeys(order)), takt=pace))))


# --- Persönliche Einstellungen --------------------------------------------
# Welche Funktionen jemand sieht, die Reihenfolge im Menü und das Aussehen. Regeln und Register stehen in funktionen.py und funktionen.json.

def abilities(user):
    """Was es in dieser Installation gibt und was die Person darf. Danach richtet sich, welche Funktionen überhaupt zur Wahl stehen."""
    ai = ai_state()
    return dict(tenable=scan_state()['active'], ki=ai['active'], ki_persoenlich=ai['active'] and ai['personal'] and ai['local'], verwalter=user['role'] == ADMIN)


def preference_row(db, user):
    row = db.execute('SELECT data,changed FROM preferences WHERE owner=?', (user['owner'],)).fetchone()
    try:
        return (funktionen.clean(json.loads(row[0])), row[1]) if row else (funktionen.blank(), '')
    except ValueError:
        print('Persönliche Einstellungen sind beschädigt, es gelten die Vorgaben', flush=True)
        return funktionen.clean({}), row[1]


def preferences(params, user):
    with database() as db:
        settings, changed = preference_row(db, user)
    full = funktionen.full(settings)
    if 'thema' not in settings['aussehen'] and brand()['farben']:
        full['aussehen']['thema'] = 'eigen'
    return dict(data=full, aussehen=settings['aussehen'], stand=changed, verfuegbar=abilities(user), person=dict(id=person_key(user['owner']), name=user['name'], mail=user['mail'], admin=user['role'] == ADMIN, lokal=user['local'], app=bool(APP_KEY)))


def preference_change(rule):
    """Lesen, prüfen und schreiben in einem Zug, immer nur beim angemeldeten Konto."""
    def run(data, user):
        facts = abilities(user)
        with database() as db:
            db.execute('BEGIN IMMEDIATE')
            settings, _ = preference_row(db, user)
            try:
                settings = rule(settings, data, facts)
            except PermissionError as exc:
                raise konto.Denied(str(exc), 403) from None
            db.execute('INSERT OR REPLACE INTO preferences VALUES(?,?,?)', (user['owner'], json.dumps(settings, ensure_ascii=False), now()+' '+secrets.token_hex(4)))
        return preferences({}, user)
    return run


# --- Personalisierung -----------------------------------------------------
# Name, Begrüßung, Logo und Farben dieses Servers, für alle gleich. Regeln stehen in marke.py. Die macOS-App gehört einer Person und hat das nicht.

def brand():
    return dict(marke.DEFAULTS) if APP_KEY else ki.load(DB, marke.NAME, marke.DEFAULTS)


def branded(name):
    """Eine Seite mit Name, Logo und Farben dieses Servers. Der Name steht in den Vorlagen als „DarkPulse“."""
    page, known = (ROOT/name).read_text(encoding='utf-8'), marke.shown(brand())
    if known['name']:
        page = page.replace('DarkPulse', html.escape(known['name']))
    page = page.replace('<!--begruessung-->', '<p class="greeting" translate="no">'+html.escape(known['text'])+'</p>' if known['text'] else '', 1)
    return page.replace('<html lang="de" data-theme="graphite">', '<html lang="de" data-theme="graphite" data-marke="{}">'.format(html.escape(json.dumps(known))), 1)


def brand_save(data, user):
    if APP_KEY:
        raise ValueError('In der macOS-App gibt es keine Personalisierung')
    with database() as db:
        acting_admin(db, user)
        row = db.execute('SELECT value FROM settings WHERE name=?', (marke.NAME,)).fetchone()
        new, logo = marke.update(dict(marke.DEFAULTS, **json.loads(row[0])) if row else dict(marke.DEFAULTS), data)
        db.execute('INSERT OR REPLACE INTO settings VALUES(?,?)', (marke.NAME, json.dumps(new, ensure_ascii=False)))
        if logo:
            db.execute('INSERT OR REPLACE INTO settings VALUES(?,?)', (marke.LOGO, base64.b64encode(logo[1]).decode()))
    return marke.shown(new)


def start_page(user):
    """Die Seite samt Einstellungen der Person. So stimmen Farben und Menü vom ersten Bild an."""
    start = preferences({}, user)
    page = branded('index.html')
    page = page.replace('<html lang="de" data-theme="graphite"', '<html lang="de" data-theme="graphite" data-person="{}" data-aussehen="{}"'.format(start['person']['id'], html.escape(json.dumps(start['aussehen']))), 1)
    # Reine Daten, kein Programm. „<“ kann den Block nicht vorzeitig beenden.
    return page.replace('<script type="application/json" id="start"></script>', '<script type="application/json" id="start">'+json.dumps(dict(start, register=funktionen.REGISTER)).replace('<', '\\u003c')+'</script>', 1).encode()


def board_orphans(db):
    """Wer keinen Zugang mehr hat, hinterlässt auch keine Dashboards, Einstellungen und Zugänge für KI-Programme."""
    for table in ('dashboards', 'dashboard_prefs', 'preferences', 'tokens'):
        db.execute(f'DELETE FROM {table} WHERE owner<>? AND owner NOT IN (SELECT oid FROM people WHERE oid IS NOT NULL)', (LOCAL,))


# --- Zugang ---------------------------------------------------------------

# Ohne Anmeldung ist nichts zu sehen. Es gibt genau ein lokales Admin-Konto mit Passwort, angelegt beim ersten Öffnen. Weitere Personen
# kommen über Microsoft Entra ID: Mitglieder lesen, pflegen die Watchlist und stoßen Abrufe an, Verwalter dürfen dasselbe wie der Admin.
ADMIN, MEMBER = 'verwalter', 'mitglied'
SESSION, LOGIN_TIME, DEVICE = 12*60, 10, 180*24*60  # Minuten
# Offene Einrichtungen und schon benutzte Vorgänge. Der Schlüssel gilt bis zum Neustart und verlässt das Programm nicht.
setups, used, running, login_lock, KEY = {}, {}, set(), threading.Lock(), secrets.token_bytes(32)
exchange = threading.BoundedSemaphore(20)
# Die macOS-App gehört einer Person und hat keine Anmeldung. Ihr Fenster weist sich mit einem Beleg aus, den nur die App erzeugen kann.
# So bleibt die Seite für andere Benutzer und Programme auf demselben Rechner zu. Den Schlüssel setzt macos/start.py, bei jedem Start ist er neu.
APP_KEY, APP_TICKET, APP_SESSION, app_used = '', 60, 400*24*60, {}  # Sekunden, Minuten
LOCAL = 'lokal'  # Steht bei Sitzungen des Admin-Kontos an der Stelle der Objekt-ID.
# Fehlversuche je Herkunft. Sonst könnte jemand mit dauernden Versuchen den Admin aussperren: Der eigene Rechner, der öffentliche Name
# und jeder Browser, der schon einmal angemeldet war, zählen getrennt.
brakes = {}


def brake_of(origin):
    with login_lock:
        while len(brakes) >= 200:
            del brakes[next(iter(brakes))]
        return brakes.setdefault(origin, konto.Brake())


def device_mark(token, password_hash):
    """Kennzeichen eines bekannten Browsers. Es ersetzt kein Passwort und verfällt mit einem neuen."""
    return token+'.'+hmac.new(password_hash.encode(), token.encode(), hashlib.sha256).hexdigest()


def known_device(value):
    with database() as db:
        known = account(db)
    token = value.partition('.')[0]
    return token if known and token and hmac.compare_digest(value.encode(), device_mark(token, known['hash']).encode()) else ''
setup_code = '-'.join(''.join(secrets.choice('ABCDEFGHJKLMNPQRSTUVWXYZ23456789') for _ in range(4)) for _ in range(3))


def account(db):
    row = db.execute('SELECT name,hash FROM account').fetchone()
    return dict(name=row[0], hash=row[1]) if row else None


def code_needed():
    """Wer die Seite zuerst öffnet, legt das Admin-Konto an. Erreichen sie auch andere Rechner, gehört ein Code aus dem Protokoll dazu."""
    alone = os.environ.get('LAGEBILD_NUR_LOKAL') == '1' or os.environ.get('LAGEBILD_HOST','127.0.0.1') in ('127.0.0.1','localhost','::1')
    return not alone or bool(public_site()) or microsoft_on()


def open_session(db, address, oid, minutes=SESSION):
    token = secrets.token_urlsafe(32)
    db.execute('DELETE FROM sessions WHERE expires<?', (now(),))
    db.execute('INSERT INTO sessions VALUES(?,?,?,?,?)', (hashed(token), address, oid, now(), now(minutes)))
    return token


def save_account(db, name, password_hash):
    db.execute('INSERT OR REPLACE INTO account VALUES(1,?,?,?)', (name, password_hash, now()))
    db.execute('DELETE FROM sessions WHERE oid=?', (LOCAL,))
    db.execute('DELETE FROM tokens WHERE owner=?', (LOCAL,))  # Ein neues Passwort sperrt alles aus, was mit dem alten entstand.


def field(data, name):
    value = data.get(name)
    return value if isinstance(value, str) and len(value) <= 1000 else ''


def microsoft_on():
    return not APP_KEY and entra.load(DB)['enabled']


def app_prepare():
    """Beim Start der App: Das Konto gibt es nur noch für Namen und Zuordnung. Zugänge vom letzten Mal enden, das Passwort eines früheren Kontos bleibt liegen."""
    with database() as db:
        db.execute('DELETE FROM sessions')
        known = account(db)
    if not known:
        try:
            import pwd
            name = konto.check_name(pwd.getpwuid(os.getuid()).pw_gecos.split(',')[0])
        except (ImportError, KeyError, ValueError):
            name = 'admin'
        fresh = konto.digest(secrets.token_urlsafe(32))
        with database() as db:
            save_account(db, name, fresh)


def app_login(params):
    """Zeit und Zufallswert, unterschrieben mit dem Schlüssel der App. Jeder Beleg gilt eine Minute und nur einmal."""
    moment, salt, proof = (params.get(k, '') for k in ('zeit', 'zufall', 'beleg'))
    wanted = hmac.new(APP_KEY.encode(), (moment+'.'+salt).encode(), hashlib.sha256).hexdigest()
    with login_lock:
        for key in [k for k, end in app_used.items() if end < time.time()]:
            del app_used[key]
        if not hmac.compare_digest(wanted.encode(), proof.encode()) or not moment.isdecimal() or abs(time.time()-int(moment)) > APP_TICKET or salt in app_used:
            raise konto.Denied('Dieser Zugang gilt nicht mehr. Bitte in der App „Ablage → Im Browser öffnen“ wählen', 403)
        app_used[salt] = int(moment)+APP_TICKET
    with database() as db:
        return open_session(db, '', LOCAL, APP_SESSION)


def account_create(data, brake):
    with database() as db:
        if account(db):
            raise konto.Denied('Das Admin-Konto gibt es schon. Bitte die Seite neu laden und anmelden', 409)
    # Der Code hat fast 60 Bit und braucht deshalb keine Bremse.
    if code_needed() and not hmac.compare_digest(re.sub('[^A-Z0-9]','',field(data,'code').upper()).encode(), setup_code.replace('-','').encode()):
        raise konto.Denied('Der Einrichtungscode stimmt nicht')
    name = konto.check_name(data.get('name'))
    fresh = konto.digest(konto.check_password(data.get('password'), name))
    with database() as db:
        db.execute('BEGIN IMMEDIATE')
        if account(db):
            raise konto.Denied('Das Admin-Konto gibt es schon. Bitte die Seite neu laden und anmelden', 409)
        save_account(db, name, fresh)
        return open_session(db, '', LOCAL)


def account_login(data, brake):
    with database() as db:
        known = account(db)
    if not known:
        raise konto.Denied('Es gibt noch kein Admin-Konto. Bitte die Seite neu laden', 409)
    # Das Passwort wird auch bei falschem Namen geprüft. Sonst verriete die Antwortzeit, ob der Name stimmt.
    if not brake.run(lambda: konto.matches(field(data,'password'), known['hash']) & (' '.join(field(data,'name').split()).casefold() == known['name'].casefold())):
        raise konto.Denied('Name oder Passwort ist falsch')
    with database() as db:
        db.execute('BEGIN IMMEDIATE')
        if account(db) != known:
            raise konto.Denied('Das Passwort wurde gerade geändert. Bitte noch einmal anmelden')
        return open_session(db, '', LOCAL)


def account_change(data, brake, user):
    """Neues Passwort. Alle anderen Sitzungen des Admin-Kontos enden."""
    if not user['local']:
        raise ValueError('Dieses Passwort ändert nur, wer mit dem Admin-Konto angemeldet ist')
    with database() as db:
        known = account(db)
    if not brake.run(lambda: konto.matches(field(data,'old'), known['hash'])):
        raise konto.Denied('Das bisherige Passwort ist falsch', 400)
    fresh = konto.digest(konto.check_password(data.get('password'), known['name']))
    with database() as db:
        db.execute('BEGIN IMMEDIATE')
        if account(db) != known:
            raise ValueError('Das Passwort wurde gerade an anderer Stelle geändert')
        save_account(db, known['name'], fresh)
        return open_session(db, '', LOCAL)


def account_reset():
    """Aufruf „python app.py passwort“ auf dem Rechner selbst, falls das Passwort verloren ging."""
    try:
        init()
    except datenbank.StoreError as exc:
        sys.exit(str(exc))
    with database() as db:
        known = account(db)
    try:
        name = konto.check_name(known['name'] if known else input('Name des Admin-Kontos: '))
        password = konto.check_password(getpass.getpass('Neues Passwort für {}: '.format(name)), name)
        if getpass.getpass('Noch einmal: ') != password:
            raise ValueError('Die beiden Eingaben sind verschieden')
    except ValueError as exc:
        sys.exit(str(exc))
    with database() as db:
        save_account(db, name, konto.digest(password))
    print('Gespeichert. Alle bisherigen Sitzungen dieses Kontos sind beendet.')


def backup(args):
    """Aufruf „python app.py sicherung ZIEL“, auch während Lagebild läuft."""
    if len(args) != 1:
        sys.exit('Aufruf: python app.py sicherung ZIEL')
    target = Path(args[0]).absolute()
    try:
        datenbank.backup(DB, target)
    except datenbank.StoreError as exc:
        sys.exit(str(exc))
    print('Gesichert und geprüft: {}\nOhne den Schlüssel {} ist die Sicherung nicht lesbar. Er ist nicht enthalten, bitte getrennt sichern.'.format(target, datenbank.KEY))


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
        settings = setup['settings'] if setup else entra.load(DB)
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
        with database() as db:
            db.execute('BEGIN IMMEDIATE')
            db.row_factory = sqlite3.Row
            if not setup and entra.load(DB) != settings:
                raise entra.LoginError('Die Einstellungen der Anmeldung haben sich inzwischen geändert. Bitte noch einmal anmelden')
            address = setup_finish(db, setup, person) if setup else admit(db, person)
            token = open_session(db, address, person['oid']) if address else ''
        if setup:
            # Erst wenn die Person sicher gespeichert ist. Umgekehrt wäre bei einem Fehler die Anmeldung an und niemand käme hinein.
            entra.save(DB, settings)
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
    old = entra.load(DB)
    settings = entra.update(old, data)
    address = user['mail'] or entra.mail(data.get('mail'))
    if not address:
        raise ValueError('Bitte deine Mailadresse eintragen, mit der du dich bei Microsoft anmeldest')
    with database() as db:
        proof = account(db)
    return login_begin(host, settings, True, dict(mail=address, before=old, account=proof if user['local'] else None))


def setup_finish(db, setup, person):
    if entra.load(DB) != setup['before']:
        raise entra.LoginError('Die Anmeldung wurde inzwischen anders eingerichtet')
    bound = db.execute('SELECT oid,role FROM people WHERE mail=?', (setup['mail'],)).fetchone()
    tenant = setup['settings']['tenant']
    if setup['account'] and account(db) != setup['account']:
        raise entra.LoginError('Das Admin-Konto wurde inzwischen geändert')
    if not setup['account']:
        # Hat eine Person mit Microsoft-Konto die Änderung begonnen, muss dieselbe sie abschließen.
        if not bound or bound['oid'] != person['oid'] or bound['role'] != ADMIN:
            raise entra.LoginError('Bitte melde dich mit deinem eigenen Verwalterkonto an')
    elif setup['mail'] not in person['mails']:
        raise entra.LoginError('Du hast dich mit {} angemeldet, eingetragen war {}'.format(', '.join(person['mails']) or 'einem Konto ohne Mailadresse', setup['mail']))
    else:
        # Einladungen gelten nur für den Mandanten, in dem sie ausgesprochen wurden.
        if get_meta(db, 'people_tenant') != tenant:
            task_names(db)
            db.execute('DELETE FROM people')
        db.execute('DELETE FROM people WHERE oid=? OR mail=?', (person['oid'], setup['mail']))
        db.execute('INSERT INTO people VALUES(?,?,?,?,?,?,?,?,?)', (setup['mail'], ADMIN, 'aktiv', person['oid'], person['name'], person['guest'], now(), setup['mail'], now()))
        db.execute('DELETE FROM sessions WHERE oid<>?', (LOCAL,))
        board_orphans(db)
    set_meta(db, 'people_tenant', tenant)
    return setup['mail']


def acting_admin(db, user):
    """Innerhalb der Transaktion geprüft: Wer gerade entfernt oder herabgestuft wurde, ändert nichts mehr."""
    db.execute('BEGIN IMMEDIATE')
    if not user or not (account(db) if user['local'] else db.execute("SELECT 1 FROM people WHERE mail=? AND role=? AND state='aktiv'", (user['mail'], ADMIN)).fetchone()):
        raise ValueError('Das dürfen nur Verwalter')


def login_off(data, user):
    with database() as db:
        acting_admin(db, user)
        db.execute('DELETE FROM sessions WHERE oid<>?', (LOCAL,))
    entra.save(DB, dict(entra.DEFAULTS))


def session_user(token, microsoft):
    """Die Person zur Sitzung. Konten von Microsoft gelten nur, solange diese Anmeldung eingeschaltet ist."""
    if not token:
        return None
    with database() as db:
        row = db.execute("SELECT '',name,? FROM sessions,account WHERE sessions.hash=? AND expires>? AND oid=?", (ADMIN, hashed(token), now(), LOCAL)).fetchone()
        if row or not microsoft:
            return dict(zip(('mail','name','role'), row), local=True, owner=LOCAL) if row else None
        row = db.execute("SELECT people.mail,name,role,oid FROM sessions JOIN people USING(mail,oid) WHERE hash=? AND expires>? AND state='aktiv'", (hashed(token), now())).fetchone()
    return dict(zip(('mail','name','role','owner'), row), local=False) if row else None


def people_list(params):
    with database() as db:
        db.row_factory = sqlite3.Row
        return dict(people=rows_of(db, 'SELECT mail,role,state,name,guest,invited,invited_by,seen FROM people ORDER BY state<>\'wartet\',mail'))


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
            db.execute("INSERT INTO people VALUES(?,?,'eingeladen',NULL,'',0,?,?,NULL)", (address, data['role'], now(), user['mail'] or user['name']))
            return
        if not known:
            raise ValueError('Diese Person steht nicht mehr in der Liste')
        if action == 'delete':
            task_names(db)
            db.execute('DELETE FROM sessions WHERE mail=?', (address,))
            db.execute('DELETE FROM people WHERE mail=?', (address,))
            board_orphans(db)
        elif action == 'role' and data.get('role') in (ADMIN, MEMBER):
            db.execute('UPDATE people SET role=? WHERE mail=?', (data['role'], address))
        elif action == 'confirm' and known[0] == 'wartet':
            db.execute("UPDATE people SET state='aktiv' WHERE mail=?", (address,))
        else:
            raise ValueError('Ungültige Anfrage')


# --- Zugang für KI-Programme (MCP) ----------------------------------------
# Nachrichten und Beschreibungen stehen in mcp_server.py. Hier entstehen die Antworten.
#
# Jede Zeile nennt ihre Felder ausdrücklich. Viele Abfragen der Oberfläche tragen Eigenes an öffentlichen Meldungen,
# etwa Treffer der Watchlist, betroffene Systeme oder wichtige Namen. Ein neues Feld dort darf hier nie von selbst hinausgehen.

MCP_BODY, MCP_RATE, MCP_TOKENS, MCP_DAYS = 64_000, 120, 20, (30, 90, 365)
MCP_SEEN = 7  # Tage. So lange nach der letzten Anmeldung mit Microsoft gilt ein Zugang. Ob ein Konto in Entra gesperrt ist, zeigt erst die nächste Anmeldung.
mcp_calls, mcp_lock = defaultdict(list), threading.Lock()


def mcp_settings():
    """Beides ist aus, bis ein Verwalter es einschaltet. Denn was ein KI-Programm liest, geht meist an dessen Anbieter."""
    return dict(dict(an=False, eigene=False), **json.loads(datenbank.setting(DB, 'mcp') or '{}'))


def mcp_setup(data, user):
    if not data or set(data)-{'an', 'eigene'} or any(type(v) is not bool for v in data.values()):
        raise ValueError('Ungültige Anfrage')
    with database() as db:
        acting_admin(db, user)
        # Nur der geänderte Schalter kommt an. Sonst schaltete eine veraltete Seite den anderen zurück.
        row = db.execute("SELECT value FROM settings WHERE name='mcp'").fetchone()
        db.execute('INSERT OR REPLACE INTO settings VALUES(?,?)', ('mcp', json.dumps(dict(json.loads(row[0]) if row else {}, **data))))


def mcp_allowed(number):
    """Höchstens so viele Anfragen je Zugang und Minute. Ein Programm in einer Schleife soll die Oberfläche nicht bremsen."""
    with mcp_lock:
        recent = mcp_calls[number] = [t for t in mcp_calls[number] if t > time.monotonic()-60]
        if len(recent) >= MCP_RATE:
            return False
        recent.append(time.monotonic())
        return True


def token_user(key):
    """Zugang und Person zu einem Schlüssel. person=None heißt: Der Schlüssel stimmt, aber die letzte Anmeldung ist zu lange her."""
    if not re.fullmatch(r'dp_[A-Za-z0-9_-]{43}', key):
        return None
    with database() as db:
        row = db.execute('SELECT id,owner,own,used FROM tokens WHERE hash=? AND expires>?', (hashed(key), now())).fetchone()
    if not row:
        return None
    microsoft = row[1] != LOCAL and microsoft_on()
    with database() as db:
        if row[1] == LOCAL:
            person = db.execute("SELECT '',name,? FROM account", (ADMIN,)).fetchone()
        else:
            person = db.execute("SELECT mail,name,role,seen FROM people WHERE oid=? AND state='aktiv'", (row[1],)).fetchone() if microsoft else None
        if not person:
            return None
        if row[1] != LOCAL and (person[3] or '') < now(-MCP_SEEN*24*60):
            return dict(id=row[0], user=None)
        if not row[3] or row[3] < now(-5):  # Nicht bei jeder Anfrage schreiben
            db.execute('UPDATE tokens SET used=? WHERE id=?', (now(), row[0]))
    return dict(id=row[0], own=bool(row[2]), user=dict(zip(('mail', 'name', 'role'), person), local=row[1] == LOCAL, owner=row[1]))


def token_list(params, user):
    """Eigene Zugänge, für Verwalter alle. Der Schlüssel selbst ist nirgends gespeichert."""
    admin = user['role'] == ADMIN
    with database() as db:
        names = person_names(db)
        rows = [dict(id=r[0], person=names.get(person_key(r[1]), ''), mine=r[1] == user['owner'], name=r[2], own=bool(r[3]), created=r[4], expires=r[5], used=r[6], expired=r[5] <= now())
                for r in db.execute('SELECT id,owner,name,own,created,expires,used FROM tokens ORDER BY id DESC') if admin or r[1] == user['owner']]
    return dict(rows=rows, **mcp_settings())


def token_create(data, user):
    """Ein neuer Zugang. Den Schlüssel gibt es nur in dieser einen Antwort."""
    name = ' '.join(field(data, 'name').split())
    if not 1 <= len(name) <= 60 or not name.isprintable():
        raise ValueError('Bitte einen Namen mit höchstens 60 Zeichen eintragen')
    if type(data.get('tage')) is not int or data['tage'] not in MCP_DAYS or type(data.get('eigene')) is not bool:
        raise ValueError('Ungültige Anfrage')
    settings = mcp_settings()
    if not settings['an']:
        raise ValueError('Der Zugang für KI-Programme ist ausgeschaltet')
    if data['eigene'] and not settings['eigene']:
        raise ValueError('Eigene Daten hat ein Verwalter nicht freigegeben')
    key = 'dp_'+secrets.token_urlsafe(32)
    with database() as db:
        db.execute('BEGIN IMMEDIATE')
        # Ein neues Passwort oder das Entfernen der Person beendet die Sitzung. Danach darf kein Zugang mehr entstehen.
        if not db.execute('SELECT 1 FROM sessions WHERE hash=? AND expires>?', (user.get('session'), now())).fetchone():
            raise konto.Denied('Bitte anmelden', 401)
        if db.execute('SELECT count(*) FROM tokens WHERE owner=?', (user['owner'],)).fetchone()[0] >= MCP_TOKENS:
            raise ValueError('Möglich sind höchstens {} Zugänge je Person'.format(MCP_TOKENS))
        db.execute('INSERT INTO tokens(hash,owner,name,own,created,expires) VALUES(?,?,?,?,?,?)', (hashed(key), user['owner'], name, data['eigene'], now(), now(data['tage']*24*60)))
    return dict(key=key)


def token_delete(data, user):
    if type(data.get('id')) is not int:
        raise ValueError('Ungültige Anfrage')
    with database() as db:
        if user['role'] == ADMIN:
            db.execute('DELETE FROM tokens WHERE id=?', (data['id'],))
        else:
            db.execute('DELETE FROM tokens WHERE id=? AND owner=?', (data['id'], user['owner']))


def pick(row, *names):
    return {name: row.get(name) for name in names}


def brief(value, most=500):
    return sources.text(value, most)


def paged(found, page, size=30, **more):
    total = found['total']
    return dict(total=total, page=page, pages=max(1, -(-total//size)), **more)


PATCHES = {1: 'update', 2: 'workaround', 3: 'advisory only'}


EXPLOITED = ('exploited', 'zeroday')  # Belege außerhalb des KEV-Katalogs, etwa vom Hersteller


def mcp_cve(r, proven=()):
    return dict(id=r['id'], title=r.get('name') or r['title'] or '', description=brief(r['description'] or r['summary'], 350), product=r['product'] or '', published=(r['pub'] or '')[:10], cvss=r['score'], epss=r['epss'],
                exploited=bool(r['added']) or r['id'] in proven, in_cisa_kev_since=r['added'], ransomware=bool(r['ransom']), patch=PATCHES.get(r.get('patch'), 'none documented'), url='https://nvd.nist.gov/vuln/detail/'+r['id'])


def mcp_incident(i):
    return dict(pick(i, 'victim', 'day', 'status', 'groups', 'sector', 'country'), reports=[pick(r, 'title', 'url', 'source', 'day') for r in i['reports'][:4]], claimed_on=[pick(s, 'name', 'url') for s in i['sources'][:3]])


def mcp_overview(args, user):
    data = cached('overview', build_overview)
    threat, counted = data['threat'], lambda found: dict(vulnerabilities=found['counts'][0], in_cisa_kev=found['counts'][1], critical=found['counts'][2], news=found['counts'][4], advisories=found['advisory_count'])
    return dict(period=dict(start=data['start'], end=data['end']), world_threat=dict(pick(threat, 'level', 'score', 'reason', 'coverage'), scale='0-100', factors=[pick(f, 'name', 'value', 'score', 'weight') for f in threat['factors']]),
                last_7_days=counted(query(dict(days='7'))), last_30_days=counted(query({})),
                top_incidents=[dict(title=r['de']['title'], title_en=r['en']['title'], day=r['day'], importance=r['score'], area=r['area'], effect=r['effect'], reports=[pick(a, 'title', 'url', 'source', 'day') for a in r['reports'][:3]]) for r in data['top']],
                zero_days=[dict(pick(z, 'id', 'title'), url='https://nvd.nist.gov/vuln/detail/'+z['id']) for z in data['zero_days'][:10]],
                sources=[dict(name='NVD' if f['source'] == 'modified' else f['source'], last_success=f['ok'], failing=bool(f['error'])) for f in data['fetches']])


SEARCH_KINDS = {'cve': 'cve', 'advisory': 'warnung', 'news': 'meldung', 'incident': 'vorfall', 'breach': 'panne', 'vendor': 'hersteller', 'contract': 'vergabe'}


def mcp_search(args, user):
    """Nur Öffentliches. Eigene Lieferanten und Systeme stehen in derselben Suche der Oberfläche und bleiben hier außen vor."""
    if not set(suche.stamps(index_file())) >= set(suche.PARTS):
        raise mcp_server.Refused('The search index is still being built. Try again in a minute')
    kind, names = SEARCH_KINDS.get(args.get('kind')), {v: k for k, v in SEARCH_KINDS.items()}
    found = suche.search(index_file(), args['query'], kind or '', (args['page']-1)*suche.PAGE)
    counts = {names[k]: n for k, n in found['counts'].items() if k in names}
    groups = [dict(kind=names[g['kind']], total=g['total'], hits=[dict(ref=r['ref'], title=''.join(r['title']), excerpt=''.join(r['text']), day=r['day'], **{k: r['data'][k] for k in ('url', 'source', 'status') if r['data'].get(k)},
                                                                                 **(dict(cvss=r['data'].get('score'), in_cisa_kev=bool(r['data'].get('kev')), url='https://nvd.nist.gov/vuln/detail/'+r['ref']) if g['kind'] == 'cve' else {})) for r in g['rows']])
              for g in found['groups'] if g['kind'] in names]
    if kind:
        return paged(dict(total=counts.get(args['kind'], 0)), args['page'], suche.PAGE, results=groups, ignored_words=found['ignored'])
    return dict(total_all_kinds=sum(counts.values()), counts=counts, results=groups, ignored_words=found['ignored'])


def mcp_list(kind, args, *extra, **more):
    return query(dict({k: args[k] for k in extra if k in args}, filter=kind, days=str(args['days']), page=str(args['page']-1), q=args.get('query', ''), **more))


def mcp_vulnerabilities(args, user):
    found = mcp_list(dict(all='all', exploited='kev', critical='critical', ransomware='ransom')[args['filter']], args, 'patch', sort=dict(newest='', cvss='score', epss='epss')[args['sort']])
    ids = [r['id'] for r in found['rows']]
    with database() as db:
        proven = {r[0] for r in db.execute('SELECT DISTINCT cve FROM flags WHERE kind IN ({}) AND cve IN ({})'.format(in_list(EXPLOITED), ','.join('?'*len(ids))), ids)}
    return paged(found, args['page'], vulnerabilities=[mcp_cve(r, proven) for r in found['rows']])


def mcp_vulnerability(args, user):
    try:
        r = cve(dict(id=args['id']))
    except LookupError:
        key = args['id'].upper()
        with database() as db:
            old = db.execute('SELECT added,product,title,action,ransom FROM catalog WHERE id=?', (key,)).fetchone()
        if not old:
            raise mcp_server.Refused('This CVE is neither in the data of the last 30 days nor in the CISA KEV catalogue. See https://nvd.nist.gov/vuln/detail/'+key) from None
        return dict(id=key, title=old[2], product=old[1], exploited=True, in_cisa_kev_since=old[0], ransomware=bool(old[4]), cisa_action=brief(old[3]), url='https://nvd.nist.gov/vuln/detail/'+key,
                    note='Older than 30 days: only the CISA KEV entry is stored. CVSS, affected versions and advisories are unknown here, see the URL')
    kinds = {a['kind'] for a in r['actions']}
    r['patch'] = 1 if 'update' in kinds else 2 if 'workaround' in kinds else 3 if kinds else None
    parts = dict(versions=60, actions=12, advisories=15, reports=15)
    cut = {part: dict(shown=most, total=len(r[part])) for part, most in parts.items() if len(r[part]) > most}
    return dict(mcp_cve(r, [r['id']] if any(f['kind'] in EXPLOITED for f in r['flags']) else ()), **(dict(shortened=cut, note='Lists in "shortened" are incomplete. Do not conclude that something missing there is unaffected') if cut else {}), versions=[pick(v, 'vendor', 'product', 'ranges') for v in r['versions'][:60]], actions=[dict(pick(a, 'kind', 'url', 'source'), text=brief(a['text'])) for a in r['actions'][:12]],
                evidence=[pick(f, 'text', 'url', 'source') for f in r['flags']], advisories=[pick(a, 'id', 'source', 'title', 'url', 'severity') for a in r['advisories'][:15]], reports=[pick(a, 'title', 'url', 'source', 'day') for a in r['reports'][:15]])


def mcp_news(args, user):
    found = mcp_list('news', args, 'topic', 'sector', 'country')
    return paged(found, args['page'], news=[dict(pick(r, 'title', 'url', 'source', 'day', 'topic', 'sector'), countries=r['codes']) for r in found['rows']])


def mcp_advisories(args, user):
    found = mcp_list('advisory', args, 'severity')
    return paged(found, args['page'], advisories=[dict(pick(r, 'id', 'title', 'source', 'url', 'severity', 'updated'), summary=brief(r['summary'], 350), no_update=bool(r['unpatched']), cves=r['cves'][:30]) for r in found['rows']])


def latin(args):
    """Diese Abfragen vergleichen nur lateinische Buchstaben und Ziffern. Bliebe vom Suchwort nichts übrig, gälte alles als Treffer."""
    if args.get('query') and not analysis.norm(args['query']):
        raise mcp_server.Refused('query needs Latin letters or digits here. Try the Latin spelling, or darkpulse_search')


def mcp_ransomware(args, user):
    latin(args)
    found = ransomware(dict({k: args[k] for k in ('status', 'sector', 'country') if k in args}, days=str(args['days']), page=str(args['page']-1), q=args.get('query', '')))
    return paged(found, args['page'], by_status=found['statuses'], top_groups=found['groups'], incidents=[mcp_incident(i) for i in found['rows']])


def mcp_recommendations(args, user):
    data, wanted = guidance({}), args.get('body', '')
    return dict(checked=data['geprueft'], recommendations=[dict(body=e['stelle'], title=e['titel'], published=e['datum'], deadline=e['frist'], deadline_meaning=e['fristart'], days_left=e['tage'], summary=e['kurz'], actions=e['tun'], caveats=e['grenzen'], applies_to=e['fuer'],
                                                                changed_by_nist=e['katalog'], sources=e['quellen']) for e in data['eintraege'] if e['stelle'].startswith(wanted)],
                nist_timeline=[] if wanted == 'BSI' else [dict(algorithms=r['verfahren'], scope=r['umfang'], use=r['einsatz'], status=r['status'], until=r['bis'], then=r['danach'], last_day_for_new_protection=r['ende']) for r in data['plan']],
                nist_disallowed_today=[] if wanted == 'BSI' else [dict(algorithms=r['verfahren'], scope=r['umfang'], use=r['einsatz']) for r in data['verboten']],
                announcements=[pick(m, 'title', 'url', 'source', 'day') for m in data['meldungen'] if m['krypto'] and m['source'].startswith(wanted)][:20])


def mcp_own_risks(args, user):
    found = affects(dict(start=(args['page']-1)*30))
    return paged(found, args['page'], own_threat=dict(found['level'], scale='0-100'), risks=[dict(pick(r, 'title', 'score', 'urgency', 'day', 'reasons', 'advice', 'note', 'products', 'suppliers', 'cves', 'sources'), affected_systems=r['hosts'],
                                                                                                 systems=[s['name'] for s in r['systems']], task=r['task'] and pick(r['task'], 'id', 'status')) for r in found['rows']])


def mcp_watchlist(args, user):
    return dict(products=[pick(w, 'vendor', 'product', 'version', 'confirmed', 'possible') for w in cached('overview', build_overview)['watch']], note='confirmed: this version is affected; possible: version missing or not comparable')


def mcp_suppliers(args, user):
    found = own_list({})
    rows = [r for r in found['rows'] if r['open'] or not args['only_affected']]
    return paged(dict(total=len(rows)), args['page'], outdated_sources=found['stale'], suppliers=[dict(pick(r, 'name', 'state', 'weight', 'service', 'products', 'matched'), open=[dict(pick(c, 'status', 'first', 'last'), surely_this_supplier=c['sure'], proofs=[pick(p, 'title', 'url', 'day') for p in c['proofs'][:3]])
                                                                                                       for c in r['open'][:3]]) for r in rows[(args['page']-1)*30:args['page']*30]])


def mcp_tasks(args, user):
    latin(args)
    wanted = dict(status=args['status'], q=args.get('query', ''), zustaendig='ich' if args['mine'] else '')
    found = task_page(dict(wanted, page=str(args['page']-1)), user)
    return paged(found, args['page'], overdue=task_page(dict(wanted, frist='ueberfaellig'), user)['total'], tasks=[dict(id=t['id'], title=t['titel'], status=t['status'], priority=t['prioritaet'], due=t['faellig'], due_state=t['frist'], person=t['verantwortlich'], description=brief(t['beschreibung']),
                                                                         advice=brief(t['empfehlung']), links=[pick(b, 'art', 'titel', 'url') for b in t['bezug'][:5]]) for t in found['rows']])


MCP_TOOLS = {'darkpulse_get_overview': mcp_overview, 'darkpulse_search': mcp_search, 'darkpulse_list_vulnerabilities': mcp_vulnerabilities, 'darkpulse_get_vulnerability': mcp_vulnerability, 'darkpulse_list_news': mcp_news,
             'darkpulse_list_advisories': mcp_advisories, 'darkpulse_list_ransomware': mcp_ransomware, 'darkpulse_get_crypto_recommendations': mcp_recommendations, 'darkpulse_list_own_risks': mcp_own_risks,
             'darkpulse_list_watchlist': mcp_watchlist, 'darkpulse_list_suppliers': mcp_suppliers, 'darkpulse_list_tasks': mcp_tasks}


def mcp_run(name, args, user):
    try:
        return MCP_TOOLS[name](args, user)
    except suche.SearchError as exc:
        raise mcp_server.Refused(sprache.english(str(exc))) from None


# --- Webserver ------------------------------------------------------------

ICON = '/icons/darkpulse.svg'
STATIC = {'/':('index.html','text/html'),'/app.js':('app.js','text/javascript'),'/symbole.js':('symbole.js','text/javascript'),'/style.css':('style.css','text/css'),
          '/theme.js':('theme.js','text/javascript'),'/login.js':('login.js','text/javascript'),'/sprache.js':('sprache.js','text/javascript'),'/englisch.js':('englisch.js','text/javascript'),
          ICON:('icons/darkpulse.svg','image/svg+xml'),
          '/raster.js':('raster.js','text/javascript'),'/widgets.js':('widgets.js','text/javascript'),'/profil.js':('profil.js','text/javascript'),'/radar.js':('radar.js','text/javascript'),'/empfehlungen.js':('empfehlungen.js','text/javascript'),'/hinweise.js':('hinweise.js','text/javascript'),'/verlauf.js':('verlauf.js','text/javascript'),'/massnahmen.js':('massnahmen.js','text/javascript'),'/aufgabe.js':('aufgabe.js','text/javascript'),'/funktionen.js':('funktionen.js','text/javascript'),'/leiste.js':('leiste.js','text/javascript'),'/einstellungen.js':('einstellungen.js','text/javascript'),'/designs.css':('designs.css','text/css'),'/widgets.json':('widgets.json','application/json'),
          '/world.json':('world.json','application/json')}
API = {'/data':query,'/overview':overview,'/ransomware':ransomware,'/cve':cve,'/products':products,'/vendors':vendors,'/history':history,'/supply':supply,'/search':search,'/profil':profile_page,'/risiken':affects,'/radar':radar,'/hinweise':alert_page,'/ki/prompts':ai_prompts,'/verlauf':course,'/akteure':actor_page,'/abhaengigkeiten':dependencies,'/massnahmen/bezuege':task_links,'/briefings':personal_briefing,'/empfehlungen':guidance,'/eigene':own_list,'/tenable/systems':scan_systems,'/tenable/system':scan_system}
# Diese Antworten hängen von der angemeldeten Person ab.
BY_PERSON = {'/tafeln':board_list,'/massnahmen':task_page,'/einstellungen':preferences,'/mcp/zugaenge':token_list}
POSTS = {'/sync':lambda data: {'started': start_sync()},'/watch':then_rate(watch_add),'/watch/delete':then_rate(watch_delete),'/watch/rate':watch_rate,'/ai':ai_save,'/ai/run':ai_run,'/ki/prompts/speichern':ai_prompt_save,
         '/tenable':scan_save,'/tenable/run':start_scan}
# Diese Aufrufe bekommen zusätzlich die angemeldete Person.
ACCESS = {'/people':people_change,'/login/off':login_off}
# Anmelden mit dem Admin-Konto. Die ersten beiden gehen ohne Sitzung.
SIGN_IN = {'/login/einrichten':account_create,'/login/lokal':account_login}
# Eigene Lieferanten pflegt jeder Angemeldete, wie die Watchlist. Die ganze Liste einlesen, ausgeben oder löschen darf nur ein Verwalter.
OWN = {'/eigene/speichern':then_rate(own_save),'/eigene/loeschen':then_rate(own_delete),'/eigene/zuordnen':then_rate(own_assign),'/eigene/fall':then_rate(own_case),'/eigene/leeren':then_rate(own_clear),'/eigene/pruefen':own_check,'/eigene/import':then_rate(own_import)}
# Berichte und Tabellen zum Herunterladen
FILES = {'/bericht.pdf':(report_file,'application/pdf'),'/bericht.json':(report_json,'application/json'),'/tabelle.csv':(table_file,'text/csv')}
# Dashboards gehören zur Person, jeder Angemeldete hat eigene.
BOARDS = {'/mcp/einrichten':mcp_setup,'/mcp/anlegen':token_create,'/mcp/loeschen':token_delete,'/marke/speichern':brand_save,'/profil/speichern':profile_save,'/archiv/dauer':keep_save,'/hinweise/erledigt':alert_done,'/akteure/merken':actor_save,'/massnahmen/speichern':task_save,'/massnahmen/kommentar':task_comment,'/massnahmen/loeschen':task_delete,'/regeln/speichern':rule_save,'/regeln/loeschen':rule_delete,'/regeln/probe':rule_try,'/melden':sender_save,'/melden/test':sender_try,'/tafeln/speichern':board_save,'/tafeln/loeschen':board_delete,'/tafeln/wahl':board_choose,
          '/einstellungen/speichern':preference_change(funktionen.merge),'/einstellungen/profil':preference_change(funktionen.profile),'/einstellungen/zuruecksetzen':preference_change(lambda settings, data, facts: funktionen.reset(settings, data.get('teil')))}
# Nur hier sind größere Anfragen erlaubt, und erst nach der Prüfung der Anmeldung.
LARGE = {'/eigene/pruefen','/eigene/import'}
SIZES = {**dict.fromkeys(LARGE, 4_000_000), '/profil/speichern': 200_000, '/regeln/speichern': 60_000, '/regeln/probe': 60_000, '/melden': 20_000, '/massnahmen/speichern': 80_000, '/massnahmen/kommentar': 20_000, '/tafeln/speichern': 400_000, '/ki/prompts/speichern': 20_000, '/marke/speichern': 450_000}
ADMIN_ONLY = {'/mcp/einrichten','/marke/speichern','/ki/prompts','/ki/prompts/speichern','/profil/speichern','/massnahmen/loeschen','/archiv/dauer','/regeln/speichern','/regeln/loeschen','/regeln/probe','/melden','/melden/test','/eigene/leeren','/eigene.csv',*LARGE,'/ai','/ai/run','/tenable','/people','/login/off','/login/setup'}
# Ohne Anmeldung erreichbar: Aussehen der Anmeldeseite und der Anmeldevorgang selbst.
PUBLIC = {'/style.css','/designs.css','/theme.js','/login.js','/sprache.js','/englisch.js','/login','/login/antwort',*SIGN_IN,ICON,'/marke.css','/marke/logo','/login/app'}


HIDDEN = 'Einzelheiten sieht ein Verwalter'
COOKIE = 'lagebild_'  # Die macOS-App hat einen eigenen Anfang, denn Browser trennen Cookies nicht nach Port.


def for_person(data, microsoft, user):
    """Angaben zur Person ergänzen. Mitglieder sehen weder Adressen noch Fehlertexte der eingerichteten Verbindungen.
    Der Name des KI-Modells bleibt als Kennzeichnung an den Texten stehen.
    """
    settings = entra.load(DB)
    admin = user['role'] == ADMIN
    known = version_state()
    data['version'] = known if admin else dict(now=known['now'], new='', notes='', guide='')  # Aktualisieren kann nur, wer die Installation betreut.
    data['verfuegbar'] = abilities(user)
    with database() as db:
        data['einstellungen'] = preference_row(db, user)[1]
    data['me'] = dict({k: v for k, v in user.items() if k != 'owner'}, id=person_key(user['owner']), microsoft=microsoft, admin=admin, tenant=settings['tenant'] if admin else '', client=settings['client'] if admin else '', public=public_site() if admin else '')
    if not admin:
        data.update(scan=dict(data['scan'], error=HIDDEN if data['scan']['error'] else None), ai=dict(data['ai'], url='', model='', error=HIDDEN if data['ai']['error'] else '', errors={k: HIDDEN for k in data['ai']['errors']}), tenable=dict(data['tenable'], url='', fingerprint=''))
    return data


class Server(ThreadingHTTPServer):
    request_queue_size = 128  # Der Vorgabewert 5 weist gleichzeitige Anfragen ab.
    most = 128  # So viele Verbindungen zugleich. Jede belegt einen Thread, schon vor der Anmeldung.

    def __init__(self, *args):
        self.slots, self.full = threading.BoundedSemaphore(self.most), False
        super().__init__(*args)

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            if not self.full:
                print('Alle {} Verbindungen sind belegt, weitere werden abgewiesen'.format(self.most), flush=True)
            self.full = True
            return self.refuse(request)
        self.full = False
        try:
            super().process_request(request, client_address)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()

    def refuse(self, request):
        """Hier wartet die Annahme aller Verbindungen. Deshalb nur, was ohne Warten hinausgeht."""
        body = json.dumps({'error': 'Zu viele Verbindungen zugleich. Bitte gleich noch einmal versuchen'}).encode()
        try:
            request.setblocking(False)
            request.send(b'HTTP/1.0 503 Service Unavailable\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: %d\r\nRetry-After: 5\r\n\r\n%b' % (len(body), body))
        except OSError:
            pass  # Die Gegenseite ist schon weg.
        self.shutdown_request(request)


class Arriving(io.RawIOBase):
    """Eingang einer Verbindung mit einer Gesamtfrist. „timeout“ gilt nur je Lesevorgang, ein Byte ab und zu hielte die Verbindung beliebig lange offen."""

    def __init__(self, connection, seconds):
        self.connection, self.until = connection, time.monotonic()+seconds

    def readable(self):
        return True

    def readinto(self, buffer):
        if self.until is not None:
            left = self.until-time.monotonic()
            if left <= 0:
                raise socket.timeout('Anfrage nicht rechtzeitig vollständig')
            self.connection.settimeout(left)
        return self.connection.recv_into(buffer)


class Handler(BaseHTTPRequestHandler):
    timeout = 30
    patience = 30  # Gesamtfrist für Anfragezeile und Kopfzeilen

    def setup(self):
        super().setup()
        self.rfile.close()
        self.rfile = io.BufferedReader(Arriving(self.connection, self.patience))

    def parse_request(self):
        good = super().parse_request()
        # Ab hier gilt je Lesevorgang wieder timeout, für den Inhalt die Frist von read_body.
        self.rfile.raw.until = None
        self.connection.settimeout(self.timeout)
        return good

    def log_request(self, code='-', size='-'):
        # Weder der Einmalcode von Microsoft noch Suchbegriffe gehören ins Protokoll.
        self.requestline = re.sub(r'^(\S+ [^\s?]*)\?\S*', r'\1?…', getattr(self,'requestline',''))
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

    def error(self, code, message, **more):
        self.reply(json.dumps(dict(more, error=message)).encode(),code=code)

    def health(self):
        try:
            db = datenbank.connect(DB, timeout=2)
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
        return ('__Host-' if self.secure() else '')+COOKIE+name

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

    def read_bytes(self, most, seconds=10):
        length = int(self.headers.get('Content-Length') or 0)
        if not 0 <= length <= most:
            return None
        # Die Gesamtfrist verhindert, dass jemand eine Anfrage lange offen hält.
        raw, end = b'', time.monotonic()+seconds
        self.connection.settimeout(5)
        while len(raw) < length:
            part = self.rfile.read1(length-len(raw))
            if not part or time.monotonic() > end:
                raise ValueError('Unvollständige Anfrage')
            raw += part
        return raw

    def read_body(self, most=4096, seconds=10):
        raw = self.read_bytes(most, seconds)
        if raw is None:
            return None
        body = json.loads(raw or b'{}')
        if not isinstance(body,dict):
            raise ValueError('Ungültige Anfrage')
        return body

    def discard_body(self):
        """Verwerfen statt lesen. Bliebe der Rest liegen, sähe der Browser einen Verbindungsabbruch statt der Meldung."""
        left, end = min(int(self.headers.get('Content-Length') or 0), 4_000_000), time.monotonic()+10
        self.connection.settimeout(5)
        self.close_connection = True
        while left > 0 and time.monotonic() < end:
            part = self.rfile.read1(min(left, 65536))
            if not part:
                break
            left -= len(part)

    def login_page(self, message='', code=200, cookies=(), setup=False):
        note = '<p class="warning" role="alert">'+html.escape(message)+'.</p><p><a href="/login?konto=andere">Mit einem anderen Konto anmelden</a></p>' if message else ''
        with database() as db:
            missing = not account(db)
        page = branded('login.html')
        for name, shown in (('app',APP_KEY),('einrichten',missing),('code',missing and code_needed()),('anmelden',not missing and not APP_KEY),('microsoft',microsoft_on())):
            page = re.sub('<!--{0}-->(.*?)<!--/{0}-->'.format(name), r'\1' if shown else '', page, flags=re.S)
        if setup:
            note = note.split('<p><a')[0]
            note += '<p><a href="/#zugang">Zurück zur Einrichtung</a></p>'
        self.reply(page.replace('<!--meldung-->',note).encode(),'text/html',code,cookies)

    def login_flow(self, path, params, host):
        settings = entra.load(DB)
        if path == '/login':
            if not settings['enabled']:
                return self.reply(b'','text/plain',303,Location='/')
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

    def mcp(self, host):
        """Der Zugang für KI-Programme. Es zählt nur der eigene Zugangsschlüssel, nie die Sitzung des Browsers."""
        def refuse(code, message, **headers):
            try:
                self.discard_body()
            except (ValueError, OSError):
                self.close_connection = True  # Ein unlesbarer Rest ändert nichts an der Antwort.
            self.reply(json.dumps(mcp_server.failure(mcp_server.INVALID, message)[1]).encode(), code=code, **headers)
        try:
            # Ein Browser auf einer fremden Seite schickt seine Herkunft mit. KI-Programme tun das in der Regel nicht.
            if self.headers.get('Origin') not in (None, 'https://'+host, 'http://'+host):
                return refuse(403, 'Origin not allowed')
            if self.command != 'POST':
                return refuse(405, 'Use POST', Allow='POST')
            settings = mcp_settings()
            if not settings['an']:
                return refuse(403, 'MCP access is switched off. An administrator can enable it in the settings')
            scheme, _, key = self.headers.get('Authorization', '').partition(' ')
            token = token_user(key.strip()) if scheme.lower() == 'bearer' else None
            if not token:
                return refuse(401, 'Missing, unknown or expired access token', WWW_Authenticate='Bearer realm="DarkPulse"')
            if not token['user']:
                return refuse(401, 'The owner of this access token has to sign in to DarkPulse in the browser again, at least every {} days'.format(MCP_SEEN), WWW_Authenticate='Bearer realm="DarkPulse"')
            if not mcp_allowed(token['id']):
                return refuse(429, 'Too many requests, at most {} per minute'.format(MCP_RATE), Retry_After='60')
            try:
                body = self.read_bytes(MCP_BODY)
            except (ValueError, OSError):
                self.close_connection = True
                return self.reply(json.dumps(mcp_server.failure(mcp_server.INVALID, 'Incomplete request')[1]).encode(), code=400)
            if body is None:
                return refuse(413, 'Request too large')
            evaluate_new_day()
            own = token['own'] and settings['eigene']
            tools = {name: t for name, t in mcp_server.catalogue(analysis.SECTORS).items() if own or not t['own']}
            status, answer = mcp_server.handle(body, self.headers.get, tools, lambda name, args: mcp_run(name, args, token['user']), dict(name='darkpulse', title='DarkPulse', version=VERSION))
            return self.reply(b'' if answer is None else json.dumps(answer, ensure_ascii=False).encode(errors='replace'), code=status)
        except ConnectionError:
            raise
        except Exception as exc:
            print('MCP', repr(exc), flush=True)
            return self.reply(json.dumps(mcp_server.failure(mcp_server.INTERNAL, 'Internal error, see the server log')[1]).encode(), code=500)

    def handle_request(self):
        try:
            u = urlparse(self.path)
        except ValueError:
            return self.error(400,'Ungültige Anfrage')
        if u.path == '/health' and self.command != 'POST':
            return self.health()
        # Schutz vor DNS-Rebinding: Nur freigegebene Namen dürfen auf die Daten zugreifen.
        host = self.headers.get('Host')
        if host not in self.server.allowed_hosts:
            return self.error(403,'Dieser Hostname ist nicht freigegeben')
        if u.path == '/mcp':
            return self.mcp(host)
        try:
            if self.command == 'POST':
                # Unter dem öffentlichen Namen gilt nur https. Die Anmeldung weist http weiter unten selbst ab und nennt den Grund.
                plain = not self.secure() or u.path in (*SIGN_IN,'/login/passwort','/login/setup')
                if self.headers.get('Origin') not in ('https://'+host, *(['http://'+host] if plain else [])) or u.path not in (*POSTS,*ACCESS,*OWN,*BOARDS,*SIGN_IN,'/login/passwort','/login/setup','/login/ende'):
                    return self.error(403,'Anfrage abgelehnt')
                if u.path in SIZES:
                    early = session_user(self.read_cookie('session'), microsoft_on())
                    if not early or early['role'] != ADMIN and u.path in ADMIN_ONLY:
                        self.discard_body()
                        return self.error(403 if early else 401, 'Das dürfen nur Verwalter' if early else 'Bitte anmelden')
                body = self.read_body(SIZES[u.path], 30) if u.path in SIZES else self.read_body(8192) if u.path == '/eigene/speichern' else self.read_body()
                if body is None:
                    return self.error(413,'Anfrage zu groß')
            # Erst jetzt, unmittelbar vor der Ausführung, zählt die Berechtigung.
            microsoft = microsoft_on()
            token = self.read_cookie('session')
            user = session_user(token, microsoft)
            if not user and u.path not in PUBLIC:
                if u.path == '/' and self.command != 'POST':
                    return self.login_page(code=401 if APP_KEY else 200)  # Am Code erkennt die App, dass ihr Fenster einen neuen Beleg braucht.
                if u.path == '/briefing.pdf' and self.command != 'POST':
                    return self.login_page(code=401)
                return self.error(401,'Bitte anmelden')
            if user and user['role'] != ADMIN and u.path in ADMIN_ONLY:
                return self.error(403,'Das dürfen nur Verwalter')
            if APP_KEY and (u.path in ACCESS or u.path.startswith('/login') and u.path != '/login/app' and u.path != '/login.js'):
                return self.error(403,'In der macOS-App gibt es keine Anmeldung')
            if self.command == 'POST':
                if u.path in SIGN_IN or u.path == '/login/passwort':
                    if self.secure() and not self.headers['Origin'].startswith('https:'):
                        # Der Browser würde das geschützte Cookie verwerfen, und das Passwort wäre schon lesbar unterwegs.
                        raise ValueError('Unter diesem Namen braucht die Anmeldung https. Bitte '+site(host)+' verwenden')
                    device = known_device(self.read_cookie('geraet'))
                    brake = brake_of('passwort' if user else device or self.secure())
                    fresh = SIGN_IN[u.path](body, brake) if u.path in SIGN_IN else account_change(body, brake, user)
                    with database() as db:
                        mark = device_mark(device or secrets.token_urlsafe(16), account(db)['hash'])
                    return self.reply(b'{"ok":true}',cookies=[self.cookie('session',fresh,SESSION),self.cookie('geraet',mark,DEVICE)])
                if u.path == '/login/ende':
                    with database() as db:
                        db.execute('DELETE FROM sessions WHERE hash=?',(hashed(token),))
                    return self.reply(b'{"ok":true}',cookies=[self.cookie('session','',0)])
                if u.path == '/login/setup':
                    url, browser = login_setup(body, host, self.headers['Origin'], user)
                    return self.reply(json.dumps({'url':url}).encode(),cookies=[self.cookie('login',browser,LOGIN_TIME)])
                if u.path in ACCESS:
                    if not microsoft:
                        raise ValueError('Die Anmeldung mit Microsoft ist nicht eingeschaltet')
                    return self.reply(json.dumps(ACCESS[u.path](body, user) or {'ok':True}).encode())
                if u.path in OWN or u.path in BOARDS:
                    return self.reply(json.dumps((OWN.get(u.path) or BOARDS[u.path])(body, dict(user, session=hashed(token)) if u.path == '/mcp/anlegen' else user) or {'ok':True}).encode())
                return self.reply(json.dumps(POSTS[u.path](body) or {'ok':True}).encode())
            params = {k:v[0] for k,v in parse_qs(u.query).items()}
            if u.path in ('/login','/login/antwort'):
                return self.login_flow(u.path, params, host) if self.command == 'GET' else self.error(405,'Nicht erlaubt')
            if u.path == '/login/app' and APP_KEY and self.command == 'GET':
                return self.reply(b'','text/plain',303,[self.cookie('session',app_login(params),APP_SESSION)],Location='/')
            if u.path == '/':
                return self.reply(start_page(user),'text/html')
            if u.path == '/marke.css':
                return self.reply(marke.css(brand()['farben']).encode(),'text/css')
            if u.path == '/marke/logo' and brand()['logo']:
                # Auch ein SVG mit Programm darin bleibt ein Bild: Direkt geöffnet sperrt es der Browser ein.
                return self.reply(base64.b64decode(datenbank.setting(DB, marke.LOGO) or ''),brand()['art'],Content_Security_Policy='sandbox')
            if u.path in STATIC:
                name,kind = STATIC[u.path]
                data = (ROOT/name).read_bytes()
                return self.reply(marke.icon(data.decode(), params.get('design'), brand()['farben']).encode() if u.path == ICON else data,kind)
            if u.path in API or u.path in BY_PERSON or u.path in FILES or u.path == '/briefing.pdf':
                evaluate_new_day()
            if u.path == '/people':
                return self.reply(json.dumps(people_list(params)).encode())
            if u.path in BY_PERSON:
                return self.reply(json.dumps(BY_PERSON[u.path](params, user)).encode())
            if u.path == '/overview':
                return self.reply(json.dumps(for_person(overview(params), microsoft, user)).encode())
            if u.path in API:
                data = API[u.path](params)
                if u.path == '/hinweise' and user['role'] != ADMIN:
                    data = dict(data, settings=None, rows=[dict(r, sent=[dict(s, error=HIDDEN if s['error'] else '') for s in r['sent']]) for r in data['rows']])
                if u.path == '/data' and user['role'] != ADMIN and SCAN in data['errors']:
                    data['errors'][SCAN] = HIDDEN
                return self.reply(json.dumps(data).encode())
            if u.path in FILES:
                if u.path == '/tabelle.csv' and params.get('art') == 'lieferanten' and user['role'] != ADMIN:
                    return self.error(403,'Das dürfen nur Verwalter')
                build, kind = FILES[u.path]
                name = 'lagebild-{}-{}{}'.format(params.get('art', 'bericht'), window()[1], u.path[u.path.rindex('.'):])
                return self.reply(build(params),kind,Content_Disposition='attachment; filename="'+quote(name)+'"')
            if u.path == '/eigene.csv':
                return self.reply(own_export(),'text/csv',Content_Disposition='attachment; filename="lieferanten-'+window()[1]+'.csv"')
            if u.path == '/briefing.pdf':
                data = report_pdf(params, user)
                name = 'lagebild-{}-{}.pdf'.format(params.get('kind','technik'),window()[1])
                return self.reply(data,'application/pdf',Content_Disposition='attachment; filename="'+quote(name)+'"')
        except LookupError as exc:
            if isinstance(exc,KeyError):
                return self.error(400,'Unbekannter Filter')
            return self.error(404,str(exc))
        except (ValueError,OverflowError) as exc:
            message = 'Ungültige Anfrage' if isinstance(exc,(UnicodeError,json.JSONDecodeError)) else str(exc)
            return self.error(exc.code if isinstance(exc,konto.Denied) else 400,message,**getattr(exc,'more',{}))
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
    try:
        init()
    except datenbank.StoreError as exc:
        sys.exit(str(exc))
    if APP_KEY:
        app_prepare()
    with database() as db:
        missing = not account(db)
    if missing and code_needed():
        print('Noch gibt es kein Admin-Konto. Einrichtungscode für die Anmeldeseite:',setup_code,flush=True)
    evaluate()  # Nach einem Programmupdate kann das gespeicherte Briefing veraltet aufgebaut sein.
    host,port = os.environ.get('LAGEBILD_HOST','127.0.0.1'),int(os.environ.get('LAGEBILD_PORT','64411'))
    try:
        server = Server((host,port),Handler)
    except OSError:
        if 'LAGEBILD_PORT' in os.environ:
            raise
        server = Server((host,0),Handler)
    server.daemon_threads = True
    server.allowed_hosts = allowed_hosts(server.server_port)
    url = 'http://'+min(server.allowed_hosts)
    print(url,flush=True)
    signal.signal(signal.SIGTERM,lambda *_: threading.Thread(target=server.shutdown).start())
    threading.Thread(target=scheduler,daemon=True).start()
    if status['interval'] and is_empty():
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


def run(args):
    if args == ['passwort']:
        account_reset()
    elif args[:1] == ['sicherung']:
        backup(args[1:])
    else:
        main()


if __name__ == '__main__':
    run(sys.argv[1:])
