"""Volltextsuche über den ganzen Datenbestand. Der Index liegt in einer eigenen Datei und lässt sich jederzeit neu aufbauen."""
import hashlib
import json
import re
import threading
import time
import unicodedata
from contextlib import contextmanager
from functools import lru_cache

import datenbank
from datenbank import sqlite3

VERSION = '2'  # Erhöhen, wenn sich Aufbau oder Inhalt der Zeilen ändert.
# Mitgelieferte Listen ändern sich nur mit dem Programm, alles andere nach jedem Abruf.
PARTS = ('fest', 'laufend')
# „eigener“ steht nie im Index, die eigene Lieferantenliste wird frisch gelesen.
KINDS = ('eigener', 'system', 'partner', 'hersteller', 'cve', 'warnung', 'meldung', 'vorfall', 'panne', 'vergabe')
PAGE = 20
LIMIT = 4  # Sekunden je Suche. Sehr allgemeine Begriffe sollen nicht alle anderen aufhalten.
places = threading.BoundedSemaphore(2)


class SearchError(ValueError):
    pass


def fold(text):
    """Klein und ohne Akzente, Zeichen für Zeichen gleich lang. So passen Fundstellen auch zum Originaltext."""
    text = str(text or '')
    if text.isascii():
        return text.lower()
    return ''.join((unicodedata.normalize('NFKD', c)[0].lower() or c)[0] for c in text)


@contextmanager
def connect(path):
    db = datenbank.connect(path)
    try:
        with db:
            yield db
    finally:
        db.close()


def build(path, part, stamp, rows):
    """Einen Teil auf den neuen Stand bringen, in einer Transaktion. Geschrieben wird nur, was sich geändert hat, sonst liefen alle 15 Minuten
    über hundert Megabyte auf die Platte. rows: (Art, Schlüssel, Tag, Angaben, Titel, Text)."""
    assert part in PARTS
    lines = part + '_zeilen'
    with connect(path) as db:
        db.execute('PRAGMA journal_mode=WAL')
    with connect(path) as db:
        db.execute('BEGIN IMMEDIATE')
        db.execute('CREATE TABLE IF NOT EXISTS stand(part TEXT PRIMARY KEY, stamp TEXT)')
        old = db.execute('SELECT stamp FROM stand WHERE part=?', (part,)).fetchone()
        if not old or old[0].split(' ')[0] != VERSION:
            db.execute('DROP TABLE IF EXISTS ' + part)
            db.execute('DROP TABLE IF EXISTS ' + lines)
            # Dreiergruppen statt Wörter: „informationssystem“ findet auch „Krankenhausinformationssystem“. Im Index steht die vereinfachte
            # Schreibweise, in der auch gesucht wird, das Original daneben. So gilt für alle Schriften dieselbe Regel.
            db.execute('CREATE VIRTUAL TABLE ' + part + " USING fts5(title,body,tokenize='trigram')")
            db.execute('CREATE TABLE ' + lines + '(number INTEGER PRIMARY KEY, kind TEXT, ref TEXT, hash BLOB, day TEXT, weight INTEGER, data TEXT, title TEXT, body TEXT, UNIQUE(kind,ref))')
        known = {(k, ref): (number, mark) for k, ref, number, mark in db.execute('SELECT kind,ref,number,hash FROM ' + lines)}
        seen, changed = set(), 0
        for kind, ref, day, data, title, body in rows:
            if (kind, ref) in seen:
                continue
            seen.add((kind, ref))
            title, body = (' '.join(str(text or '').split()) for text in (title, body))
            values = day or '', int(data.get('count') or 0), json.dumps(data, ensure_ascii=False), title, body
            mark = hashlib.blake2b(repr(values).encode('utf-8', 'surrogatepass'), digest_size=12).digest()
            number, have = known.pop((kind, ref), (None, None))
            if have == mark:
                continue
            changed += 1
            if number is not None:
                db.execute('DELETE FROM ' + part + ' WHERE rowid=?', (number,))
            db.execute('INSERT OR REPLACE INTO ' + lines + ' VALUES(?,?,?,?,?,?,?,?,?)', (number, kind, ref, mark, *values))
            number = number or db.execute('SELECT last_insert_rowid()').fetchone()[0]
            db.execute('INSERT INTO ' + part + '(rowid,title,body) VALUES(?,?,?)', (number, fold(title), fold(body)))
        for number, _ in known.values():
            db.execute('DELETE FROM ' + part + ' WHERE rowid=?', (number,))
            db.execute('DELETE FROM ' + lines + ' WHERE number=?', (number,))
        db.execute('INSERT OR REPLACE INTO stand VALUES(?,?)', (part, VERSION + ' ' + stamp))
    return changed, len(known)


def stamps(path):
    """Stand je Teil, leer bei fehlendem, veraltetem oder beschädigtem Index."""
    if not path.exists():
        return {}
    try:
        with connect(path) as db:
            return {part: stamp for part, stamp in db.execute('SELECT part,stamp FROM stand') if stamp.split(' ')[0] == VERSION}
    except sqlite3.DatabaseError:
        return {}


def terms(q):
    """(gesuchte, ausgeschlossene, übergangene) Begriffe. "in Anführungszeichen" bleibt zusammen, -wort schließt aus.

    Ein einzelnes Zeichen wie in „Windows 8“ zählt nur neben einem längeren Begriff. Kurze Begriffe sind teuer, mehr als drei bleiben außen vor.
    """
    wanted, without, ignored = [], [], []
    for minus, phrase, word in re.findall(r'(?<!\S)(-?)(?:["„“]([^"“”]+)["“”]|(\S+))', re.sub(r'[\x00-\x1f\x7f]', ' ', q[:200])):
        # Satzzeichen am Rand gehören nicht zum Begriff, der Punkt vor „.NET“ schon.
        text = ' '.join(fold(phrase or word.strip('"„“”‚‘’\'»«,;:!?()[]{}<>').rstrip('.')).split())
        group = without if minus else wanted
        if not re.search(r'\w', text) or text in group:
            continue
        short = [t for t in wanted + without if len(t) < 3]
        (ignored if len(text) < 3 and len(short) >= 3 else group).append(text)
    return (wanted if any(len(t) > 1 for t in wanted) else []), without, ignored


def pattern(term):
    """Fundstellen eines Begriffs. Zwei Zeichen wie „HP“ zählen nur als ganzes Wort."""
    return re.escape(term) if len(term) > 2 else r'(?<!\w)' + re.escape(term) + r'(?!\w)'


def excerpt(text, wanted, size=220, whole=False):
    """Ausschnitt um die erste Fundstelle als Wechsel aus Text und Treffer: [„vor “, „Treffer“, „ nach“]. whole zeigt alles."""
    plain, spot = fold(text), re.compile('|'.join(pattern(t) for t in sorted(wanted, key=len, reverse=True)))
    hit = spot.search(plain)
    first = hit.start() if hit else 0
    start, end = 0, len(text)
    if len(text) > size and not whole:
        start = max(0, first - size // 3)
        if start:
            start = text.find(' ', start, first) + 1 or start
        end = min(len(text), start + size)
    if end < len(text):
        space = text.rfind(' ', max(first, start), end)
        end = space if space > (hit.end() if hit else start) else end
    result, at = [], start
    for m in spot.finditer(plain, start, end):
        result += [text[at:m.start()], text[m.start():m.end()]]
        at = m.end()
    result.append(text[at:end])
    result[0] = ('… ' if start else '') + result[0]
    result[-1] += ' …' if end < len(text) else ''
    return result


@lru_cache(maxsize=32)
def rules(wish):
    """Prüfungen, die der Index nicht selbst kann: kurze Begriffe als ganzes Wort, Ausschlüsse und die Güte des Treffers."""
    wanted, without = json.loads(wish)
    whole = lambda t: re.compile(r'(?<!\w)' + re.escape(t) + (r'\w{0,2}' if len(t) > 3 else '') + r'(?!\w)')  # „Angriff“ in „Angriffe“
    return ' '.join(wanted), [whole(t) for t in wanted], [re.compile(pattern(t)) for t in wanted if len(t) < 3], [re.compile(pattern(t)) for t in without]


def grade(title, body, wish):
    """Güte eines Treffers: 0 genauer Name, 1 Name beginnt damit, 2 ganze Wörter im Titel, 3 ganze Wörter im Text, 4 mitten im Wort. -1 heißt kein Treffer."""
    name, words, short, banned = rules(wish)
    text = title + ' ' + body
    if any(not s.search(text) for s in short) or any(b.search(text) for b in banned):
        return -1
    if title == name:
        return 0
    if title.startswith(name) and not title[len(name)].isalnum():
        return 1
    if all(w.search(title) for w in words):
        return 2
    return 3 if all(w.search(text) for w in words) else 4


def search(path, q, kind='', offset=0):
    """Ohne Art die besten fünf je Art, sonst eine Seite dieser Art."""
    wanted, without, ignored = terms(q)
    if not wanted:
        return dict(total=0, counts={}, groups=[], ignored=ignored)
    if not places.acquire(timeout=5):
        raise SearchError('Die Suche ist gerade ausgelastet. Bitte gleich noch einmal versuchen')
    try:
        return _search(path, wanted, without, ignored, kind, offset)
    finally:
        places.release()


def _search(path, wanted, without, ignored, kind, offset):
    end, late = time.monotonic() + LIMIT, []

    def timed(title, body, wish):
        if time.monotonic() > end:
            late.append(1)
            raise TimeoutError
        return grade(title, body, wish)

    quote = lambda t: '"' + t.replace('"', '""') + '"'
    long, wish = [t for t in wanted if len(t) > 2], json.dumps([wanted, without])
    with connect(path) as db:
        db.create_function('grade', 3, timed)
        db.set_progress_handler(lambda: time.monotonic() > end and (late.append(1) or 1), 20000)
        try:
            # Erst alle Fundstellen mit ihrer Güte, dann die Texte nur für die gezeigten Zeilen.
            db.execute('CREATE TEMP TABLE fund(part TEXT, number INTEGER, near INTEGER, kind TEXT, weight INTEGER, day TEXT)')
            for part in [r[0] for r in db.execute('SELECT part FROM stand') if r[0] in PARTS]:
                # Ab drei Zeichen über den Index. Gibt es nur kurze Begriffe, zählt der Titel.
                where = part + ' MATCH ?' if long else "title LIKE ? AND grade(title,'',?)>=0"
                values = [' AND '.join(map(quote, long))] if long else ['%' + re.sub('[%_]', '_', wanted[0]) + '%', wish]
                db.execute('INSERT INTO fund SELECT ?,number,near,kind,weight,day FROM (SELECT rowid AS number,grade(title,body,?) AS near FROM {0} WHERE {1}) JOIN {0}_zeilen USING(number) WHERE near>=0'
                           .format(part, where), (part, wish, *values))
            # Gute Treffer zuerst, bei gleicher Güte zählen Bekanntheit und Datum. Die Art mit dem besten Treffer steht oben.
            best = {k: (near, n) for k, near, n in db.execute('SELECT kind,min(near),count(*) FROM fund GROUP BY kind')}
            groups = []
            for k in [kind] if kind else sorted(best, key=lambda k: (best[k][0], KINDS.index(k))):
                rows = []
                for part, number in db.execute('SELECT part,number FROM fund WHERE kind=? ORDER BY near,weight DESC,day DESC,part,number LIMIT ? OFFSET ?', (k, PAGE if kind else 5, offset if kind else 0)).fetchall():
                    ref, day, data, title, body = db.execute('SELECT ref,day,data,title,body FROM ' + part + '_zeilen WHERE number=?', (number,)).fetchone()
                    rows.append(dict(ref=ref, day=day, data=json.loads(data), title=excerpt(title, wanted, whole=True), text=excerpt(body, wanted) if body else []))
                groups.append(dict(kind=k, total=best.get(k, (0, 0))[1], rows=rows))
        except sqlite3.OperationalError:
            if late:
                raise SearchError('Diese Suche ist zu allgemein. Nimm ein längeres oder ein weiteres Wort') from None
            raise
    counts = {k: n for k, (_, n) in best.items()}
    return dict(total=sum(counts.values()), counts=counts, groups=groups, ignored=ignored)
