"""Verschlüsselter Speicher: Datenbank und Suchindex sind SQLite-Dateien, die SQLCipher als Ganzes mit AES-256 verschlüsselt.

Der Schlüssel liegt in einer eigenen Datei, getrennt von den Daten. Wer nur die Datenbank oder eine Sicherung davon hat, kann nichts lesen.
Wer beides hat oder den laufenden Rechner beherrscht, kann es. Ohne den Schlüssel sind die Daten verloren.
"""
import fcntl
import os
import re
import secrets
import shutil
from contextlib import closing, contextmanager
from pathlib import Path

try:
    from sqlcipher3 import dbapi2 as sqlite3
except ImportError:
    raise SystemExit('Das Paket sqlcipher3 fehlt. Bitte Lagebild mit Docker oder mit Start.command starten, beide richten es ein.') from None

KEY = Path(os.environ.get('LAGEBILD_KEY_FILE') or Path.home() / '.lagebild' / 'datenbank.key')
known = {}


class StoreError(RuntimeError):
    """Der Start muss abbrechen, damit keine Daten verloren gehen."""


def state(path):
    """„leer“, „offen“ (unverschlüsselt) oder „zu“."""
    try:
        with open(path, 'rb') as file:
            head = file.read(16)
    except FileNotFoundError:
        return 'leer'
    return 'leer' if not head else 'offen' if head == b'SQLite format 3\0' else 'zu'


def key():
    path = KEY  # Einmal lesen, damit Datei und gemerkter Wert sicher zusammengehören.
    if path not in known:
        try:
            value = path.read_text(encoding='ascii').strip()
        except FileNotFoundError:
            raise StoreError('Der Schlüssel {} fehlt'.format(path)) from None
        except (OSError, UnicodeError) as exc:
            raise StoreError('Der Schlüssel {} ist nicht lesbar: {}'.format(path, exc)) from None
        if not re.fullmatch('[0-9a-f]{64}', value):
            raise StoreError('Der Schlüssel {} ist beschädigt. Bitte die gesicherte Fassung zurückspielen'.format(path))
        known[path] = value
    return known[path]


def sync(path):
    handle = os.open(path, os.O_RDONLY)
    try:
        os.fsync(handle)
    finally:
        os.close(handle)


def create_key():
    """Erst vollständig schreiben, dann an seinen Platz. Ein vorhandener Schlüssel wird nie ersetzt."""
    KEY.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    draft = KEY.with_name('.{}-{}'.format(KEY.name, secrets.token_hex(4)))
    handle = os.open(draft, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(handle, 'w') as file:
            file.write(secrets.token_hex(32) + '\n')
            file.flush()
            os.fsync(file.fileno())
        try:
            os.link(draft, KEY)
        except FileExistsError:
            pass
    finally:
        os.unlink(draft)
    sync(KEY.parent)


def connect(path, timeout=30):
    db = sqlite3.connect(path, timeout=timeout)
    try:
        # Der Schlüssel ist schon zufällig und 256 Bit lang. In dieser Form entfällt die langsame Ableitung aus einem Kennwort.
        db.execute('PRAGMA key="x\'{}\'"'.format(key()))
    except BaseException:
        db.close()
        raise
    return db


@contextmanager
def alone(path):
    """Nur ein Lagebild zugleich darf Schlüssel anlegen und umziehen. Die Sperre endet auch bei einem Absturz."""
    with open(path.with_name('.' + path.name + '.sperre'), 'w') as file:
        fcntl.flock(file, fcntl.LOCK_EX)
        yield


def prepare(path):
    """Vor dem ersten Zugriff: Schlüssel anlegen oder prüfen, eine unverschlüsselte Datenbank übernehmen."""
    path = Path(path)
    with alone(path):
        found = state(path)
        if not KEY.exists() and KEY not in known:
            if found == 'zu':
                raise StoreError('Die Datenbank ist verschlüsselt, aber der Schlüssel {} fehlt. Bitte die gesicherte Fassung zurückspielen'.format(KEY))
            create_key()
        key()
        if found == 'offen':
            try:
                encrypt(path)
            except (sqlite3.Error, OSError) as exc:
                raise StoreError('Die Datenbank ließ sich nicht verschlüsseln und ist unverändert: {}. Läuft noch ein anderes Lagebild?'.format(exc)) from exc
            print('Die Datenbank ist jetzt verschlüsselt. Schlüssel: {} (bitte getrennt sichern)'.format(KEY), flush=True)
        elif found == 'zu':
            with closing(connect(path)) as db:
                try:
                    db.execute('SELECT count(*) FROM sqlite_master').fetchone()
                except sqlite3.OperationalError:
                    raise
                except sqlite3.DatabaseError:
                    raise StoreError('Der Schlüssel {} passt nicht zur Datenbank {}, oder sie ist beschädigt'.format(KEY, path)) from None


def contents(db):
    """Aufbau und Zeilenzahl je Tabelle, zum Vergleich vor und nach dem Umzug."""
    found = db.execute("SELECT type,name,sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY type,name").fetchall()
    return found, [db.execute('SELECT count(*) FROM "{}"'.format(name.replace('"', '""'))).fetchone()[0] for kind, name, _ in found if kind == 'table']


def remove(path):
    for suffix in ('', '-wal', '-shm', '-journal'):
        path.with_name(path.name + suffix).unlink(missing_ok=True)


def check_rest(path):
    """Eine liegen gebliebene Nebendatei gehört nach einer Wiederherstellung womöglich zu einer anderen Datenbank und würde sie zerstören.
    Deshalb zuerst an einer Kopie probieren."""
    rest = path.with_name(path.name + '-wal')
    if not rest.exists() or not rest.stat().st_size:
        return
    copy = path.with_name(path.name + '.probe')
    remove(copy)
    try:
        shutil.copyfile(path, copy)
        shutil.copyfile(rest, copy.with_name(copy.name + '-wal'))
        with closing(sqlite3.connect(copy)) as db:
            good = db.execute('PRAGMA integrity_check').fetchall() == [('ok',)]
    except sqlite3.DatabaseError:
        good = False
    finally:
        remove(copy)
    if not good:
        raise StoreError('Die Datei {} passt nicht zur Datenbank. Stammt die Datenbank aus einer Sicherung, bitte diese Datei und die Datei mit -shm löschen'.format(rest))


def sound(db):
    return db.execute('PRAGMA integrity_check').fetchall() == [('ok',)] and not db.execute('PRAGMA cipher_integrity_check').fetchall()


def encrypt(path):
    """Verschlüsselte Kopie anlegen, prüfen und erst dann an die Stelle der offenen Datei setzen."""
    target = path.with_name(path.name + '.neu')
    remove(target)
    check_rest(path)
    with closing(sqlite3.connect(path, timeout=30)) as db:
        # Holt alles aus den Nebendateien in die Datenbank und entfernt sie. Sonst träfen sie später auf die neue Datei.
        if db.execute('PRAGMA journal_mode=DELETE').fetchone()[0] != 'delete':
            raise StoreError('Die Datenbank wird gerade von einem anderen Programm benutzt')
        # Die Sperre hält, bis die neue Datei an ihrem Platz ist. So geht nichts verloren, was eine ältere Fassung noch schreibt.
        db.execute('PRAGMA main.locking_mode=EXCLUSIVE')
        db.execute('BEGIN EXCLUSIVE')
        db.execute('COMMIT')
        db.execute('ATTACH ? AS neu KEY "x\'{}\'"'.format(key()), (str(target),))
        db.execute("SELECT sqlcipher_export('neu')").fetchall()
        db.execute('DETACH neu')
        with closing(connect(target)) as copy:
            if contents(copy) != contents(db):
                raise StoreError('Die verschlüsselte Kopie ist unvollständig. Die bisherige Datenbank ist unverändert')
            if not sound(copy):
                raise StoreError('Die verschlüsselte Kopie ist fehlerhaft. Die bisherige Datenbank ist unverändert')
        sync(target)
        os.replace(target, path)
        sync(path.parent)


def backup(path, target):
    """Vollständige Kopie mit demselben Schlüssel, auch während Lagebild läuft. Ersetzt nie eine vorhandene Datei und lässt keine halbe zurück."""
    found, there = state(path), 'Die Datei {} gibt es schon. Bitte einen anderen Namen wählen'.format(target)
    if found != 'zu':
        raise StoreError('Unter {} liegt keine Datenbank'.format(path) if found == 'leer' else 'Die Datenbank ist noch unverschlüsselt. Bitte Lagebild einmal starten')
    if os.path.lexists(target):
        raise StoreError(there)
    draft, begun = target.with_name('.sicherung-'+secrets.token_hex(8)), False
    try:
        if target.resolve() in [Path(path).resolve().with_name(Path(path).name + suffix) for suffix in ('-wal', '-shm', '-journal')]:
            raise StoreError('{} ist der Name einer Nebendatei der Datenbank, SQLite würde die Sicherung löschen. Bitte einen anderen Namen wählen'.format(target))
        os.close(os.open(draft, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
        begun = True
        with closing(connect(path)) as db:
            db.execute('ATTACH ? AS neu KEY "x\'{}\'"'.format(key()), (str(draft),))
            # Eine einzige Lesetransaktion: Sie sieht alles, was bis hier gespeichert ist, auch in der Nebendatei, und hält niemanden auf.
            db.execute('BEGIN')
            wanted = contents(db)
            db.execute("SELECT sqlcipher_export('neu')").fetchall()
            db.execute('COMMIT')
            db.execute('DETACH neu')
        with closing(connect(draft)) as copy:
            if contents(copy) != wanted or not sound(copy):
                raise StoreError('Die Sicherung ist unvollständig oder fehlerhaft und wurde verworfen')
        sync(draft)
        # Erst den Namen belegen, dann ersetzen. So trifft es nie eine Datei, die inzwischen dort liegt.
        os.close(os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
        try:
            os.replace(draft, target)
        except BaseException:
            target.unlink()
            raise
    except FileExistsError:
        raise StoreError(there) from None
    except sqlite3.DatabaseError as exc:
        reason = 'Der Schlüssel {} passt nicht zur Datenbank {}, oder sie ist beschädigt'.format(KEY, path) if 'not a database' in str(exc) else str(exc)
        raise StoreError('Die Sicherung ist gescheitert, es wurde nichts angelegt: {}'.format(reason)) from exc
    except OSError as exc:
        raise StoreError('Die Sicherung ist gescheitert, es wurde nichts angelegt: {}'.format(exc)) from exc
    finally:
        if begun:  # Sonst verdeckte ein Fehler beim Aufräumen den eigentlichen Grund.
            remove(draft)


# --- Einstellungen samt Zugangsdaten --------------------------------------

def setting(path, name):
    with closing(connect(path)) as db:
        row = db.execute('SELECT value FROM settings WHERE name=?', (name,)).fetchone()
    return row[0] if row else None


def store(path, name, value):
    with closing(connect(path)) as db, db:
        db.execute('INSERT OR REPLACE INTO settings VALUES(?,?)', (name, value))


def adopt(path, names):
    """Zugangsdaten aus den früheren, unverschlüsselten Dateien übernehmen und die Dateien danach löschen."""
    for name in names:
        file = Path(path).with_name(name + '.json')
        if file.exists():
            with closing(connect(path)) as db, db:
                db.execute('INSERT OR IGNORE INTO settings VALUES(?,?)', (name, file.read_text(encoding='utf-8', errors='replace')))
            file.unlink()
        for rest in file.parent.glob('.' + name + '.json-*'):
            rest.unlink()
