"""Das lokale Admin-Konto: Kennwortprüfung und Bremse gegen Ausprobieren."""
import hashlib
import hmac
import secrets
import threading
import time
import unicodedata

ROUNDS = 600000  # PBKDF2 mit SHA-256, Empfehlung von OWASP. scrypt fehlt im Python von macOS.
SHORTEST, LONGEST = 12, 200
FREE, SLOWEST = 5, 30  # So viele Fehlversuche ohne Wartezeit, danach höchstens so viele Sekunden Pause.


class Denied(ValueError):
    def __init__(self, message, code=401, **more):
        super().__init__(message)
        self.code, self.more = code, more  # more steht zusätzlich in der Antwort, etwa was schon vorhanden ist.


def derive(password, salt, rounds):
    # Dieselben Zeichen können je nach Tastatur verschieden zusammengesetzt sein.
    return hashlib.pbkdf2_hmac('sha256', unicodedata.normalize('NFKC', password).encode('utf-8', 'surrogatepass'), salt, rounds)


def digest(password):
    salt = secrets.token_bytes(16)
    return 'pbkdf2-sha256${}${}${}'.format(ROUNDS, salt.hex(), derive(password, salt, ROUNDS).hex())


def matches(password, stored):
    _, rounds, salt, wanted = stored.split('$')
    return hmac.compare_digest(derive(password, bytes.fromhex(salt), int(rounds)), bytes.fromhex(wanted))


def check_name(value):
    name = ' '.join(value.split()) if isinstance(value, str) else ''
    if not 1 <= len(name) <= 60 or not name.isprintable():
        raise ValueError('Bitte einen Namen mit höchstens 60 Zeichen eintragen')
    return name


def check_password(value, name=''):
    if not isinstance(value, str) or len(value) < SHORTEST:
        raise ValueError('Das Passwort braucht mindestens {} Zeichen'.format(SHORTEST))
    if len(value) > LONGEST:
        raise ValueError('Das Passwort darf höchstens {} Zeichen haben'.format(LONGEST))
    if len(set(value.casefold())) < 5 or value.casefold() == name.casefold():
        raise ValueError('Dieses Passwort ist zu leicht zu erraten')
    return value


class Brake:
    """Zählt Fehlversuche und verlangt dann kurze Pausen, eine dauerhafte Sperre gibt es nicht. Geprüft wird immer nur ein Passwort zugleich."""

    def __init__(self):
        self.lock, self.failed, self.until = threading.Lock(), 0, 0

    def run(self, check):
        if not self.lock.acquire(timeout=10):
            raise Denied('Gerade laufen sehr viele Anmeldungen. Bitte gleich noch einmal versuchen', 429)
        try:
            wait = self.until - time.monotonic()
            if wait > 0:
                raise Denied('Zu viele Versuche. Bitte {} Sekunden warten'.format(int(wait) + 1), 429)
            if check():
                self.failed = 0
                return True
            self.failed += 1
            if self.failed >= FREE:
                self.until = time.monotonic() + min(SLOWEST, 2 ** min(self.failed - FREE + 1, 10))
            return False
        finally:
            self.lock.release()
