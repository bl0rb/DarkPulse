"""Anmeldung über Microsoft Entra ID (OpenID Connect, Authorization Code Flow mit PKCE) für genau einen Mandanten.

Das ID-Token kommt direkt vom Token-Endpunkt über eine geprüfte TLS-Verbindung. Nach OpenID Connect Core 3.1.3.7 genügt dann
die Prüfung der Angaben. Ein Token aus dem Browser nimmt Lagebild nie an.
"""
import base64
import hashlib
import json
import os
import re
import subprocess
import time
from urllib.parse import urlencode

import ki
import sources

FILE = 'login.json'
DEFAULTS = dict(enabled=False, tenant='', client='', secret='')
AUTHORITY, PROTOCOL = 'https://login.microsoftonline.com', '=https'
GUID = re.compile(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}')
MAIL = re.compile(r'[^\s@<>"(),:;\\\x00-\x1f\x7f]{1,100}@[a-z0-9-]+(?:\.[a-z0-9-]+)+', re.I)
SKEW = 300


class LoginError(ValueError):
    """Fehler mit einer Meldung, die auf der Anmeldeseite stehen darf."""


# --- Einstellungen --------------------------------------------------------

def load(directory):
    """Ist die Datei da, aber unlesbar, bleibt der Zugang gesperrt. Ein Defekt darf die Anmeldung nicht abschalten."""
    if not os.path.lexists(directory / FILE):
        return dict(DEFAULTS)
    try:
        data = json.loads((directory / FILE).read_text(encoding='utf-8'))
        if all(type(data[k]) is type(v) for k, v in DEFAULTS.items()):
            return {k: data[k] for k in DEFAULTS}
    except (OSError, ValueError, KeyError, TypeError):
        pass
    print(FILE, 'ist beschädigt, der Zugang bleibt gesperrt', flush=True)
    return dict(DEFAULTS, enabled=True)


def save(directory, settings):
    ki.save(directory, settings, FILE)


def update(old, data):
    """Neue Einstellungen aus dem Formular. Ein leeres Geheimnis lässt das gespeicherte unverändert, solange die Anwendung dieselbe ist."""
    new = dict(DEFAULTS, enabled=True)
    for field, name in (('tenant', 'Mandanten-ID'), ('client', 'Anwendungs-ID')):
        value = data.get(field, '')
        if not isinstance(value, str) or not GUID.fullmatch(value.strip().lower()):
            raise ValueError('Die {} hat die Form 00000000-0000-0000-0000-000000000000'.format(name))
        new[field] = value.strip().lower()
    secret = data.get('secret', '')
    if not isinstance(secret, str) or len(secret) > 500 or not re.fullmatch(r'[\x21-\x7e]*', secret.strip()):
        raise ValueError('Das Geheimnis enthält ungültige Zeichen')
    new['secret'] = secret.strip() or (old['secret'] if (old['tenant'], old['client']) == (new['tenant'], new['client']) else '')
    if not new['secret']:
        raise ValueError('Bitte das Geheimnis der App-Registrierung eintragen')
    if GUID.fullmatch(new['secret'].lower()):
        raise ValueError('Das ist die Kennung des Geheimnisses. Gebraucht wird der Wert, den Entra nur beim Anlegen zeigt')
    return new


def mail(value):
    value = value.strip().casefold() if isinstance(value, str) else ''
    return value if len(value) <= 200 and MAIL.fullmatch(value) else ''


# --- Ablauf ---------------------------------------------------------------

def authorize_url(settings, redirect, state, nonce, verifier, choose=False):
    """Ohne choose übernimmt Microsoft eine bestehende Anmeldung direkt (Single Sign-on)."""
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b'=').decode()
    return '{}/{}/oauth2/v2.0/authorize?'.format(AUTHORITY, settings['tenant']) + urlencode(dict(
        client_id=settings['client'], response_type='code', redirect_uri=redirect, response_mode='query', scope='openid profile email',
        state=state, nonce=nonce, code_challenge=challenge, code_challenge_method='S256', **(dict(prompt='select_account') if choose else {})))


def redeem(settings, redirect, code, verifier, nonce):
    """Code gegen das ID-Token tauschen. Geheimnis und Code gehen über die Standardeingabe, nicht über die Prozessliste."""
    body = urlencode(dict(client_id=settings['client'], client_secret=settings['secret'], grant_type='authorization_code', code=code,
                          redirect_uri=redirect, code_verifier=verifier, scope='openid profile email'))
    config = 'url = {}\ndata = {}\n'.format(ki.quoted('{}/{}/oauth2/v2.0/token'.format(AUTHORITY, settings['tenant'])), ki.quoted(body))
    with subprocess.Popen(['curl', '-q', '-sS', '--globoff', '--proto', PROTOCOL, '--connect-timeout', '10', '--max-time', '20', '--write-out', '\\n%{http_code}',
                           '--config', '-'], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as done:
        done.stdin.write(config.encode())
        done.stdin.close()
        raw = done.stdout.read(1000001)
        if len(raw) > 1000000:
            done.kill()
            raise LoginError('Microsoft hat unerwartet geantwortet')
    if done.returncode:
        raise LoginError('Microsoft ist gerade nicht erreichbar. Bitte später noch einmal versuchen')
    raw, _, status = raw.rpartition(b'\n')
    try:
        data = json.loads(raw)
    except ValueError:
        data = None
    if not isinstance(data, dict):
        raise LoginError('Microsoft hat unerwartet geantwortet')
    if status != b'200' or 'id_token' not in data:
        raise LoginError(explain(data.get('error'), data.get('error_description')))
    return claims(settings, data['id_token'], nonce)


def explain(error, description=''):
    """Fehler von Microsoft in Worten. Die Kennung AADSTS… hilft bei der Suche nach der Ursache."""
    found = re.search(r'AADSTS\d{3,9}', str(description or ''))
    reason = {'invalid_client': 'Das Geheimnis der App-Registrierung ist falsch oder abgelaufen', 'invalid_grant': 'Die Anmeldung ist abgelaufen. Bitte noch einmal anmelden',
              'access_denied': 'Die Anmeldung wurde abgebrochen oder ist für dieses Konto nicht erlaubt', 'consent_required': 'In Entra fehlt die Zustimmung für diese Anwendung',
              'unauthorized_client': 'Die Anwendung ist in diesem Mandanten nicht freigegeben',
              'temporarily_unavailable': 'Microsoft ist gerade nicht erreichbar. Bitte später noch einmal versuchen'}.get(error, 'Die Anmeldung bei Microsoft ist gescheitert')
    return reason + (' ({})'.format(found[0]) if found else '')


def claims(settings, token, nonce):
    """Angaben des ID-Tokens prüfen: Aussteller, Mandant, Empfänger, Einmalwert und Gültigkeit."""
    try:
        part = token.split('.')[1]
        data = json.loads(base64.urlsafe_b64decode(part + '=' * (-len(part) % 4)))
        expires, start = int(data['exp']), int(data.get('nbf', 0))
        valid = (data['iss'] == 'https://login.microsoftonline.com/{}/v2.0'.format(settings['tenant']) and data['tid'] == settings['tenant'] and data['aud'] == settings['client']
                 and data['nonce'] == nonce and bool(GUID.fullmatch(data['oid'])) and expires > time.time() - SKEW and start < time.time() + SKEW)
    except (AttributeError, IndexError, KeyError, TypeError, ValueError):
        valid = False
    if not valid:
        raise LoginError('Die Antwort von Microsoft passt nicht zu dieser Anmeldung. Bitte noch einmal anmelden')
    # Bei eigenen Konten fehlt idp oder nennt den eigenen Mandanten. Sonst ist es ein Gast aus einer anderen Verwaltung.
    idp = data.get('idp')
    return dict(oid=data['oid'], name=sources.text(data.get('name'), 120), guest=bool(idp) and settings['tenant'] not in str(idp),
                mails=list(dict.fromkeys(filter(None, (mail(data.get('preferred_username')), mail(data.get('email')))))))
