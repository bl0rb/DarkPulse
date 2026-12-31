"""Versand von Hinweisen per E-Mail, Microsoft Teams und Webhook. Jeder Kanal ist aus, bis ein Verwalter ihn einrichtet.

Zugangsdaten liegen in der verschlüsselten Datenbank. Die Oberfläche erfährt nur, ob sie gespeichert sind.
"""
import hashlib
import hmac
import json
import re
import smtplib
import ssl
import subprocess
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from urllib.parse import urlsplit

import ki
import regeln

NAME = 'melden'
DEFAULTS = dict(ruhe=False, von='22:00', bis='07:00', alarm=True, zone='MEZ', sammel='08:00', stunde=20, voll=False,
                email_an=False, email_host='', email_port=587, email_schutz='starttls', email_name='', email_passwort='', email_von='', email_an_wen='',
                teams_an=False, teams_url='', webhook_an=False, webhook_url='', webhook_geheimnis='')
SECRET = ('email_passwort', 'teams_url', 'webhook_url', 'webhook_geheimnis')
ADDRESS = re.compile(r'[^\s@,;<>"]{1,64}@[^\s@,;<>"]{1,190}')
TEXTS = {'email_host': 200, 'email_name': 200, 'email_passwort': 500, 'email_von': 200, 'email_an_wen': 1000, 'teams_url': 2000, 'webhook_url': 2000, 'webhook_geheimnis': 200}


class SendError(RuntimeError):
    """Fehler mit einer Meldung, die so in der Oberfläche stehen darf."""


def check_url(value):
    """Wie bei der KI, nur sind Parameter erlaubt: Teams steckt den Schlüssel in die Adresse."""
    ki.check_url(value.split('?', 1)[0])
    if not value.isascii() or re.search(r'[\s\x00-\x1f\x7f"\\#]', value):
        raise ValueError('Die Adresse enthält ungültige Zeichen')
    return value


def recipients(value):
    return [p for p in re.split(r'[,;\s]+', value) if p]


def update(old, data):
    if set(data)-set(DEFAULTS)-{'vergessen'}:
        raise ValueError('Ungültige Eingabe')
    if data.get('vergessen'):
        if data['vergessen'] not in regeln.CHANNELS:
            raise ValueError('Ein Kanal ist unbekannt')
        return dict(old, **{k: v for k, v in DEFAULTS.items() if k.startswith(data['vergessen']+'_')})
    new = dict(old)
    for field, value in data.items():
        if type(value) is not type(DEFAULTS[field]):
            raise ValueError('Ungültige Eingabe')
        if field in TEXTS:
            value = value.strip()
            if len(value) > TEXTS[field] or re.search(r'[\x00-\x1f\x7f]', value):
                raise ValueError('Ungültige Eingabe')
            if field in SECRET and not value:
                continue  # Ein leeres Feld lässt das Gespeicherte stehen.
        new[field] = value
    regeln.minutes(new['von']), regeln.minutes(new['bis']), regeln.minutes(new['sammel'])
    if new['zone'] not in regeln.ZONES or not 1 <= new['stunde'] <= 200 or not 1 <= new['email_port'] <= 65535 or new['email_schutz'] not in ('starttls', 'tls', 'keine'):
        raise ValueError('Ungültige Eingabe')
    if new['ruhe'] and new['von'] == new['bis']:
        raise ValueError('Beginn und Ende der Ruhezeit sind gleich')
    host = new['email_host']
    if host and not re.fullmatch(r'[A-Za-z0-9.:_-]+', host):
        raise ValueError('Der Mailserver ist ungültig')
    if host and new['email_schutz'] == 'keine' and not ki.is_local(host):
        raise ValueError('Außerhalb des eigenen Netzes braucht der Mailserver eine verschlüsselte Verbindung')
    if (host, new['email_port']) != (old['email_host'], old['email_port']) and old['email_passwort'] and not data.get('email_passwort'):
        raise ValueError('Der Mailserver hat sich geändert. Bitte das Passwort neu eingeben oder den Kanal löschen')
    if new['email_von'] and not ADDRESS.fullmatch(new['email_von']) or not all(ADDRESS.fullmatch(p) for p in recipients(new['email_an_wen'])) or len(recipients(new['email_an_wen'])) > 20:
        raise ValueError('Eine Mailadresse ist ungültig')
    for field in ('teams_url', 'webhook_url'):
        if new[field]:
            check_url(new[field])
    if new['email_an'] and not (host and new['email_von'] and new['email_an_wen']) or new['teams_an'] and not new['teams_url'] or new['webhook_an'] and not new['webhook_url']:
        raise ValueError('Zum Einschalten fehlen Angaben zu diesem Kanal')
    return new


def shown(settings):
    """Für die Oberfläche: Geheimes nur als „gespeichert“, bei Adressen zusätzlich der Rechnername."""
    return dict({k: v for k, v in settings.items() if k not in SECRET}, **{k+'_da': bool(settings[k]) for k in SECRET}, teams_ziel=urlsplit(settings['teams_url']).hostname or '', webhook_ziel=urlsplit(settings['webhook_url']).hostname or '')


def active(settings):
    return [c for c in regeln.CHANNELS if settings[c+'_an']]


WORD = {'info': 'Hinweis', 'warnung': 'Warnung', 'alarm': 'Alarm'}


def compose(items, full):
    """(Betreff, Zeilen). Ohne „voll“ gehen nur Anzahl und Stufe hinaus, keine Namen von Produkten oder Lieferanten."""
    top = max((i['level'] for i in items), key=regeln.LEVELS.index)
    subject = 'Lagebild: {}'.format(WORD[top] if len(items) == 1 else '{} neue Hinweise, höchste Stufe {}'.format(len(items), WORD[top]))
    if not full:
        return subject, ['{}: {}'.format(WORD[level], sum(i['level'] == level for i in items)) for level in reversed(regeln.LEVELS) if any(i['level'] == level for i in items)]+['Einzelheiten stehen in Lagebild unter „Hinweise“.']
    lines = ['{}{}: {}{}'.format('Eskalation, ' if i.get('stage') == 2 else '', WORD[i['level']], i['title'], ' – '+i['text'] if i['text'] else '') for i in items[:20]]
    return subject, lines+(['Weitere {} Hinweise stehen in Lagebild.'.format(len(items)-20)] if len(items) > 20 else [])


def mail(settings, subject, lines):
    """Lehnt der Server nur einzelne Empfänger ab, ist die Nachricht verschickt. Zurück kommt dann ein Hinweis ohne die Adressen."""
    message = EmailMessage()
    message['Subject'], message['From'], message['To'] = subject, settings['email_von'], ', '.join(recipients(settings['email_an_wen']))
    message['Date'], message['Message-ID'] = formatdate(), make_msgid(domain=settings['email_von'].rsplit('@', 1)[1])
    message.set_content('\n'.join(lines)+'\n')
    try:
        context = ssl.create_default_context()
        kind = smtplib.SMTP_SSL if settings['email_schutz'] == 'tls' else smtplib.SMTP
        with kind(settings['email_host'], settings['email_port'], timeout=20, **(dict(context=context) if settings['email_schutz'] == 'tls' else {})) as server:
            if settings['email_schutz'] == 'starttls':
                server.starttls(context=context)
            if settings['email_name']:
                try:
                    server.login(settings['email_name'], settings['email_passwort'])
                except UnicodeError:
                    # Die ursprüngliche Meldung enthielte das Passwort.
                    raise SendError('Name oder Passwort enthalten Zeichen, die der Mailserver nicht annimmt') from None
            refused = server.send_message(message)
    except smtplib.SMTPAuthenticationError:
        raise SendError('Der Mailserver lehnt Name oder Passwort ab') from None
    except ssl.SSLError:
        raise SendError('Die verschlüsselte Verbindung zum Mailserver kam nicht zustande') from None
    except smtplib.SMTPException as exc:
        raise SendError('Der Mailserver meldet einen Fehler ({})'.format(type(exc).__name__)) from None
    except OSError:
        raise SendError('Der Mailserver ist nicht erreichbar') from None
    return 'Der Mailserver lehnt {} von {} Empfängern ab'.format(len(refused), len(recipients(settings['email_an_wen']))) if refused else ''


def post(url, body, headers=()):
    """Adresse und Inhalt gehen über die Standardeingabe an curl, damit sie nicht in der Prozessliste stehen. Weiterleitungen folgt es nicht."""
    config = ['url = '+ki.quoted(url), 'header = "Content-Type: application/json"', *('header = '+ki.quoted(h) for h in headers), 'data-binary = '+ki.quoted(body)]
    direct = ['--noproxy', '*'] if urlsplit(url).scheme == 'http' else []
    done = subprocess.run(['curl', '-q', *direct, '-sS', '--globoff', '--proto', '=http,https', '--connect-timeout', '10', '--max-time', '30', '-o', '/dev/null', '--write-out', '%{http_code}', '--config', '-'],
                          input='\n'.join(config).encode(), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    if done.returncode:
        raise SendError({6: 'Server nicht gefunden', 7: 'Keine Verbindung', 28: 'Zeitüberschreitung', 35: 'TLS-Fehler', 60: 'Zertifikat ungültig'}.get(done.returncode, 'Übertragungsfehler {}'.format(done.returncode)))
    code = int(done.stdout or 0)
    if not 200 <= code < 300:
        raise SendError('Der Empfänger antwortet mit HTTP {}'.format(code))


def send(channel, settings, items, stamp):
    subject, lines = compose(items, settings['voll'])
    if channel == 'email':
        return mail(settings, subject, lines)
    if channel == 'teams':
        blocks = [dict(type='TextBlock', text=subject, weight='Bolder', size='Medium', wrap=True), *(dict(type='TextBlock', text=re.sub(r'([\\*_\[\]()`~#])', r'\\\1', line), wrap=True) for line in lines)]
        card = {'$schema': 'http://adaptivecards.io/schemas/adaptive-card.json', 'type': 'AdaptiveCard', 'version': '1.4', 'body': blocks}
        return post(settings['teams_url'], json.dumps(dict(type='message', attachments=[dict(contentType='application/vnd.microsoft.card.adaptive', contentUrl=None, content=card)])))
    entries = [{k: i[k] for k in ('id', 'level', 'title', 'text', 'created')} if settings['voll'] else {k: i[k] for k in ('id', 'level', 'created')} for i in items]
    body = json.dumps(dict(source='lagebild', sent=stamp, subject=subject, alerts=entries))
    secret = settings['webhook_geheimnis']
    return post(settings['webhook_url'], body, ['X-Lagebild-Signature: sha256='+hmac.new(secret.encode(), body.encode(), hashlib.sha256).hexdigest()] if secret else [])
