"""Tests für Benachrichtigungen: Regeln, Ruhezeiten, Entdoppelung, Versand und Rechte."""
import copy
import datetime as dt
import http.server
import json
import threading
import unittest
from unittest.mock import patch

import app
import melden
import regeln
from test_lagebild import Web

LANDS = set(app.WORLD)
UTC = dt.timezone.utc


def rule(*groups, **extra):
    return dict(dict(name='Regel', gruppen=[[dict(feld=f, op=op, wert=v) for f, op, v in g] for g in groups]), **extra)


class RuleTest(unittest.TestCase):
    def hits(self, facts, *groups):
        return regeln.matches(regeln.check(rule(*groups), LANDS), facts)

    def test_and_or(self):
        facts = dict(cvss=9.8, epss=75.0, watchlist=['treffer'], land=['DEU'], angriffsart=['Ransomware', 'Phishing'])
        self.assertTrue(self.hits(facts, [('cvss', 'ab', 9), ('epss', 'ab', 70)]))
        self.assertFalse(self.hits(facts, [('cvss', 'ab', 9), ('epss', 'ab', 80)]), 'UND')
        self.assertTrue(self.hits(facts, [('cvss', 'ab', 9), ('epss', 'ab', 80)], [('land', 'ist', 'DACH')]), 'ODER')
        self.assertTrue(self.hits(facts, [('angriffsart', 'ist', 'Phishing'), ('land', 'nicht', 'USA')]))
        self.assertFalse(self.hits(facts, [('watchlist', 'ist', 'bestaetigt')]))

    def test_missing_never_matches(self):
        for c in (('cvss', 'ab', 0), ('cvss', 'bis', 10), ('land', 'nicht', 'DEU'), ('branche', 'nicht', 'Banken'), ('eigene_stufe', 'bis', 100), ('stichwort', 'enthaelt', 'abc')):
            self.assertFalse(self.hits(dict(cvss=None, land=[], branche=[]), [c]), c)

    def test_templates(self):
        for t in regeln.templates():
            self.assertEqual(regeln.check(copy.deepcopy(t), LANDS)['name'], t['name'])

    def test_rejects(self):
        ok = [('cvss', 'ab', 9)]
        for bad in (None, {}, rule(), rule([]), rule(ok, name=''), rule(ok, fremd=1), rule(ok, stufe='x'), rule(ok, kanaele=['sms']), rule(ok, takt='x'), rule(ok, aktiv=1), rule(ok, eskalation=dict(stunden=-1, kanaele=[])), rule([('x', 'ab', 1)]), rule([('cvss', 'ist', 1)]),
                    rule([('cvss', 'ab', 11)]), rule([('cvss', 'ab', True)]), rule([('cvss', 'ab', float('nan'))]), rule([('land', 'ist', 'XXX')]), rule([('branche', 'ist', 'X')]), rule([('stichwort', 'enthaelt', 'a')]), rule([('eigene_stufe', 'ab', 80), ('cvss', 'ab', 9)]), rule(*[ok]*11)):
            with self.assertRaises(ValueError, msg=str(bad)[:120]):
                regeln.check(bad, LANDS)


class TimeTest(unittest.TestCase):
    night = dict(melden.DEFAULTS, ruhe=True)

    def at(self, *when):
        return dt.datetime(*when, tzinfo=UTC)

    def test_local_time(self):
        self.assertEqual(regeln.local(self.at(2026, 1, 15, 12), 'MEZ').hour, 13)
        self.assertEqual(regeln.local(self.at(2026, 7, 15, 12), 'MEZ').hour, 14)
        self.assertEqual((regeln.local(self.at(2026, 3, 29, 0, 59), 'MEZ').hour, regeln.local(self.at(2026, 3, 29, 1), 'MEZ').hour), (1, 3))
        self.assertEqual((regeln.local(self.at(2026, 10, 25, 0, 59), 'MEZ').hour, regeln.local(self.at(2026, 10, 25, 1), 'MEZ').hour), (2, 2))
        self.assertEqual(regeln.local(self.at(2026, 7, 15, 12), 'WEZ').hour, 13)

    def test_quiet_over_midnight(self):
        plain, alarm = regeln.check(rule([('cvss', 'ab', 9)]), LANDS), regeln.check(rule([('cvss', 'ab', 9)], stufe='alarm'), LANDS)
        late = self.at(2026, 1, 15, 22, 30)
        self.assertEqual(regeln.due(late, plain, self.night), self.at(2026, 1, 16, 6))
        self.assertEqual(regeln.due(late, alarm, self.night), late)
        self.assertEqual(regeln.due(late, alarm, dict(self.night, alarm=False)), self.at(2026, 1, 16, 6))
        noon = self.at(2026, 1, 15, 12)
        self.assertEqual(regeln.due(noon, plain, self.night), noon)

    def test_digest(self):
        daily = regeln.check(rule([('cvss', 'ab', 9)], takt='taeglich', stufe='alarm'), LANDS)
        self.assertEqual(regeln.due(self.at(2026, 1, 15, 12), daily, self.night), self.at(2026, 1, 16, 7))


class SettingsTest(unittest.TestCase):
    mail = dict(email_an=True, email_host='mail.example', email_von='a@example.org', email_an_wen='b@example.org, c@example.org', email_passwort='pst-4711')

    def test_secrets_stay_hidden(self):
        settings = melden.update(melden.DEFAULTS, dict(self.mail, teams_an=True, teams_url='https://teams.example/hook?sig=pst-4711'))
        self.assertNotIn('4711', json.dumps(melden.shown(settings)))
        self.assertEqual(melden.shown(settings)['teams_ziel'], 'teams.example')
        self.assertEqual(melden.update(settings, dict(email_passwort=''))['email_passwort'], 'pst-4711')
        with self.assertRaises(ValueError):
            melden.update(settings, dict(email_host='anderer.example'))
        self.assertEqual(melden.update(settings, dict(vergessen='email'))['email_passwort'], '')

    def test_rejects(self):
        for bad in (dict(email_an=True), dict(self.mail, email_schutz='keine'), dict(self.mail, email_von='a\nBcc: x@y.z'), dict(self.mail, email_an_wen='x'), dict(teams_an=True, teams_url='http://teams.example/x'), dict(webhook_url='https://a:b@x.example/'), dict(webhook_url='file:///etc/passwd'),
                    dict(von='25:00'), dict(ruhe=True, von='08:00', bis='08:00'), dict(zone='X'), dict(stunde=0), dict(stunde=True), dict(fremd=1), dict(ruhe='ja')):
            with self.assertRaises(ValueError, msg=str(bad)):
                melden.update(melden.DEFAULTS, bad)

    def test_short_form_names_nothing(self):
        items = [dict(id=1, level='alarm', title='Geheimes Produkt', text='Lieferant X', created='')]
        self.assertNotIn('Geheim', str(melden.compose(items, False)))
        self.assertIn('Geheimes Produkt', str(melden.compose(items, True)))


class AlertTest(Web):
    def setUp(self):
        super().setUp()
        with app.database() as db:
            for source in app.SOURCES:
                db.execute('INSERT OR REPLACE INTO fetches VALUES(?,?,NULL,?,NULL)', (source, app.now(), app.now()))
        self.add('CVE-2025-1000')

    def add(self, *ids):
        self.nvd(*(dict(id=i, metrics=self.score(9.8)) for i in ids))

    def send(self, path, data, cookie=None):
        code, body, _ = self.call('POST', path, json.dumps(data), Origin='http://'+self.host, Cookie=cookie or self.local)
        return code, json.loads(body)

    def alerts(self):
        return json.loads(self.call('GET', '/hinweise')[1])

    def test_each_hit_once_and_no_flood(self):
        saved = self.send('/regeln/speichern', rule([('cvss', 'ab', 9)]))[1]
        self.assertEqual(saved['known'], 1, 'Vorhandenes gilt als bekannt')
        app.check_rules()
        self.assertEqual(self.alerts()['open'], 0)
        self.add('CVE-2025-1001')
        for _ in range(3):
            app.check_rules()
        self.assertEqual([r['cve'] for r in self.alerts()['rows']], ['CVE-2025-1001'])
        self.add(*('CVE-2025-2{:03}'.format(n) for n in range(40)))
        app.check_rules()
        rows = self.alerts()['rows']
        self.assertEqual((len(rows), rows[0]['title']), (1+regeln.FLOOD, '31 weitere Treffer dieser Regel'))

    def test_level_rule_rearms(self):
        self.send('/regeln/speichern', rule([('eigene_stufe', 'ab', 80)]))
        level = dict(score=85)
        with patch.object(app, 'load_risks', lambda: dict(level=level, facts=[])):
            for score, wanted in ((85, 1), (90, 1), (50, 1), (81, 2), (None, 2)):
                level['score'] = score
                app.changed()
                app.check_rules()
                self.assertEqual(self.alerts()['open'], wanted, score)

    def test_level_or_item(self):
        self.send('/regeln/speichern', rule([('eigene_stufe', 'ab', 80)], [('cvss', 'ab', 9)]))
        fact = lambda n: ('cve '+n, dict(cvss=9.8, relevanz=50), n, n, '')
        with patch.object(app, 'load_risks', lambda: dict(level=dict(score=85), facts=[fact('CVE-2025-7')])):
            app.changed()
            app.check_rules()
            self.assertEqual({r['cve'] for r in self.alerts()['rows']}, {None, 'CVE-2025-7'}, 'Eine hohe Stufe verdeckt keine einzelne Meldung')

    def test_escalation_waits_for_the_morning(self):
        settings = dict(melden.DEFAULTS, webhook_an=True, webhook_url='http://127.0.0.1:9/', ruhe=True, von='00:00', bis='23:59', zone='UTC')
        app.ki.save(app.DB, settings, melden.NAME)
        self.send('/regeln/speichern', rule([('cvss', 'ab', 9)], kanaele=['webhook'], eskalation=dict(stunden=1, kanaele=['webhook'])))
        self.add('CVE-2025-1001')
        app.check_rules()
        self.sql("UPDATE alerts SET created='2025-01-01T00:00:00Z'")
        with app.database() as db:
            app.escalate(db, settings)
        self.assertEqual(self.sql('SELECT stage FROM deliveries'), [(1,)], 'Erst die Nachricht, dann die Eskalation')
        self.sql("UPDATE deliveries SET state='gesendet',due='2025-01-01T00:00:00Z'")
        with app.database() as db:
            app.escalate(db, settings)
        late = self.sql('SELECT due FROM deliveries WHERE stage=2')[0][0]
        self.assertFalse(regeln.quiet(dt.datetime.strptime(late, '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=UTC), settings))

    def test_password_never_reaches_the_log(self):
        class Server:
            def __init__(self, *args, **kwargs):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *args):
                pass

            def login(self, name, password):
                ('\0'+name+'\0'+password).encode('ascii')

        app.ki.save(app.DB, dict(melden.DEFAULTS, email_an=True, email_host='localhost', email_schutz='keine', email_name='x', email_passwort='Müller-4711', email_von='a@b.example', email_an_wen='c@d.example'), melden.NAME)
        with app.database() as db:
            db.execute("INSERT INTO alerts(rule,rule_name,level,title,created) VALUES(1,'r','info','t',?)", (app.now(),))
            db.execute("INSERT INTO deliveries(alert,channel,stage,due,state) VALUES(1,'email',1,'2025-01-01','offen')")
        with patch.object(melden.smtplib, 'SMTP', Server), patch('builtins.print') as out:
            app.deliver()
        self.assertNotIn('4711', str(out.call_args_list))
        self.assertEqual(self.sql('SELECT error FROM deliveries'), [('Name oder Passwort enthalten Zeichen, die der Mailserver nicht annimmt',)])

    def test_try_sends_nothing(self):
        code, result = self.send('/regeln/probe', rule([('cvss', 'ab', 9)]))
        self.assertEqual((code, result['total'], self.alerts()['rules'], self.alerts()['open']), (200, 1, [], 0))

    def test_delivery(self):
        got = []

        class Receiver(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                got.append((self.headers, json.loads(self.rfile.read(int(self.headers['Content-Length'])))))
                self.send_response(500 if len(got) == 1 else 200)
                self.end_headers()

            def log_message(self, *args):
                pass

        server = http.server.HTTPServer(('127.0.0.1', 0), Receiver)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.assertEqual(self.send('/melden', dict(webhook_an=True, webhook_url='http://127.0.0.1:{}/x'.format(server.server_port), webhook_geheimnis='schluessel'))[0], 200)
        self.send('/regeln/speichern', rule([('cvss', 'ab', 9)], kanaele=['webhook', 'email'], eskalation=dict(stunden=1, kanaele=['webhook'])))
        self.add('CVE-2025-1001', 'CVE-2025-1002')
        app.check_rules()
        app.deliver()
        self.assertEqual(self.sql('SELECT channel,state,error FROM deliveries'), [('webhook', 'offen', 'Der Empfänger antwortet mit HTTP 500')]*2, 'Nur eingeschaltete Kanäle')
        app.deliver()
        self.assertEqual(len(got), 1, 'Ein neuer Versuch wartet')
        self.sql("UPDATE deliveries SET due='2025-01-01'")
        app.deliver()
        self.assertEqual((len(got), len(got[1][1]['alerts']), self.sql("SELECT count(*) FROM deliveries WHERE state='gesendet'")), (2, 2, [(2,)]), 'Beide Hinweise in einer Nachricht')
        self.assertTrue(got[1][0]['X-Lagebild-Signature'].startswith('sha256='))
        self.assertNotIn('title', got[1][1]['alerts'][0], 'Ohne Freigabe gehen keine Einzelheiten hinaus')
        first = self.alerts()['rows'][-1]['id']
        self.send('/hinweise/erledigt', dict(id=first))
        self.sql("UPDATE alerts SET created='2025-01-01T00:00:00Z'")
        for _ in range(2):
            app.deliver()
        self.assertEqual((len(got), [a['id'] for a in got[2][1]['alerts']]), (3, [first+1]), 'Nur Unbestätigtes eskaliert, und nur einmal')
        self.assertNotIn('schluessel', self.call('GET', '/hinweise')[1].decode())

    def test_rights(self):
        app.entra.save(app.DB, dict(app.entra.DEFAULTS, enabled=True, tenant='00000000-0000-0000-0000-000000000001', client='00000000-0000-0000-0000-000000000002', secret='geheim'))
        with app.database() as db:
            db.execute("INSERT INTO people VALUES('m@firma.example','mitglied','aktiv','oid-m','M',0,?,'x',NULL)", (app.now(),))
            member = 'lagebild_session='+app.open_session(db, 'm@firma.example', 'oid-m')
            db.execute("INSERT INTO alerts(rule,rule_name,level,title,created) VALUES(1,'r','info','t',?)", (app.now(),))
        for path in ('/regeln/speichern', '/regeln/loeschen', '/regeln/probe', '/melden', '/melden/test'):
            self.assertEqual(self.send(path, rule([('cvss', 'ab', 9)]), member)[0], 403, path)
        page = json.loads(self.call('GET', '/hinweise', Cookie=member)[1])
        self.assertEqual((page['settings'], page['open']), (None, 1))
        self.assertEqual(self.send('/hinweise/erledigt', dict(id=1), member)[0], 200)
        self.assertEqual(self.send('/hinweise/erledigt', dict(id=1), member)[0], 400)
        self.assertEqual(self.call('GET', '/hinweise', Cookie='')[0], 401)

    def test_change_and_delete(self):
        saved = self.send('/regeln/speichern', rule([('cvss', 'ab', 9)]))[1]
        known = self.alerts()['rules'][0]
        self.assertEqual(self.send('/regeln/speichern', dict(rule([('cvss', 'ab', 5)]), id=saved['id'], changed='alt'))[0], 409)
        self.assertEqual(self.send('/regeln/speichern', dict(rule([('cvss', 'ab', 5)]), id=saved['id'], changed=known['changed']))[0], 200)
        self.assertEqual(self.send('/regeln/loeschen', dict(id=saved['id']))[0], 200)
        self.assertEqual((self.alerts()['rules'], self.sql('SELECT count(*) FROM reported')), ([], [(0,)]))
        self.assertEqual(self.send('/melden/test', dict(kanal='email'))[0], 400, 'Nicht eingerichtet')


if __name__ == '__main__':
    unittest.main()
