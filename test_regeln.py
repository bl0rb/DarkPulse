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
import sprache
from test_lagebild import Web, browser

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

    def test_late_answer_does_not_replace_newer(self):
        found = browser("""
         const open=[];answer=()=>new Promise((done,lost)=>open.push({done,lost}));page='hinweise';let drawn=0;alertDraw=()=>{drawn++}
         const all=[alertPage(),alertPage(),alertPage()];await rest();open[2].done({data:{n:3}});await rest();open[0].done({data:{n:1}});open[1].lost(Error('zu spät'));await Promise.all(all)
         show([N.info.n,drawn,$('notice').textContent])""")
        self.assertEqual(found, [3, 1, ''])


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

    def test_encoded_host_is_refused(self):
        for host in ('hooks%2eexample%2ecom', '8%2e8%2e8%2e8', 'hooks;example'):
            with self.assertRaises(ValueError, msg=host):
                melden.update(melden.DEFAULTS, dict(webhook_url='http://'+host+'/x'))
        self.assertEqual(melden.update(melden.DEFAULTS, dict(webhook_url='http://web_hook-1/x?sig=%2e'))['webhook_url'], 'http://web_hook-1/x?sig=%2e')

    def test_mail_headers(self):
        with patch.object(melden.smtplib, 'SMTP') as server:
            connection = server.return_value.__enter__.return_value
            connection.send_message.return_value = {}
            melden.mail(melden.update(melden.DEFAULTS, self.mail), 'Betreff', ['Text'])
        message = connection.send_message.call_args[0][0]
        self.assertLess(abs((message['Date'].datetime.replace(tzinfo=UTC)-dt.datetime.now(UTC)).total_seconds()), 60)
        self.assertRegex(message['Message-ID'], r'^<[^@\s]+@example\.org>$')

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

    def test_level_rule_waits_for_data(self):
        self.send('/regeln/speichern', rule([('eigene_stufe', 'ab', 80)]))
        self.send('/regeln/speichern', rule([('weltweite_stufe', 'ab', 80)]))
        level, world = dict(score=None), [None]
        with patch.object(app, 'load_risks', lambda: dict(level=level, facts=[])), patch.object(app, 'world_score', lambda: world[0]):
            for own, everywhere, wanted in ((85, 85, 2), (None, None, 2), (85, 85, 2), (50, None, 2), (85, 85, 3), (None, 50, 3), (85, 85, 4)):
                level['score'], world[0] = own, everywhere
                app.changed()
                app.check_rules()
                self.assertEqual(self.alerts()['open'], wanted, (own, everywhere))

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

    def queue(self, *channels, level='warnung', stage=1):
        """Ein Hinweis der ersten Regel, dessen Nachricht auf diesen Kanälen fällig ist."""
        with app.database() as db:
            number = db.execute("INSERT INTO alerts(rule,rule_name,level,title,text,created) VALUES(1,'r',?,'t','',?)", (level, app.now(-5))).lastrowid
            db.executemany("INSERT INTO deliveries(alert,channel,stage,due,state) VALUES(?,?,?,?,'offen')", ((number, c, stage, app.now(-5)) for c in channels))
        return number

    def night(self, start, end, **extra):
        """Ruhezeit zwischen zwei Zeitpunkten, in Minuten ab jetzt. Zurück kommt ihr Ende."""
        clock = lambda minutes: app.now(minutes)[11:16]
        settings = dict(melden.DEFAULTS, webhook_an=True, webhook_url='http://127.0.0.1:9/', ruhe=True, von=clock(start), bis=clock(end), zone='UTC', **extra)
        app.ki.save(app.DB, settings, melden.NAME)
        return settings['bis']

    def test_quiet_hours_hold_what_is_already_waiting(self):
        end = self.night(-60, 60)
        plain, alarm = self.queue('webhook'), self.queue('webhook', level='alarm')
        with patch.object(melden, 'send', return_value=None) as send:
            app.deliver()
            self.assertEqual([[i['id'] for i in c[0][2]] for c in send.call_args_list], [[alarm]], 'Nur der Alarm darf nachts hinaus')
            (state, due, tries), = self.sql('SELECT state,due,tries FROM deliveries WHERE alert=?', plain)
            self.assertEqual((state, due[11:16], tries), ('offen', end, 0))
            self.night(-60, 60, alarm=False)
            self.queue('webhook', level='alarm')
            app.deliver()
            self.assertEqual(send.call_count, 1, 'Ohne Ausnahme wartet auch der Alarm')

    def test_retry_waits_for_the_end_of_quiet_hours(self):
        self.night(5, 60)
        self.queue('webhook')
        with patch.object(melden, 'send', side_effect=melden.SendError('Keine Verbindung')) as send:
            app.deliver()
            self.assertEqual((send.call_count, self.sql('SELECT tries FROM deliveries')), (1, [(1,)]))
            end = self.night(-5, 60)
            self.sql('UPDATE deliveries SET due=?', app.now(-1))
            app.deliver()
        self.assertEqual(send.call_count, 1)
        self.assertEqual([(s, d[11:16], t) for s, d, t in self.sql('SELECT state,due,tries FROM deliveries')], [('offen', end, 1)])

    def test_digest_in_quiet_hours(self):
        self.send('/regeln/speichern', rule([('cvss', 'ab', 9)], takt='taeglich', kanaele=['webhook']))
        self.queue('webhook')
        with patch.object(melden, 'send', return_value=None) as send:
            self.night(-60, 60, sammel=app.now(120)[11:16])
            app.deliver()
            self.assertEqual(send.call_count, 0, 'Verspätet wartet auch die Zusammenfassung')
            self.sql('UPDATE deliveries SET due=?', app.now(-5))
            self.night(-60, 60, sammel=app.now(-5)[11:16])
            app.deliver()
            self.assertEqual(send.call_count, 1, 'Liegt ihre eigene Uhrzeit in der Ruhezeit, geht sie hinaus')

    def test_escalation_ignores_inactive_channels(self):
        app.ki.save(app.DB, dict(melden.DEFAULTS, teams_an=True, teams_url='https://teams.example/x'), melden.NAME)
        self.send('/regeln/speichern', rule([('cvss', 'ab', 9)], kanaele=['webhook', 'teams'], eskalation=dict(stunden=1, kanaele=['teams'])))
        off, both, later = self.queue('webhook'), self.queue('webhook', 'teams'), self.queue('webhook')
        self.sql("UPDATE deliveries SET due=? WHERE channel='teams' OR alert=?", app.now(300), later)
        self.sql("UPDATE alerts SET created='2025-01-01T00:00:00Z'")
        with patch.object(melden, 'send', return_value=None):
            app.deliver()
        self.assertEqual(self.sql('SELECT alert FROM deliveries WHERE stage=2 ORDER BY alert'), [(off,), (later,)], 'Nur ein eingeschalteter Kanal hält die Eskalation auf')
        self.assertEqual(self.sql("SELECT count(*) FROM deliveries WHERE channel='webhook' AND state='offen'"), [(3,)])

    def test_confirmed_alert_is_not_escalated(self):
        app.ki.save(app.DB, dict(melden.DEFAULTS, webhook_an=True, webhook_url='http://127.0.0.1:9/'), melden.NAME)
        first, second, third = self.queue('webhook'), self.queue('webhook', stage=2), self.queue('webhook', stage=2)
        self.sql('UPDATE alerts SET done=? WHERE id=?', app.now(), third)
        with patch.object(melden, 'send', return_value=None) as send:
            app.deliver()
            self.assertEqual([i['id'] for i in send.call_args[0][2]], [first, second], 'Bestätigtes geht nicht an die zweite Stufe')
        one, plain, rest = self.queue('webhook', stage=2), self.queue('webhook'), self.queue('webhook', stage=2)
        still = lambda: [n for n, in self.sql("SELECT alert FROM deliveries WHERE state='offen' AND alert>? ORDER BY alert", third)]
        self.send('/hinweise/erledigt', dict(id=one))
        self.assertEqual(still(), [plain, rest])
        self.send('/hinweise/erledigt', dict(all=True))
        self.assertEqual(still(), [], 'Auch die erste Nachricht entfällt')
        self.assertEqual({(s['stage'], s['state']) for r in self.alerts()['rows'] if r['id'] in (one, plain, rest) for s in r['sent']}, {(1, 'entfallen'), (2, 'entfallen')})

    def states(self):
        """Was auf der Seite bei den Hinweisen steht: (Hinweis, Kanal, Stufe) -> Zustand."""
        return {(r['id'], s['channel'], s['stage']): s['state'] for r in self.alerts()['rows'] for s in r['sent']}

    def test_switched_off_channel_drops_what_waits(self):
        both = dict(melden.DEFAULTS, teams_an=True, teams_url='https://teams.example/x', webhook_an=True, webhook_url='http://127.0.0.1:9/alt')
        app.ki.save(app.DB, both, melden.NAME)
        now, digest = self.queue('webhook', 'teams'), self.queue('webhook')
        self.sql('UPDATE deliveries SET due=? WHERE alert=?', app.now(600), digest)
        self.assertEqual(self.send('/melden', dict(webhook_url='http://127.0.0.1:9/neu', stunde=30))[0], 200)
        self.assertEqual(set(self.states().values()), {'offen'}, 'Eine andere Adresse schaltet nichts aus')
        self.assertEqual(self.send('/melden', dict(webhook_an=False))[0], 200)
        self.assertEqual(self.states(), {(now, 'webhook', 1): 'entfallen', (now, 'teams', 1): 'offen', (digest, 'webhook', 1): 'entfallen'})
        self.assertEqual(self.send('/melden', dict(webhook_an=True))[0], 200)
        self.sql('UPDATE deliveries SET due=?', app.now(-5))
        with patch.object(melden, 'send', return_value=None) as send:
            app.deliver()
        self.assertEqual([(c[0][0], [i['id'] for i in c[0][2]]) for c in send.call_args_list], [('teams', [now])], 'Nach dem Einschalten kommt nichts Altes')
        self.queue('teams')
        self.assertEqual(self.send('/melden', dict(vergessen='teams'))[0], 200)
        self.assertNotIn('offen', self.states().values(), 'Ein gelöschter Kanal ist auch aus')

    def test_old_waiting_messages_are_not_sent_after_switching_on(self):
        """Vor dieser Fassung blieb Wartendes liegen, wenn sein Kanal ausgeschaltet oder der Hinweis bestätigt wurde."""
        app.ki.save(app.DB, dict(melden.DEFAULTS, teams_an=True, teams_url='https://teams.example/x'), melden.NAME)
        old, done = self.queue('webhook'), self.queue('teams')
        self.sql('UPDATE alerts SET done=? WHERE id=?', app.now(), done)
        self.assertEqual(set(self.states().values()), {'entfallen'})
        self.send('/melden', dict(webhook_an=True, webhook_url='http://127.0.0.1:9/'))
        with patch.object(melden, 'send', return_value=None) as send:
            app.deliver()
        self.assertEqual((send.call_count, self.states()[old, 'webhook', 1]), (0, 'entfallen'))

    def test_dropped_message_does_not_hold_up_the_escalation(self):
        app.ki.save(app.DB, dict(melden.DEFAULTS, teams_an=True, teams_url='https://teams.example/x', webhook_an=True, webhook_url='http://127.0.0.1:9/'), melden.NAME)
        self.send('/regeln/speichern', rule([('cvss', 'ab', 9)], kanaele=['webhook'], eskalation=dict(stunden=1, kanaele=['teams'])))
        number = self.queue('webhook')
        self.sql("UPDATE deliveries SET due=?", app.now(600))
        self.sql("UPDATE alerts SET created='2025-01-01T00:00:00Z'")
        self.send('/melden', dict(webhook_an=False))
        with patch.object(melden, 'send', return_value=None) as send:
            app.deliver()
        self.assertEqual([(c[0][0], [i['id'] for i in c[0][2]]) for c in send.call_args_list], [('teams', [number])])

    def test_missed_escalation_is_not_sent_after_switching_on(self):
        """Lief die Frist ab, während der Kanal aus war, bekäme ein neuer Empfänger sonst alles Unbestätigte der letzten Monate."""
        app.ki.save(app.DB, dict(melden.DEFAULTS, webhook_an=True, webhook_url='http://127.0.0.1:9/'), melden.NAME)
        self.send('/regeln/speichern', rule([('cvss', 'ab', 9)], kanaele=['webhook'], eskalation=dict(stunden=1, kanaele=['webhook'])))
        old = self.queue('webhook')
        self.send('/melden', dict(webhook_an=False))
        self.sql("UPDATE alerts SET created='2025-01-01T00:00:00Z'")
        fresh = self.queue()
        self.send('/melden', dict(webhook_an=True))
        with patch.object(melden, 'send', return_value=None) as send:
            app.deliver()
            self.assertEqual(send.call_count, 0)
            self.sql("UPDATE alerts SET created='2025-01-01T00:00:00Z' WHERE id=?", fresh)
            app.deliver()
            self.assertEqual([[i['id'] for i in c[0][2]] for c in send.call_args_list], [[fresh]], 'Was erst jetzt fällig wird, geht hinaus')
        self.assertEqual(self.states()[old, 'webhook', 2], 'entfallen')

    def test_failed_attempt_does_not_revive_a_dropped_message(self):
        app.ki.save(app.DB, dict(melden.DEFAULTS, webhook_an=True, webhook_url='http://127.0.0.1:9/'), melden.NAME)
        self.queue('webhook')

        def fail(*args):
            self.send('/melden', dict(webhook_an=False))
            raise melden.SendError('Keine Verbindung')

        with patch.object(melden, 'send', fail):
            app.deliver()
        self.assertEqual(self.sql('SELECT state,tries FROM deliveries'), [('entfallen', 0)])

    def test_page_names_dropped_messages(self):
        found = browser("""
         show(h('p',null,alertLine({id:1,title:'t',rule_name:'r',created:'2025-01-30T00:00:00Z',level:'info',sent:[{channel:'webhook',stage:1,state:'entfallen'}]})).textContent)""")
        self.assertIn('Webhook: entfallen', found)
        self.assertEqual(sprache.english('entfallen'), 'dropped')

    def test_changed_channel_counts_at_once(self):
        ready = dict(melden.DEFAULTS, voll=True, email_an=True, teams_an=True, teams_url='https://teams.example/x', webhook_an=True, webhook_url='http://127.0.0.1:9/')
        app.ki.save(app.DB, ready, melden.NAME)
        self.queue('email', 'teams', 'webhook')
        got = []

        def send(channel, settings, items, stamp):
            got.append((channel, settings['voll']))
            app.ki.save(app.DB, dict(ready, voll=False, webhook_an=False, webhook_url=''), melden.NAME)

        with patch.object(melden, 'send', send):
            app.deliver()
        self.assertEqual(got, [('email', True), ('teams', False)])

    def test_refused_recipient_is_reported(self):
        app.ki.save(app.DB, dict(melden.DEFAULTS, email_an=True, email_host='localhost', email_schutz='keine', email_von='a@b.example', email_an_wen='c@d.example, weg@d.example'), melden.NAME)
        self.queue('email')
        note = 'Der Mailserver lehnt 1 von 2 Empfängern ab'
        with patch.object(melden.smtplib, 'SMTP') as server:
            server.return_value.__enter__.return_value.send_message.return_value = {'weg@d.example': (550, b'weg@d.example unbekannt')}
            app.deliver()
            code, answer = self.send('/melden/test', dict(kanal='email'))
        self.assertEqual(self.sql('SELECT state,tries,error FROM deliveries'), [('gesendet', 1, note)], 'Ein neuer Versuch träfe die übrigen Empfänger doppelt')
        self.assertEqual((code, answer['error']), (400, note))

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
