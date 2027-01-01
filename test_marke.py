"""Tests für Personalisierung, Icon, bearbeitbare Prompts und den Zugang der macOS-App."""
import base64
import hashlib
import hmac
import json
import random
import re
import time
import unittest
from unittest.mock import patch

import app
import entra
import funktionen
import ki
import marke
from test_lagebild import Base, Web

BLUE = dict(seite='#0b1f33', flaeche='#12304d', text='#f2f6fa', akzent='#ffb000')
WHITE = dict(seite='#ffffff', flaeche='#f4f4f4', text='#1a1a1a', akzent='#c00000')
PNG = b'\x89PNG\r\n\x1a\n' + b'x' * 40
coded = lambda data: base64.b64encode(data).decode()


class ColourTest(unittest.TestCase):
    def test_everything_is_readable(self):
        """WCAG AA für jede Auswahl, die angenommen wird."""
        dice, known = random.Random(1), [BLUE, WHITE]
        while len(known) < 60:
            try:
                known.append(marke.check_colours({k: '#%06x' % dice.randrange(1 << 24) for k in marke.COLOURS}))
            except ValueError:
                pass
        for colours in known:
            c = marke.palette(colours)
            grounds = ('page', 'side', 'head', 'box', 'raised', 'inset')
            pairs = [*((t, g) for t in ('ink', 'muted') for g in (*grounds, 'hover', 'active')), *((t, g) for t in ('hint', 'link') for g in grounds), *((t, g) for t in marke.LIGHT for g in ('box', 'page')), ('primary-ink', 'primary'), ('primary-ink', 'primary-hover'), ('tip-ink', 'tip')]
            for text, ground in pairs:
                self.assertGreaterEqual(marke.contrast(c[text], c[ground]), 4.5, (colours, text, ground))
            for part, ground in (('accent', 'page'), ('accent', 'box'), ('off', 'box'), ('axis', 'box')):
                self.assertGreaterEqual(marke.contrast(c[part], c[ground]), 3, (colours, part, ground))

    def test_defines_all_colours(self):
        """Fehlte ein Wert, schiene Graphite durch."""
        names = lambda text: set(re.findall(r'--([\w-]+):', text))
        paper = re.search(r':root\[data-theme=paper\]\{(.*?)\}', (app.ROOT / 'style.css').read_text(encoding='utf-8'), re.S)[1]
        self.assertEqual(names(paper) - names(marke.css(WHITE)), set())
        self.assertIn('color-scheme:light', marke.css(WHITE))
        self.assertIn('color-scheme:dark', marke.css(BLUE))
        self.assertEqual(marke.css({}), '')

    def test_refused(self):
        for change in (dict(text='#335577'), dict(akzent='#12304d'), dict(akzent='red'), dict(akzent='#fff'), dict(akzent='#ffb000;}'), dict(mehr='#ffffff')):
            with self.subTest(change), self.assertRaises(ValueError):
                marke.check_colours(dict(BLUE, **change))

    def test_logo(self):
        for data, kind in ((PNG, 'image/png'), (b'\xff\xd8\xff\xe0', 'image/jpeg'), (b'RIFF1234WEBPVP8 ', 'image/webp'), (b'<?xml version="1.0"?>\n<!-- x -->\n<svg xmlns="x"/>', 'image/svg+xml')):
            self.assertEqual(marke.check_logo(coded(data))[0], kind)
        for value in ('', None, 'kein base64!', coded(b'GIF89a'), coded(b'<html><svg></svg></html>'), coded(PNG + b'x' * marke.MOST_LOGO)):
            with self.assertRaises(ValueError):
                marke.check_logo(value)


class IconTest(Web):
    def test_one_shape_for_every_design(self):
        self.assertEqual([p.name for p in (app.ROOT / 'icons').iterdir() if p.suffix == '.svg'], ['darkpulse.svg'])
        self.assertEqual(set(marke.ICON), set(funktionen.THEMES) - {'system', 'eigen'})
        shape = (app.ROOT / 'icons' / 'darkpulse.svg').read_text(encoding='utf-8')
        self.assertEqual(set(re.findall('#[0-9a-f]{6}', shape)), set(marke.ICON['graphite']))
        seen = set()
        for design, colours in marke.ICON.items():
            code, body, headers = self.call('GET', app.ICON + '?design=' + design, Cookie='')
            self.assertEqual((code, set(re.findall('#[0-9a-f]{6}', body.decode())), headers['Content-Type']), (200, set(colours), 'image/svg+xml; charset=utf-8'))
            seen.add(body)
        self.assertEqual(len(seen), len(marke.ICON))
        self.assertEqual(self.call('GET', app.ICON + '?design=%3Cscript%3E', Cookie='')[1].decode(), shape)


class BrandTest(Web):
    def send(self, path, data, **headers):
        code, body, _ = self.call('POST', path, json.dumps(data), Origin='http://' + self.host, **headers)
        return code, json.loads(body)

    def page(self, **headers):
        return self.call('GET', '/', **headers)[1].decode()

    def test_name_logo_and_colours(self):
        self.assertEqual(self.send('/marke/speichern', dict(name='<Muster> & Co', text='Nur für "uns"', farben=BLUE, logo=coded(PNG)))[0], 200)
        for page in (self.page(), self.page(Cookie='')):
            self.assertIn('&lt;Muster&gt; &amp; Co', page)
            self.assertNotIn('DarkPulse', page)
            self.assertNotIn('<Muster>', page)
        self.assertIn('<p class="greeting" translate="no">Nur für &quot;uns&quot;</p>', self.page(Cookie=''))
        self.assertIn('--accent:#ffb000', self.call('GET', '/marke.css', Cookie='')[1].decode())
        code, body, headers = self.call('GET', '/marke/logo', Cookie='')
        self.assertEqual((code, body, headers['Content-Type'].split(';')[0]), (200, PNG, 'image/png'))
        self.assertIn('sandbox', headers.get_all('Content-Security-Policy'))
        self.assertIn('#ffb000', self.call('GET', app.ICON + '?design=eigen', Cookie='')[1].decode())
        # Ohne Angabe zum Logo bleibt es, und wer kein Design gewählt hat, sieht die Firmenfarben.
        self.send('/marke/speichern', dict(name='Muster', text='', farben=BLUE))
        self.assertEqual(self.call('GET', '/marke/logo', Cookie='')[0], 200)
        self.assertEqual(json.loads(self.call('GET', '/einstellungen')[1])['data']['aussehen']['thema'], 'eigen')
        self.assertEqual(self.send('/einstellungen/speichern', dict(aussehen=dict(thema='graphite')))[1]['data']['aussehen']['thema'], 'graphite')
        self.assertEqual(self.send('/marke/speichern', dict(name='', text='', farben={}, logo=''))[0], 200)
        self.assertEqual((self.call('GET', '/marke/logo', Cookie='')[0], self.call('GET', '/marke.css', Cookie='')[1]), (404, b''))
        self.assertIn('DarkPulse', self.page(Cookie=''))

    def test_refused(self):
        self.assertEqual(self.send('/marke/speichern', dict(name='X'), Cookie='')[0], 401)
        for data in (dict(name='x' * 41), dict(name=7), dict(text='x' * 201), dict(name='X', farben=dict(BLUE, text='#12304d')), dict(name='X', logo=coded(b'GIF89a')), dict(name='X', mehr=1)):
            self.assertEqual(self.send('/marke/speichern', data)[0], 400, data)
        self.assertEqual(app.brand(), marke.DEFAULTS, 'Nach einem Fehler ist nichts gespeichert')
        with patch.object(app, 'session_user', return_value=dict(name='B', mail='b@firma.example', role=app.MEMBER, local=False, owner='x')):
            self.assertEqual(self.send('/marke/speichern', dict(name='X'))[0], 403)
            self.assertEqual(self.call('GET', '/ki/prompts')[0], 403)
            self.assertEqual(self.send('/ki/prompts/speichern', dict(teil='meldungen', text='X'))[0], 403)


class PromptTest(Base):
    def test_change_and_back(self):
        app.ai_prompt_save(dict(teil='meldungen', text='  Nur drei Sätze.\r\nAuf Englisch. '))
        app.ai_prompt_save(dict(teil=ki.GENERAL, text='Sei knapp.'))
        known = {p['part']: p for p in app.ai_prompts({})['prompts']}
        self.assertEqual(list(known), [ki.GENERAL, *app.AI_TASKS, app.PERSONAL])
        self.assertEqual((known['meldungen']['text'], known['meldungen']['own'], known['ransomware']['own']), ('Nur drei Sätze.\nAuf Englisch.', True, False))
        self.assertEqual(ki.system(ki.load(app.DB)), 'Sei knapp.\n' + ki.ALWAYS, 'Der Schutz vor fremden Anweisungen bleibt')
        app.ai_prompt_save(dict(teil='meldungen', text=''))
        app.ai_prompt_save(dict(teil=ki.GENERAL, text=ki.RULES))
        self.assertEqual(ki.load(app.DB)['prompts'], {})
        self.assertEqual(ki.DEFAULTS['prompts'], {})

    def test_only_changed_texts_are_made_again(self):
        sent = []
        ki.save(app.DB, dict(ki.DEFAULTS, enabled=True, url='https://api.example.com/v1', model='m'))
        with patch.object(ki, 'ask', side_effect=lambda s, prompt: sent.append(prompt) or 'Text.'), patch.object(app, 'start_ai'):
            app.summarize(ki.load(app.DB), False)
            self.assertEqual(len(sent), 4)
            app.ai_prompt_save(dict(teil='meldungen', text='Mein Auftrag.'))
            app.summarize(ki.load(app.DB), False)
            self.assertEqual((len(sent), sent[-1].startswith('Mein Auftrag.\n\nDaten')), (5, True))
            app.ai_prompt_save(dict(teil=ki.GENERAL, text='Sei knapp.'))
            app.summarize(ki.load(app.DB), False)
            self.assertEqual(len(sent), 9, 'Die Grundregeln betreffen alle')

    def test_settings_form_keeps_the_prompts(self):
        app.ai_prompt_save(dict(teil='meldungen', text='Mein Auftrag.'))
        form = dict(enabled=False, watch=False, url='', model='', key='')
        self.assertEqual(ki.update(ki.load(app.DB), form)['prompts'], dict(meldungen='Mein Auftrag.'))

    def test_refused(self):
        for data in (dict(teil='fremd', text='x'), dict(teil=['x'], text='x'), dict(teil='meldungen', text=5), dict(teil='meldungen', text='x' * 3001), dict(teil='meldungen', text='a\x00b'), dict(teil='meldungen')):
            with self.subTest(data), self.assertRaises(ValueError):
                app.ai_prompt_save(data)


class AppTest(Web):
    """Zugang der macOS-App: ohne Anmeldung, aber nur mit dem Beleg der App."""
    KEY = 'a' * 64

    def setUp(self):
        super().setUp()
        key = patch.object(app, 'APP_KEY', self.KEY)
        key.start()
        self.addCleanup(key.stop)

    def ticket(self, moment=None, salt='s1', key=KEY):
        moment = str(int(time.time()) if moment is None else moment)
        proof = hmac.new(key.encode(), (moment + '.' + salt).encode(), hashlib.sha256).hexdigest()
        return self.call('GET', '/login/app?zeit={}&zufall={}&beleg={}'.format(moment, salt, proof), Cookie='')

    def test_ticket(self):
        code, _, headers = self.ticket(salt='einmal')
        cookie = headers['Set-Cookie']
        self.assertEqual((code, headers['Location']), (303, '/'))
        self.assertGreater(int(re.search(r'Max-Age=(\d+)', cookie)[1]), 300*86400, 'Die App läuft oft wochenlang')
        me = json.loads(self.call('GET', '/einstellungen', Cookie=cookie.split(';')[0])[1])['person']
        self.assertEqual((me['admin'], me['app'], me['name']), (True, True, 'Chefin'), 'Ein früheres Konto behält Namen und Daten')
        self.assertEqual(self.ticket(salt='einmal')[0], 403, 'Ein Beleg gilt nur einmal')
        for wrong in (dict(salt='2', moment=time.time()//1-120), dict(salt='3', moment=int(time.time())+120), dict(salt='4', key='b' * 64), dict(salt='5', moment='abc')):
            self.assertEqual(self.ticket(**wrong)[0], 403, wrong)
        self.assertEqual(self.call('GET', '/login/app', Cookie='')[0], 403)

    def test_no_sign_in(self):
        code, body, _ = self.call('GET', '/', Cookie='')
        self.assertEqual((code, b'<form' in body), (401, False))
        for path in ('/login/lokal', '/login/einrichten', '/login/passwort', '/login/setup', '/login/off', '/login/ende', '/people'):
            self.assertEqual(self.call('POST', path, '{}', Origin='http://' + self.host)[0], 403, path)
        with patch.object(entra, 'load', return_value=dict(entra.DEFAULTS, enabled=True)):
            self.assertFalse(app.microsoft_on())
            self.assertEqual(self.call('GET', '/login')[0], 403)
        self.assertEqual(self.call('POST', '/marke/speichern', json.dumps(dict(name='X')), Origin='http://' + self.host)[0], 400)

    def test_start(self):
        app.app_prepare()
        self.assertEqual(self.call('GET', '/overview')[0], 401, 'Zugänge vom letzten Mal enden')
        with app.database() as db:
            self.assertEqual(app.account(db)['name'], 'Chefin')
            db.execute('DELETE FROM account')
        app.app_prepare()
        with app.database() as db:
            self.assertTrue(app.account(db)['name'])

    def test_server_has_no_such_door(self):
        with patch.object(app, 'APP_KEY', ''):
            self.assertEqual(self.ticket(key='')[0], 404)


if __name__ == '__main__':
    unittest.main()
