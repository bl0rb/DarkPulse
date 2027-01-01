"""Tests für die macOS-App und die Auslieferung: Start des Servers durch die App, Mitteilungen, Stand in der Menüleiste, Vollständigkeit der Programmdateien."""
import hmac
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

import app
import sprache
from test_lagebild import browser


class StartTest(unittest.TestCase):
    """macos/start.py so aufgerufen, wie es die App tut."""

    def start(self, *args, **env):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        env = dict(os.environ, HOME=folder.name, LAGEBILD_INTERVAL='0', LAGEBILD_KEY_FILE=str(self.folder / 'schluessel' / 'db.key'), **env)
        env.pop('LAGEBILD_DATA', None)
        process = subprocess.Popen([sys.executable, '-W', 'ignore', '-B', '-u', str(app.ROOT / 'macos' / 'start.py'), *args], env=env, cwd=folder.name,
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.addCleanup(process.stdout.close)
        self.addCleanup(process.wait)
        self.addCleanup(process.kill)
        return process

    def address(self, process):
        for line in process.stdout:
            if line.startswith(b'http://'):
                return line.decode().strip()
        self.fail('Der Server ist nicht gestartet')

    def test_server_lives_as_long_as_the_app(self):
        process = self.start(LAGEBILD_HOST='0.0.0.0', LAGEBILD_PORT='1', LAGEBILD_BROWSER='1', LAGEBILD_ALLOWED_HOSTS='127.0.0.1:64411,lagebild.example')
        address = self.address(process)
        # Was in der Umgebung steht, öffnet den Server nicht nach außen.
        self.assertRegex(address, r'^http://127\.0\.0\.1:6441[2-9]$|^http://127\.0\.0\.1:6442[01]$')
        with urllib.request.urlopen(address + '/health', timeout=10) as answer:
            self.assertEqual(json.load(answer), {'ok': True})
        with self.assertRaises(urllib.error.HTTPError) as refused:
            urllib.request.urlopen(urllib.request.Request(address + '/', headers={'Host': 'lagebild.example'}), timeout=10)
        refused.exception.close()
        self.assertEqual(refused.exception.code, 403)
        # Das Fenster fragt localhost, siehe DarkPulse.swift.
        with urllib.request.urlopen(address.replace('127.0.0.1', 'localhost') + '/', timeout=10) as answer:
            self.assertIn(b'login.js', answer.read())
        data = self.folder / 'Library' / 'Application Support' / 'DarkPulse'
        self.assertTrue((data / 'aktuell.sqlite').exists())
        self.assertEqual(data.stat().st_mode & 0o777, 0o700)
        # Ein zweiter Server, etwa eines anderen Benutzers, nimmt den nächsten Port.
        self.assertNotEqual(self.address(self.start()), address)
        process.stdin.close()  # Das geschieht auch, wenn die App abstürzt.
        self.assertEqual(process.wait(15), 0)

    def test_app_opens_without_a_sign_in(self):
        """Das Fenster der App kommt mit seinem Beleg hinein. Wer ihn nicht hat, sieht auch auf demselben Rechner nichts."""
        key = 'k' * 64
        address = self.address(self.start(LAGEBILD_APP_SCHLUESSEL=key))
        opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor())
        with self.assertRaises(urllib.error.HTTPError) as closed:
            opener.open(address + '/', timeout=10)
        self.assertEqual(closed.exception.code, 401)
        page = closed.exception.read()
        self.assertTrue(b'Im Browser' in page and b'<form' not in page and b'app.js' not in page)
        closed.exception.close()
        moment, salt = str(int(time.time())), 'zufall-1'
        proof = hmac.new(key.encode(), (moment + '.' + salt).encode(), 'sha256').hexdigest()
        with opener.open(address + '/login/app?zeit={}&zufall={}&beleg={}'.format(moment, salt, proof), timeout=10) as answer:
            self.assertIn(b'app.js', answer.read())

    def test_no_fetch_when_switched_off(self):
        """Takt 0 schaltet auch den ersten Abruf ab. Sonst fragte jeder Testlauf mit leerer Datenbank alle Quellen ab."""
        for minutes, wanted in ((0, 0), (15, 1)):
            with mock.patch.multiple(app, interval=lambda: minutes, init=mock.DEFAULT, database=mock.MagicMock(), account=lambda db: {'name': 'Test'}, evaluate=mock.DEFAULT, Server=mock.MagicMock(),
                                     allowed_hosts=lambda port: {'127.0.0.1:1'}, scheduler=mock.DEFAULT, is_empty=lambda: True, start_sync=mock.DEFAULT, stopping=mock.MagicMock(), print=mock.DEFAULT, create=True) as fake, \
                    mock.patch.dict(os.environ, LAGEBILD_BROWSER='0'), mock.patch.object(app.signal, 'signal'), mock.patch.object(app.os, '_exit'), mock.patch.dict(app.status):
                app.main()
            self.assertEqual(fake['start_sync'].call_count, wanted, minutes)

    def test_cookies_do_not_collide_with_docker(self):
        script = 'import sys; sys.path[:0] = [{!r}, {!r}]; import app, start; app.run = lambda args: print(app.COOKIE); start.main(["x"])'.format(str(app.ROOT), str(app.ROOT / 'macos'))
        with tempfile.TemporaryDirectory() as folder:
            done = subprocess.run([sys.executable, '-W', 'ignore', '-B', '-c', script], env=dict(os.environ, HOME=folder, LAGEBILD_DATA=folder), capture_output=True, text=True, timeout=60)
        self.assertEqual((done.stdout.strip(), app.COOKIE), ('darkpulse_', 'lagebild_'), done.stderr[-500:])

    def test_end_during_start(self):
        process = self.start()
        time.sleep(0.2)
        process.stdin.close()
        self.assertIn(process.wait(30), (0, -signal.SIGTERM))

    def test_commands_reach_the_program(self):
        process = self.start('sicherung')
        self.assertIn('Aufruf: python app.py sicherung ZIEL', process.stdout.read().decode())
        self.assertEqual(process.wait(15), 1)


class FilesTest(unittest.TestCase):
    def test_versions_match(self):
        newest = re.search(r'^## (\S+)', (app.ROOT / 'CHANGELOG.md').read_text(encoding='utf-8'), re.M)[1]
        chart = (app.ROOT / 'charts' / 'darkpulse' / 'Chart.yaml').read_text(encoding='utf-8')
        self.assertEqual(re.findall(r'^(?:version|appVersion): "?([^"\n]+)', chart, re.M), [newest, newest])
        self.assertEqual(app.VERSION, newest.partition('-')[0], 'Bei einer Vorabversion trägt die Datei die fertige, wie in release.yml')
        # Ohne Angabe nähme Helm die höchste Nummer in der Registry, etwa 2.6.0 aus der früheren Zählung.
        commands = re.findall(r'helm (?:install|upgrade) \S+ oci://\S+(?: --version (\S+))?', (app.ROOT / 'README.md').read_text(encoding='utf-8'))
        self.assertEqual(commands, [newest, newest])

    def test_every_program_file_is_shipped(self):
        """Image und macOS-App nehmen genau die Dateien aus .dockerignore. Fehlt dort eine, startet das Programm nur im Projektordner."""
        shipped = {line[1:] for line in (app.ROOT / '.dockerignore').read_text(encoding='utf-8').split('\n') if line.startswith('!')}
        needed, todo = set(), ['app.py']
        while todo:
            name = todo.pop()
            if name in needed:
                continue
            needed.add(name)
            for module in re.findall(r'^\s*(?:import|from) (\w+)', (app.ROOT / name).read_text(encoding='utf-8'), re.M):
                if (app.ROOT / (module + '.py')).exists():
                    todo.append(module + '.py')
        needed |= {name.split('/')[0] for name, _ in app.STATIC.values()} | {'login.html', 'requirements.txt', 'LICENSE'}
        needed |= {name for file in needed if file.endswith('.py') for name in re.findall(r"'([\w-]+\.json(?:\.gz)?)'", (app.ROOT / file).read_text(encoding='utf-8')) if (app.ROOT / name).exists()}
        self.assertEqual(needed - shipped, set())
        self.assertEqual({name for name in shipped if not (app.ROOT / name).exists()}, set())


NEWS = """
const row=(url,more={})=>{const r={day:new Date().toISOString().slice(0,10),de:{title:'DE '+url},en:{title:'EN '+url},reports:[{url}],...more};return {urls:r.reports.map(a=>a.url),...r}},sent=[]
define('window',globalThis)
define('Notification',class{static permission='granted';constructor(title,{body,tag}){sent.push([title,body,tag])}})
"""


class VersionTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        for patch in (mock.patch.object(app, 'DB', Path(folder.name) / 'test.sqlite'), mock.patch.object(app.datenbank, 'KEY', Path(folder.name) / 'test.key'), mock.patch.dict(app.status, interval=15),
                      mock.patch.object(app, 'VERSION', '2.7.0'), mock.patch.dict(os.environ, LAGEBILD_VERSIONSCHECK='1')):
            patch.start()
            self.addCleanup(patch.stop)
        app.init()

    def check(self, answer, **env):
        with mock.patch.object(app, 'fetch', side_effect=answer if isinstance(answer, Exception) else lambda *a, **k: answer) as fetch, mock.patch('builtins.print'), mock.patch.dict(os.environ, env):
            app.version_check()
        return fetch.call_count

    def again(self):
        with app.database() as db:
            db.execute("DELETE FROM meta WHERE key='version_checked'")

    def test_order(self):
        order = ['2.6.9', '2.7.0-rc.1', '2.7.0', '2.10.0', '10.0.0']
        self.assertEqual(sorted(reversed(order), key=app.version_key), order)
        for text in ('', None, '2.7', '2.7.0.1', 'v2.7.0"><b>', '２.7.0', '2.7.0-', 'latest'):
            self.assertIsNone(app.version_key(text), text)

    def test_newer_version_is_shown(self):
        self.assertEqual(app.version_state(), dict(now='2.7.0', new='', notes='', guide=''))
        self.assertEqual(self.check(b'{"tag_name":"v2.10.0","html_url":"https://boese.example/"}'), 1)
        state = app.version_state()
        self.assertEqual((state['new'], state['notes']), ('2.10.0', 'https://github.com/bl0rb/DarkPulse/releases/tag/v2.10.0'))
        with mock.patch.object(app, 'VERSION', '2.10.0'):  # Nach dem Update ist der Hinweis weg, auch ohne neue Abfrage.
            self.assertEqual(app.version_state()['new'], '')

    def test_asked_twice_a_day(self):
        self.assertEqual([self.check(b'{"tag_name":"v2.7.0"}') for _ in range(3)], [1, 0, 0])
        with app.database() as db:
            app.set_meta(db, 'version_checked', app.now(-app.VERSION_PACE - 1))
        self.assertEqual(self.check(app.FetchError('Keine Verbindung')), 1)
        self.assertEqual(self.check(b'{"tag_name":"v2.8.0"}'), 0, 'Auch nach einem Fehler gilt die Pause')

    def test_bad_answers_change_nothing(self):
        self.check(b'{"tag_name":"v2.8.0"}')
        for answer in (b'', b'[]', b'{}', b'{"tag_name":5}', b'{"tag_name":"v9.9.9 <script>"}', b'{"tag_name":"v2.6.0"}'):
            self.again()
            self.assertEqual(self.check(answer), 1)
        self.assertEqual(app.version_state()['new'], '', 'Eine ältere Antwort nimmt den Hinweis zurück')

    def test_switched_off(self):
        self.assertEqual(self.check(b'{"tag_name":"v2.8.0"}', LAGEBILD_VERSIONSCHECK='0'), 0)
        with mock.patch.dict(app.status, interval=0):
            self.assertEqual(self.check(b'{"tag_name":"v2.8.0"}'), 0)
        # Was noch gespeichert ist, etwa nach einem Umzug in die macOS-App, erscheint dann auch nicht mehr.
        self.check(b'{"tag_name":"v2.8.0"}')
        self.assertEqual(app.version_state()['new'], '2.8.0')
        with mock.patch.dict(os.environ, LAGEBILD_VERSIONSCHECK='0'):
            self.assertEqual(app.version_state()['new'], '')

    def test_only_admins_see_the_hint(self):
        self.check(b'{"tag_name":"v2.8.0"}')
        base = dict(scan=dict(error=None), ai=dict(error='', errors={}, url='', model=''), tenable=dict(error=None))
        seen = {}
        for role in (app.ADMIN, 'mitglied'):
            try:
                seen[role] = app.for_person(json.loads(json.dumps(base)), False, dict(role=role, name='x', mail='', owner='x', local=False))['version']
            except KeyError as exc:
                self.fail('Testdaten unvollständig: {}'.format(exc))
        self.assertEqual((seen[app.ADMIN]['new'], seen['mitglied']['new'], seen['mitglied']['now']), ('2.8.0', '', '2.7.0'))

    def test_hint_can_be_hidden_per_version(self):
        found = browser("""
        const v=n=>({now:'2.7.0',new:n,notes:'https://github.com/x',guide:'https://github.com/y'}),seen=[]
        versionLine(v(''));seen.push($('update').hidden)
        versionLine(v('2.8.0'));seen.push($('update').hidden,$('update').textContent)
        $('update').querySelector('button').onclick();seen.push($('update').hidden)
        versionLine(v('2.8.0'));seen.push($('update').hidden);versionLine(v('2.9.0'));seen.push($('update').hidden,$('version').textContent)
        show(seen)""")
        self.assertEqual([found[0], found[1], found[3], found[4], found[5], found[6]], [True, False, True, True, False, ' · Version 2.7.0'])
        self.assertTrue(found[2].startswith('Version 2.8.0 ist da, hier läuft 2.7.0.'), found[2])
        for text in ('Version 2.8.0 ist da, hier läuft 2.7.0.', 'Was ist neu?', 'So aktualisieren', 'Ausblenden'):
            self.assertNotEqual(sprache.english(text), text)


class NoteTest(unittest.TestCase):
    def test_only_new_incidents_are_told(self):
        found = browser(NEWS + """
        stock.meldungBrowser='an'
        tellNews([row('a'),row('b')])                                      // Der erste Stand ist nicht neu.
        const first=sent.length
        tellNews([row('c'),row('a'),row('b')])
        tellNews([row('c'),row('a',{reports:[{url:'a'},{url:'a2'}]})])     // Ein weiterer Bericht macht den Vorfall nicht neu.
        tellNews([row('x',{reports:[{url:'a2'}]})])                        // Auch nicht, wenn nur noch der spätere Bericht auf der Liste steht.
        tellNews([row('x2',{urls:['a2','x2'],reports:[{url:'x2'}]})])      // Die Liste zeigt nur die letzten acht Berichte, verglichen wird mit allen.
        tellNews([row('alt',{day:'2020-01-01'})])                          // Rückt nur nach, weil andere wegfallen.
        const single=sent.length
        tellNews(['d','e','f','g'].map(u=>row(u)))
        show([first,single,sent])
        """)
        self.assertEqual(found[:2], [0, 1])
        self.assertEqual(found[2], [['DarkPulse · Wichtige Meldung', 'DE c', 'lagebild c'], ['DarkPulse', '4 neue wichtige Meldungen', 'lagebild meldungen']])

    def test_silent_until_switched_on(self):
        found = browser(NEWS + """
        tellNews([row('a')]);tellNews([row('b')]);tellExpired()
        const off=sent.length
        stock.meldungBrowser='an'
        tellNews([row('b')])                                               // Während der Pause gesehen, also nicht neu.
        const on=sent.length
        tellNews([row('c')]);tellExpired()
        show([off,on,sent.map(s=>s[1])])
        """)
        self.assertEqual(found, [0, 0, ['DE c', 'Die Anmeldung ist abgelaufen. Bis zur nächsten kommen keine Mitteilungen.']])

    def test_expired_session_is_told_once(self):
        found = browser(NEWS + """
        stock.hinweisBrowser='an';answer=async()=>({status:401})
        await Promise.allSettled([get('/data'),get('/overview')]);show(sent.length)
        """)
        self.assertEqual(found, 1)

    def alerts(self, script, **env):
        return browser(NEWS + """
        stock.hinweisBrowser='an'
        const at=async last=>{answer=async()=>({data:{rows:[{id:last,title:last===7?'Eigene Stufe 62, weltweite Stufe 55':'Titel '+last,level:'alarm',sent:[]}]}});alertBadge({open:1,last});await rest();await rest();await rest()}
        """ + script, **env)

    def test_first_alert_is_told(self):
        found = self.alerts("""
        await at(0);await at(1);await at(1)
        stock.hinweis='3';await at(3)          // Ein anderer Tab war schneller.
        await at(2);const back=sent.length;await at(3) // Eine zurückgespielte Sicherung zählt ab ihrem Stand.
        show([back,sent.map(s=>s[1])])""")
        self.assertEqual(found, [1, ['Titel 1', 'Titel 3']])

    def test_old_alerts_are_not_told_on_a_new_device(self):
        self.assertEqual(self.alerts('await at(5);show(sent.length)'), 0)

    def test_titles_of_the_server_are_translated(self):
        self.assertEqual(self.alerts("stock.sprache='en';await at(0);await at(7);show([T('Eigene Stufe 62, weltweite Stufe 55'),alertTitle({title:'Titel 1'})])")[1], 'Titel 1')
        self.assertIn("alertTitle(r),'lagebild'+r.id", (app.ROOT / 'hinweise.js').read_text(encoding='utf-8'))

    def test_browsers_without_real_notifications(self):
        """Auf Handys ist die Erlaubnis da, das Anzeigen scheitert trotzdem. Der Schalter bleibt aus, und eine abgelaufene Sitzung lädt die Seite trotzdem neu."""
        found = browser(NEWS + """
        define('Notification',class{static permission='granted';static async requestPermission(){return 'granted'};constructor(){throw TypeError('Illegal constructor')}})
        let loads=0;location.reload=()=>{loads++};stock.meldungBrowser='an';answer=async()=>({status:401})
        await Promise.allSettled([get('/data')])
        page='einstellungen';const on=await switchNote('hwNews',true)
        show([loads,on,stock.meldungBrowser,$('peSay').textContent.length>0])
        """)
        self.assertEqual(found, [1, False, '', True])

    def test_menu_bar_gets_the_state(self):
        found = browser("""
        alertBadge({open:3,last:0});tellApp({own:levelLine('Eigene Stufe',{level:'Hoch',score:62}),world:levelLine('Weltweit',{level:'Erhöht',score:null})})
        show(told)
        """)
        self.assertEqual(found, dict(signedIn=True, hell=False, system=False, design='graphite', open=3, alerts='3 offene Hinweise', own='Eigene Stufe: Hoch (62)', world='Weltweit: Erhöht'))


if __name__ == '__main__':
    unittest.main()
