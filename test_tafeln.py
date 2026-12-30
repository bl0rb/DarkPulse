"""Tests für die Dashboards: Prüfung, Anordnung, Speicherung, Trennung der Personen und Rechte."""
import copy
import json
import random
import shutil
import subprocess
import unittest

import app
import tafeln
from test_lagebild import Base, Web


def board(*widgets, **extra):
    return dict(dict(version=1, widgets=list(widgets)), **extra)


def widget(kind='notiz', x=0, y=0, w=4, h=4, **extra):
    return dict(dict(art=kind, platz=dict(gross=dict(x=x, y=y, w=w, h=h))), **extra)


class BoardRuleTest(unittest.TestCase):
    def test_templates(self):
        for t in tafeln.templates():
            self.assertEqual(tafeln.check(t['data']), t['data'], t['key'])
            for grid, columns in tafeln.GRIDS.items():
                spots = [w['platz'][grid] for w in t['data']['widgets']]
                self.assertFalse(any(tafeln.hits(a, b) for i, a in enumerate(spots) for b in spots[i+1:]), (t['key'], grid))
                self.assertTrue(all(s['x']+s['w'] <= columns for s in spots), (t['key'], grid))

    def test_register(self):
        for kind, w in tafeln.WIDGETS.items():
            self.assertIn(w['gruppe'], tafeln.REGISTER['gruppen'], kind)
            self.assertTrue(w['klein'][0] <= w['vorgabe'][0] <= 12 and w['klein'][1] <= w['vorgabe'][1] <= tafeln.TALL, kind)
            for field, default in w['felder'].items():
                self.assertEqual(tafeln.option(field, default), default, (kind, field))

    def test_collisions_and_limits(self):
        spots = [w['platz']['gross'] for w in tafeln.check(board(widget(), widget(x=2, y=1), widget(x=11, y=9)))['widgets']]
        self.assertEqual([(s['x'], s['y']) for s in spots], [(0, 0), (2, 4), (8, 0)], 'verdrängt, an den Rand geholt und nach oben gerückt')
        small = tafeln.check(board(widget('angriffe', w=1, h=1)))['widgets'][0]['platz']
        self.assertEqual((small['gross']['w'], small['gross']['h'], small['klein']['w']), (8, 8, 2))

    def test_rejects(self):
        good = board(widget('meldungen', optionen=dict(tage='7')))
        self.assertEqual(tafeln.check(good)['widgets'][0]['optionen']['anzahl'], 8, 'Fehlendes kommt aus dem Register')
        links = lambda url: widget('links', optionen=dict(links=[dict(name='x', url=url)]))
        for bad in (None, [], {}, board(version=2), board(version=True), board(fremd=1), board('x'), board(widget('gibtsnicht')), board(widget(fremd=1)), board(widget(titel='x'*81)), board(widget(titel='a\x00')),
                    board(widget(w=13)), board(widget(x=-1)), board(widget(w=True)), board(widget(h=1.5)), board(dict(art='notiz')), board(widget(optionen=dict(schluessel='x'))),
                    board(widget('meldungen', optionen=dict(tage='90'))), board(widget('meldungen', optionen=dict(tage=[]))), board(widget('meldungen', optionen=dict(anzahl=0))), board(widget('meldungen', optionen=dict(land='de'))),
                    board(widget('angriffe'), widget('angriffe')), board(*[widget()]*61), board(gesperrt=1), board(links('javascript:alert(1)')), board(links('http://x.example')), board(links('https://a@b.example')), board(links('#geheim'))):
            with self.assertRaises(ValueError, msg=str(bad)[:120]):
                tafeln.check(copy.deepcopy(bad))
        self.assertEqual(tafeln.check(board(links('https://wiki.example/a?b=1'), links('#quellen')))['widgets'][1]['optionen']['links'][0]['url'], '#quellen')


@unittest.skipUnless(shutil.which('node'), 'node fehlt')
class SameRulesTest(unittest.TestCase):
    def test_browser_arranges_like_server(self):
        """Beide Seiten ordnen gleich an. Sonst spränge ein Dashboard nach dem Speichern um."""
        random.seed(1)
        cases = [[dict(x=x, y=random.randrange(12), w=random.randint(1, 12-x), h=random.randint(1, 6)) for x in (random.randrange(12) for _ in range(random.randint(1, 14)))] for _ in range(300)]
        script = (app.ROOT/'raster.js').read_text(encoding='utf-8')+'\nconsole.log(JSON.stringify(JSON.parse(require("fs").readFileSync(0,"utf8")).map(c=>arrange(c))))'
        found = json.loads(subprocess.run(['node', '-e', script], input=json.dumps(cases), capture_output=True, text=True, check=True).stdout)
        for case, other in zip(cases, found):
            tafeln.arrange(case)
            self.assertEqual(case, other)
            again = copy.deepcopy(case)
            tafeln.arrange(again)
            self.assertEqual(case, again, 'Ein geordnetes Dashboard bleibt, wie es ist')


class BoardWebTest(Web):
    def setUp(self):
        super().setUp()
        app.entra.save(app.DB, dict(app.entra.DEFAULTS, enabled=True, tenant='00000000-0000-0000-0000-000000000001', client='00000000-0000-0000-0000-000000000002', secret='geheim'))
        with app.database() as db:
            for name, role in (('anna', app.MEMBER), ('ben', app.ADMIN)):
                db.execute('INSERT INTO people VALUES(?,?,?,?,?,?,?,?,?)', (name+'@firma.example', role, 'aktiv', 'oid-'+name, name, 0, app.now(), 'x', None))
                setattr(self, name, 'lagebild_session='+app.open_session(db, name+'@firma.example', 'oid-'+name))

    def send(self, path, data, cookie=None):
        code, body, _ = self.call('POST', path, json.dumps(data), Origin='http://'+self.host, Cookie=self.local if cookie is None else cookie)
        return code, json.loads(body)

    def boards(self, cookie=None):
        return json.loads(self.call('GET', '/tafeln', Cookie=self.local if cookie is None else cookie)[1])

    def test_life_cycle(self):
        self.assertEqual((self.boards()['rows'], self.boards()['start']), ([], None))
        code, saved = self.send('/tafeln/speichern', dict(name=' Mein  Board ', data=board(widget(optionen=dict(text='a\nb')))))
        self.assertEqual((code, saved['name'], saved['data']['widgets'][0]['optionen']['text']), (200, 'Mein Board', 'a\nb'))
        change = dict(id=saved['id'], name='Neu', data=board(widget(w=6)), changed=saved['changed'])
        self.assertEqual(self.send('/tafeln/speichern', change)[0], 200)
        self.assertEqual(self.send('/tafeln/speichern', change)[0], 409, 'Zweites Fenster mit altem Stand')
        self.assertEqual(self.send('/tafeln/wahl', dict(start=saved['id'], wechsel=[saved['id']], takt=30))[0], 200)
        state = self.boards()
        self.assertEqual((state['start'], state['wechsel'], state['takt'], state['rows'][0]['name'], state['rows'][0]['data']['widgets'][0]['platz']['gross']['w']), (saved['id'], [saved['id']], 30, 'Neu', 6))
        for bad in (dict(start=None, wechsel=[], takt=1), dict(start=99, wechsel=[], takt=30), dict(start=None, wechsel='x', takt=30), dict(start=True, wechsel=[], takt=30)):
            self.assertEqual(self.send('/tafeln/wahl', bad)[0], 400, bad)
        self.assertEqual(self.send('/tafeln/loeschen', dict(id=saved['id']))[0], 200)
        self.assertEqual((self.boards()['rows'], self.boards()['start'], self.boards()['wechsel']), ([], None, []))

    def test_people_are_separate(self):
        own = self.send('/tafeln/speichern', dict(name='Annas', data=board(widget())), self.anna)[1]
        for other in (self.ben, self.local):
            self.assertEqual(self.boards(other)['rows'], [])
            self.assertEqual(self.send('/tafeln/speichern', dict(own, name='x'), other)[0], 400)
            self.assertEqual(self.send('/tafeln/loeschen', dict(id=own['id']), other)[0], 400)
            self.assertEqual(self.send('/tafeln/wahl', dict(start=own['id'], wechsel=[], takt=60), other)[0], 400)
        self.assertEqual(self.boards(self.anna)['rows'][0]['name'], 'Annas')
        self.assertNotIn('owner', json.loads(self.call('GET', '/overview', Cookie=self.anna)[1])['me'])
        self.assertEqual(self.send('/people', dict(action='delete', mail='anna@firma.example'))[0], 200)
        self.assertEqual(self.sql('SELECT count(*) FROM dashboards'), [(0,)], 'Mit dem Zugang gehen auch die Dashboards')

    def test_access(self):
        good = dict(name='x', data=board())
        self.assertEqual(self.call('GET', '/tafeln', Cookie='')[0], 401)
        self.assertEqual(self.send('/tafeln/speichern', good, '')[0], 401)
        self.assertEqual(self.call('POST', '/tafeln/speichern', json.dumps(good), Origin='http://evil.example')[0], 403)
        self.assertEqual(self.send('/tafeln/speichern', dict(good, data=board(widget(titel='x'*500_000))))[0], 413)
        self.assertEqual(self.send('/tafeln/speichern', dict(good, owner='oid-anna'))[0], 400)
        for _ in range(tafeln.MOST):
            self.assertEqual(self.send('/tafeln/speichern', good)[0], 200)
        self.assertEqual(self.send('/tafeln/speichern', good)[0], 400)


class BoardMigrationTest(Base):
    def test_old_database(self):
        """Eine Datenbank aus 2.0 bekommt die neuen Tabellen, ohne dass Bestehendes sich ändert."""
        app.watch_add(dict(vendor='Cisco', product='ASA', version='9.16'))
        with app.database() as db:
            db.executescript('DROP TABLE dashboards; DROP TABLE dashboard_prefs')
        app.init()
        app.init()
        self.assertEqual(self.sql('SELECT vendor,product,version FROM watch'), [('Cisco', 'ASA', '9.16')])
        self.assertEqual(self.sql('SELECT count(*) FROM dashboards'), [(0,)])


if __name__ == '__main__':
    unittest.main()
