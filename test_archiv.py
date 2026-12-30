"""Tests für Archiv und Branchenradar."""
import json
import unittest
import unittest.mock

import app
import archiv
import profil
from test_lagebild import Base


def row(day, sector='Finanzwesen', branches=('Banken',), **extra):
    return dict(dict(key=day, day=day, title='x', headline=False, sector=sector, branches=list(branches), exact=True, countries=['DEU'], groups=['alpha'], kinds=['Ransomware'], status='berichtet', url='https://x.example'), **extra)


class RadarTest(unittest.TestCase):
    def rows(self, *days):
        return [row(d, key=str(i)) for i, d in enumerate(days)]

    def test_only_real_periods(self):
        rows = self.rows('2025-01-30', '2025-01-20', '2025-01-10')
        r = archiv.radar(rows, [], 90, '2025-01-05', '2025-01-30')
        self.assertEqual((r['start'], r['complete'], r['comparable'], r['total']), ('2025-01-05', False, False, dict(now=3, before=None, percent=None)))
        r = archiv.radar(rows, [], 7, '2025-01-05', '2025-01-30')
        self.assertEqual((r['comparable'], r['total']), (True, dict(now=1, before=1, percent=0)))
        self.assertFalse(archiv.radar(rows, [], 7, '2025-01-18', '2025-01-30')['comparable'], 'Der Zeitraum davor ist nur halb belegt')

    def test_choice(self):
        rows = [row('2025-01-30', key='a'), row('2025-01-30', key='b', sector='Energie', branches=['Wasserversorgung']), row('2025-01-30', key='c', branches=['Versicherungen'])]
        total = lambda *chosen: archiv.radar(rows, chosen, 7, '2025-01-01', '2025-01-30')['total']['now']
        self.assertEqual((total(), total('Banken'), total('Banken', 'Versicherungen'), total(profil.CRITICAL), total('Handel')), (3, 1, 2, 3, 0))

    def test_activity(self):
        quiet = ['2025-01-{:02}'.format(n) for n in range(1, 21)]
        self.assertEqual(archiv.activity(self.rows(*quiet), '2025-01-30', '2024-12-01')['step'], 1)
        self.assertEqual(archiv.activity(self.rows(*quiet, *['2025-01-29']*12), '2025-01-30', '2025-01-01')['step'], 3 if 12/(20*7/23) < 2 else 4)
        self.assertEqual(archiv.activity(self.rows('2025-01-30'), '2025-01-30', '2025-01-20')['level'], 'Zu wenige Daten')

    def test_series_covers_everything(self):
        rows = self.rows(*[archiv.shift('2025-01-30', -n) for n in range(365)])
        r = archiv.radar(rows, [], 365, '2024-01-01', '2025-01-30')
        self.assertEqual((sum(s['sure'] for s in r['series']), r['step']), (365, 7))


class ArchiveTest(Base):
    def store(self, key, refs, day='2025-01-20'):
        with app.database() as db:
            app.save_archive(db, [(key, refs, row(day))])

    def test_changed_key_stays_one_incident(self):
        self.store('a', ['taeter 1'])
        self.store('b', ['taeter 1', 'taeter 2'])
        self.assertEqual(self.sql('SELECT key FROM archive'), [('a',)])
        self.store('c', ['taeter 3'])
        self.store('d', ['taeter 2', 'taeter 3'])
        self.assertEqual(self.sql('SELECT key FROM archive'), [('a',)], 'Zwei Einträge stellen sich als einer heraus')

    def test_split_bundle_keeps_both(self):
        self.store('meldung a', ['bericht 1', 'bericht 2'])
        with app.database() as db:
            app.save_archive(db, [('vorfall x', ['taeter 1', 'bericht 1'], row('2025-01-20', groups=['alpha'])), ('meldung b', ['bericht 2'], row('2025-01-20', groups=[]))])
        self.assertEqual(sorted(json.loads(d)['groups'] for d, in self.sql('SELECT data FROM archive')), [[], ['alpha']])

    def test_outlives_the_window_and_expires(self):
        self.store('alt', ['r1'], '2024-06-01')
        app.prune()
        self.assertEqual(self.sql('SELECT count(*) FROM archive'), [(1,)])
        with self.assertRaises(ValueError):
            app.keep_save(dict(days=90), None)
        app.keep_save(dict(days=90, sure=True), None)
        with app.database() as db:
            app.save_archive(db, [])
        self.assertEqual((self.sql('SELECT count(*) FROM archive'), self.sql('SELECT count(*) FROM archive_refs')), ([(0,)], [(0,)]))
        for bad in (dict(days=1), dict(days='90'), dict(days=True)):
            with self.assertRaises(ValueError):
                app.keep_save(bad, None)

    def test_empty(self):
        self.assertEqual(app.radar({}), dict(since=None))


class ActorTest(Base):
    def setUp(self):
        super().setUp()
        with app.database() as db:
            app.save_archive(db, [(str(i), ['r%d' % i], row('2025-01-{:02}'.format(10+i), groups=[g], status=s, title='Opfer %d' % i)) for i, (g, s) in enumerate((('Black Basta', 'behauptet'), ('blackbasta', 'berichtet'), ('alpha', 'behauptet'), ('alpha2', 'behauptet')))])
        app.changed()

    def test_profile(self):
        self.assertEqual([(a['key'], a['total'], a['sure']) for a in app.actor_page({})['rows']][0], ('blackbasta', 2, 1))
        a = app.actor_page(dict(id='Black Basta'))
        self.assertEqual((a['names'], a['total'], a['states'], a['first'], a['last'], sum(s['claimed'] for s in a['series'])), (['Black Basta', 'blackbasta'], 2, dict(behauptet=1, berichtet=1), '2025-01-10', '2025-01-11', 1))
        with self.assertRaises(LookupError):
            app.actor_page(dict(id='niemand'))

    def test_own_assignment_and_watch(self):
        me = dict(name='A', mail='')
        app.actor_save(dict(key='alpha2', target='alpha'), me)
        app.actor_save(dict(key='alpha', watched=True), me)
        a = app.actor_page(dict(id='alpha2'))
        self.assertEqual((a['total'], a['aliases'], a['watched']), (2, ['alpha2'], True))
        self.assertEqual(app.actor_page({})['rows'][0]['key'], 'alpha', 'Beobachtete stehen vorn')
        for bad in (dict(key='alpha', target='alpha2'), dict(key='alpha', target='alpha'), dict(key='fehlt'), dict(key='alpha', watched=1), dict(key='alpha', fremd=1), dict(key=5)):
            with self.assertRaises(ValueError, msg=str(bad)):
                app.actor_save(bad, me)


class CourseTest(Base):
    def risks(self, *keys, score=70, level=50):
        return dict(level=dict(score=level), own=[dict(key=k, title=k, kind='produkt' if k.startswith('produkt') else 'cve' if k.startswith('cve') else 'vorfall', score=score, cve='CVE-2025-1000') for k in keys])

    def log(self, *keys, day='2025-01-30', **more):
        with app.database() as db, unittest.mock.patch.object(app, 'window', lambda: ('2025-01-01', day)):
            app.log_risks(db, self.risks(*keys, **more))

    def test_begin_end_reason(self):
        app.watch_add(dict(vendor='Cisco', product='ASA', version='9.16'))
        self.nvd(dict(id='CVE-2025-1000'))
        self.sql("INSERT OR REPLACE INTO matches VALUES(1,'cve','CVE-2025-1000','nicht','')")
        self.log('produkt cisco asa', 'produkt weg', 'cve CVE-2025-1', 'vorfall x', day='2025-01-10')
        self.log(day='2025-01-12', level=None)
        self.assertEqual(self.sql('SELECT count(*) FROM risk_log WHERE gone IS NOT NULL'), [(0,)], 'Ohne vollständige Daten endet nichts')
        self.log(day='2025-01-15')
        self.assertEqual(dict(self.sql('SELECT key,reason FROM risk_log')), {'produkt cisco asa': 'behoben', 'produkt weg': 'entfernt', 'cve CVE-2025-1': None, 'vorfall x': 'abgelaufen'})
        self.log('produkt cisco asa', day='2025-01-20')
        c = app.course({})
        self.assertEqual(([(r['key'], r['days']) for r in c['open']], [r['days'] for r in c['gone'] if r['key'] == 'produkt cisco asa']), ([('cve CVE-2025-1', 20), ('produkt cisco asa', 10)], [5]))

    def test_other_tenable_server_fixes_nothing(self):
        self.nvd(dict(id='CVE-2025-1000'))
        self.log('cve CVE-2025-1000')
        with app.database() as db:
            app.set_meta(db, 'scan_moved', '1')
            db.execute('INSERT OR REPLACE INTO fetches VALUES(?,?,NULL,?,NULL)', (app.SCAN, app.now(), app.now()))
        self.log()
        self.assertEqual(self.sql('SELECT reason FROM risk_log'), [('neu bewertet',)])
        self.assertEqual(self.sql("SELECT * FROM meta WHERE key='scan_moved'"), [])

    def test_old_is_not_fixed(self):
        app.watch_add(dict(vendor='Cisco', product='ASA', version='9.16'))
        self.log('produkt cisco asa')
        self.log()
        self.assertEqual(self.sql('SELECT reason FROM risk_log'), [('abgelaufen',)], 'Aus dem Zeitfenster gefallen heißt nicht behoben')

    def test_compare(self):
        with app.database() as db:
            for day, own, top, mark in (('2025-01-10', 40, [('a', 50), ('b', 60)], 'x'), ('2025-01-20', 70, [('b', 80), ('c', 90)], 'y')):
                db.execute('INSERT INTO days VALUES(?,?)', (day, json.dumps(dict(own=own, world=10, risks=2, coverage=100, formula=1, profile=mark, top=[dict(key=k, title=k, score=s) for k, s in top]))))
        c = app.course(dict(a='2025-01-20', b='2025-01-10'))['compare']
        self.assertEqual(([r['key'] for r in c['added']], [r['key'] for r in c['removed']], c['moved'][0]['before'], c['same'], c['old']['day']), (['c'], ['a'], 60, False, '2025-01-10'))
        with self.assertRaises(LookupError):
            app.course(dict(a='2025-01-11', b='2025-01-10'))
        with self.assertRaises(ValueError):
            app.course(dict(tage='5'))

    def test_dependency(self):
        full = dict(weight='hoch', access='dauernd', data='ja', instead='')
        self.assertEqual(app.eigene.dependency(full)[0], 100)
        self.assertEqual(app.eigene.dependency(dict(weight='gering', access='keiner', data='nein', instead='X'))[0], 10)
        score, _, gaps = app.eigene.dependency(dict(weight='', access='', data='', instead=''))
        self.assertEqual((score, len(gaps)), (70, 3), 'Unbekannt gilt nicht als unkritisch')
        for name in ('Alpha GmbH', 'Beta GmbH'):
            app.own_save(dict(name=name, parent='Konzern X', until='2025-02-10'), None)
        d = app.dependencies({})
        self.assertEqual((d['total'], d['groups'][0]['count'], d['expiring'], d['alone']), (2, 2, 2, 2))


if __name__ == '__main__':
    unittest.main()
