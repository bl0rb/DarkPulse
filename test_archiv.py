"""Tests für Archiv und Branchenradar."""
import json
import unittest
import unittest.mock

import app
import archiv
import profil
import risiko
import sprache
from test_lagebild import Base, browser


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

    def test_downtime_is_no_quiet_time(self):
        """War Lagebild aus, fehlen Vorfälle. Ein Anstieg gegenüber leeren Tagen sagt nichts."""
        end, back = '2025-06-30', lambda n: archiv.shift('2025-06-30', -n)
        rows, since = self.rows(*[back(n) for n in range(28)]), '2024-01-01'
        daily = [back(n) for n in range(400)]
        known = lambda days, span=30: (lambda r: (r['comparable'], r['sparse'], r['total']['before'] is not None, r['activity']['step'] > 0, r['activity']['sparse']))(archiv.radar(rows, [], span, since, end, days))
        self.assertEqual(known(daily), (True, False, True, True, False))
        # Aus von Tag 200 bis Tag 41: Der erste Abruf danach reicht 30 Tage zurück, es fehlen die Tage 199 bis 70.
        away = [d for d in daily if not back(200) < d < back(40)]
        self.assertEqual(known(away), (True, False, True, False, True), 'Der Monat davor ist nachgeladen, für die Aktivität fehlen Tage')
        self.assertEqual(known(away, 90), (False, True, False, False, True))
        # Genau jeder zehnte Tag darf fehlen, einer mehr nicht.
        gap = lambda missing: [d for d in daily if not back(60) < d < back(60-29-missing-1)]
        self.assertEqual([known(gap(n))[0] for n in (3, 4)], [True, False])

    def test_start_and_today_are_no_gap(self):
        end, back = '2025-01-30', lambda n: archiv.shift('2025-01-30', -n)
        rows, since = self.rows(*[back(n) for n in range(60)]), back(80)
        known = lambda *days: archiv.radar(rows, [], 7, since, end, days)['comparable']
        self.assertTrue(known(), 'Ohne Tageswerte weiß niemand von einer Lücke')
        self.assertTrue(known(back(1)), 'Der erste Abruf des Tages steht noch aus, und vor dem ersten Tageswert ist nichts bekannt')
        self.assertFalse(known(back(2)), 'Gestern fehlt, das ist mehr als jeder zehnte von sieben Tagen')

    def test_page_says_why_there_is_no_comparison(self):
        r = archiv.radar(self.rows('2025-01-30'), [], 30, '2024-01-01', '2025-01-30', ['2024-06-01', '2025-01-30'])
        found = browser('const r=%s;show([radarSpan(r).textContent,radarActivity(r).textContent])' % json.dumps(r))
        self.assertEqual(found, ['Daten vom 01.01.2025 bis 30.01.2025. Für einen Vergleich fehlen Daten von zu vielen Tagen.', '? Zu wenige Daten Für eine Einordnung fehlen Daten von zu vielen Tagen.'])
        for text in (found[0], found[1][18:]):
            self.assertNotEqual(sprache.english(text), text)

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

    def test_expired_evidence_keeps_the_facts(self):
        """Fällt der beste Beleg aus den 30 Tagen, bleibt im Archiv stehen, was er belegt hat."""
        full = row('2025-01-25', sector='Finanzwesen', groups=['alpha'], status='bestaetigt', url='https://p.example/1')
        poor = row('2025-01-25', sector='Unbekannt', branches=[], exact=False, countries=[], groups=['beta'], kinds=[], status='behauptet', url='https://www.ransomware.live/')
        for refs, data in ((['bericht 1', 'taeter 1'], full), (['taeter 1'], poor)):
            with app.database() as db:
                app.save_archive(db, [('a', refs, data)])
        kept = json.loads(self.sql('SELECT data FROM archive')[0][0])
        self.assertEqual({k: kept[k] for k in ('sector', 'branches', 'exact', 'countries', 'kinds', 'status', 'url')}, {k: full[k] for k in ('sector', 'branches', 'exact', 'countries', 'kinds', 'status', 'url')})
        self.assertEqual(sorted(kept['groups']), ['alpha', 'beta'])

    def test_correction_wins_while_the_evidence_is_there(self):
        for data in (row('2025-01-25', status='berichtet'), row('2025-01-25', sector='Handel', branches=['Handel'], countries=['FRA'], groups=['beta'], status='bestaetigt', url='https://neu.example')):
            with app.database() as db:
                app.save_archive(db, [('a', ['bericht 1', 'taeter 1'], data)])
        self.assertEqual(json.loads(self.sql('SELECT data FROM archive')[0][0]), data)

    def test_joined_entries_keep_the_best_of_both(self):
        self.store('a', ['taeter 1'])
        with app.database() as db:
            app.save_archive(db, [('b', ['bericht 9'], row('2025-01-20', status='bestaetigt', url='https://p.example/9'))])
            app.save_archive(db, [('a', ['taeter 1', 'bericht 9'], row('2025-01-20', status='bestaetigt', url='https://p.example/9', countries=[]))])
        data, = [json.loads(d) for d, in self.sql('SELECT data FROM archive')]
        self.assertEqual((data['status'], data['url'], data['countries']), ('bestaetigt', 'https://p.example/9', ['DEU']))

    def test_wrong_status_is_corrected_while_the_evidence_is_there(self):
        """Gehört ein bestätigender Bericht doch zu einem anderen Vorfall, darf das Archiv den ersten nicht für immer als bestätigt führen."""
        with app.database() as db:
            app.save_archive(db, [('a', ['bericht 1', 'bericht 2'], row('2025-01-20', status='bestaetigt', url='https://p.example/2'))])
            app.save_archive(db, [('a', ['bericht 1'], row('2025-01-20', status='berichtet', url='https://p.example/1')), ('b', ['bericht 2'], row('2025-01-20', status='bestaetigt'))])
        data = json.loads(self.sql("SELECT data FROM archive WHERE key='a'")[0][0])
        self.assertEqual((data['status'], data['url']), ('berichtet', 'https://p.example/1'))

    def test_stored_evidence_is_not_lost(self):
        """Ein Bericht, den gerade nichts bewertet, ist noch da. Er belegt den Vorfall nur nicht mehr."""
        self.sql("INSERT INTO reports VALUES('Titel','2025-01-20','https://p.example/2','P','Ausnutzung')")
        with app.database() as db:
            app.save_archive(db, [('a', ['bericht 1', 'bericht https://p.example/2'], row('2025-01-20', status='bestaetigt'))])
            app.save_archive(db, [('a', ['bericht 1'], row('2025-01-20', status='berichtet'))])
        self.assertEqual(json.loads(self.sql('SELECT data FROM archive')[0][0])['status'], 'berichtet')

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

    def test_radar_knows_the_days_without_data(self):
        today = app.window()[1]
        with app.database() as db:
            app.set_meta(db, 'archive_since', archiv.shift(today, -200))
            db.executemany('INSERT INTO days VALUES(?,?)', [(archiv.shift(today, -n), '{}') for n in range(200)])
        self.assertTrue(app.radar({})['comparable'])
        self.sql('DELETE FROM days WHERE day BETWEEN ? AND ?', archiv.shift(today, -100), archiv.shift(today, -1))
        self.assertEqual([app.radar({})[k] for k in ('comparable', 'sparse')], [False, True])

    def test_days_without_a_fetch_are_no_data(self):
        """Das Programm lief, aber kein Abruf gelang. Der Tageswert allein belegt keine Daten."""
        today = app.window()[1]
        with app.database() as db:
            app.set_meta(db, 'archive_since', archiv.shift(today, -200))
            db.executemany('INSERT INTO days VALUES(?,?)', [(archiv.shift(today, -n), json.dumps(dict(covered=not 30 <= n < 110))) for n in range(200)])
        self.assertEqual([app.radar(dict(tage='90'))[k] for k in ('comparable', 'sparse')], [False, True])
        for source, covered in (('CISA', False), ('RansomLook', True)):
            self.sql('DELETE FROM days')
            with app.database() as db:
                app.track(db, source, {})
            app.save_day()
            self.assertEqual(json.loads(self.sql('SELECT data FROM days')[0][0])['covered'], covered, source)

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

    def test_started_spelling_survives_refresh(self):
        """Angefangenes bleibt beim Aktualisieren stehen, Zugeordnetes und eine andere Gruppe beginnen leer."""
        found = browser("""
         page='gruppen';G.id='alpha'
         answer=path=>({data:path.startsWith('/akteure?')?{...%s,key:G.id}:{}})
         const field=()=>$('grBody').querySelector('form').querySelector('input'),seen=[]
         await groupPage();field().value='alpha2';await groupPage();seen.push(field().value)
         G.id='beta';await groupPage();seen.push(field().value)
         field().value='beta2';$('grBody').querySelector('form').onsubmit({preventDefault(){}});await rest();await rest();seen.push(field().value)
         const works=answer;answer=(path,options)=>options?{status:400,data:{error:'Grund'}}:works(path)
         field().value='falsch';$('grBody').querySelector('form').onsubmit({preventDefault(){}});await rest();await rest();seen.push(field().value,$('grInfo').textContent)
         show(seen)""" % json.dumps(app.actor_page(dict(id='alpha'))))
        self.assertEqual(found, ['alpha2', '', '', 'falsch', 'Grund'])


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

    def test_no_longer_reported_is_not_fixed(self):
        gone = [dict(key=k, title=k, first='2025-01-01', gone='2025-01-20', days=19, reason=r, score=70, peak=70) for k, r in (('a', 'nicht mehr gemeldet'), ('b', 'behoben'))]
        found = browser("""
         const gone=%s;answer=()=>({data:{gone}})
         show([gone.map(r=>h('p',null,goneLine(r)).textContent),h('p',null,await VIEWS.behoben({o:{spanne:'30',anzahl:5}})).textContent])""" % json.dumps(gone))
        self.assertIn('Nicht mehr gemeldet', found[0][0])
        self.assertEqual((found[1].count('beendet'), 'Behoben' in found[1]), (1, True), 'Das Widget zeigt nur, was belegt ist')
        texts = [i['detail'] for i in app.berichte.section('verlauf', dict(course=dict(course=[], open=[], gone=gone, start='2025-01-01')))['items']]
        self.assertEqual(texts, ['nicht mehr gemeldet am 20.01.2025, nach 19 Tagen', 'behoben am 20.01.2025, nach 19 Tagen'])
        self.assertEqual([sprache.english(t) for t in ('Nicht mehr gemeldet', texts[0])], ['No longer reported', 'no longer reported on 20 Jan 2025, after 19 days'])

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

    def test_compare_covers_every_risk(self):
        """Mehr als 50 Risiken: Was nur den Platz wechselt, ist weder neu noch beendet."""
        risks = lambda scores: dict(self.risks(), current=True, level=dict(score=50, level='Erhöht', coverage=100, formula=1, profile='x'), stored=[],
                                    own=[dict(key='cve %d' % n, title='Risiko %d' % n, kind='cve', score=s, cve=None) for n, s in sorted(scores.items(), key=lambda x: -x[1])])
        def day(value, scores):
            with unittest.mock.patch.object(app, 'window', lambda: ('2025-01-01', value)), unittest.mock.patch.object(app, 'load_risks', lambda: risks(scores)):
                app.save_day()
        with app.database() as db:
            db.execute("INSERT INTO fetches VALUES('CISA',?,NULL,?,NULL)", (app.now(), app.now()))
        scores = {n: 90-n for n in range(60)}
        day('2025-01-10', scores)
        day('2025-01-20', {**scores, 58: 95, 59: 94})
        compare = lambda: app.course(dict(a='2025-01-10', b='2025-01-20'))['compare']
        c = compare()
        self.assertEqual((c['added'], c['removed'], [(r['title'], r['before'], r['score']) for r in c['moved']]), ([], [], [('Risiko 58', 32, 95), ('Risiko 59', 31, 94)]))
        day('2025-01-20', {n: s for n, s in [*scores.items(), (99, 1)] if n != 59})
        c = compare()
        self.assertEqual(([r['title'] for r in c['added']], [(r['title'], r['score']) for r in c['removed']]), (['Risiko 99'], [('Risiko 59', 31)]))
        # Ein Tageswert aus einer älteren Fassung nennt nur die ersten 50.
        old = json.loads(self.sql("SELECT data FROM days WHERE day='2025-01-10'")[0][0])
        old.pop('rest', None)
        self.sql("UPDATE days SET data=? WHERE day='2025-01-10'", json.dumps(old))
        c = compare()
        self.assertEqual(([r['title'] for r in c['added']], [r['title'] for r in c['removed']], c['moved']), (['Risiko 99'], ['Risiko 59'], []))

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

    def test_dependency_without_replacement(self):
        """Auch schon gespeicherte Wörter wie „keiner“ sind kein Ersatz und kein Konzern."""
        self.assertEqual(app.eigene.dependency(dict(weight='hoch', access='dauernd', data='ja', instead='nein'))[:2], app.eigene.dependency(dict(weight='hoch', access='dauernd', data='ja', instead=''))[:2])
        for name, word in (('Alpha GmbH', 'keiner'), ('Beta GmbH', 'Keiner'), ('Gamma GmbH', 'Delta AG')):
            app.own_save(dict(name=name, weight='hoch', instead=word, parent=word), None)
        d = app.dependencies({})
        self.assertEqual((d['alone'], d['groups'], {r['name']: r['instead'] for r in d['rows']}), (2, [], {'Alpha GmbH': '', 'Beta GmbH': '', 'Gamma GmbH': 'Delta AG'}))
        self.assertEqual({r['name']: r['instead'] for r in app.own_list({})['rows']}['Alpha GmbH'], 'keiner', 'Gespeichertes bleibt, wie es eingetragen ist')

    def test_dependency_table_is_complete(self):
        for i in range(250):
            self.sql('INSERT INTO suppliers(name,plain,data,changed,created) VALUES(?,?,?,?,?)', 'Firma {}'.format(i), 'firma {}'.format(i), '{}', '', '')
        self.assertEqual((len(app.dependencies({})['rows']), app.dependencies({})['total']), (200, 250))
        self.assertEqual(app.table_file(dict(art='lieferanten')).count(b'\r\n'), 251)


if __name__ == '__main__':
    unittest.main()
