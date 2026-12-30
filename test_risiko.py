"""Tests für Risikoprofil, Relevanz und eigene Bedrohungsstufe."""
import copy
import json
import unittest
from unittest.mock import patch

import analysis
import app
import profil
import risiko
from test_lagebild import Base, Web

LANDS = set(app.WORLD)
TODAY = '2025-01-30'


class ProfileTest(unittest.TestCase):
    def test_templates(self):
        for t in profil.templates():
            self.assertEqual(profil.check(t['data'], LANDS), t['data'], t['key'])
        bank = profil.template('banken')
        for name, value in {'Banken': 100, 'Zahlungsdienstleister': 100, 'Versicherungen': 75, 'IT-Dienstleister': 75, 'Telekommunikation': 75, 'Cloud-Anbieter': 75, 'Energieversorgung': 50}.items():
            self.assertEqual(bank['branchen'][name], value, name)
        self.assertEqual((bank['laender']['DEU'], bank['regionen']['EU'], bank['arten']['Ransomware'], bank['arten']['Datenabfluss'], bank['arten']['Phishing'], bank['arten']['DDoS'], bank['arten']['Lieferkettenangriffe']), (100, 75, 100, 100, 100, 75, 100))

    def test_every_sector_is_covered(self):
        self.assertEqual({p for p, _ in profil.BRANCHES.values()}, set(analysis.SECTORS)-{'Unbekannt'})

    def test_fine_branches(self):
        bank = profil.template('versicherungen')
        for text, sector, wanted in (('Cyberangriff auf Sparkasse', 'Finanzwesen', (75, 'Banken', True)), ('Allianz data breach', 'Finanzwesen', (100, 'Versicherungen', True)),
                                     ('Hacker greifen Finanzfirma an', 'Finanzwesen', (100, 'Finanzwesen', False)), ('Klinikum lahmgelegt', 'Gesundheitswesen', (25, 'Krankenhäuser', True))):
            self.assertEqual(profil.branch(bank, text, sector), wanted, text)
        self.assertIsNone(profil.branch(bank, 'Cyberangriff', 'Unbekannt'), 'Unbekannt ist eine Lücke, kein Gewicht')
        own = dict(bank, eigene_branchen=[dict(name='Notare', woerter=['Notar', 'Kanzlei'], gewicht=90)])
        self.assertEqual(profil.branch(own, 'Kanzlei erpresst', 'Unbekannt'), (90, 'Notare', True))
        self.assertIsNone(profil.branch(own, 'Notariell geprüft', 'Unbekannt'), 'Nur ganze Wörter')

    def test_places(self):
        p = dict(profil.blank(), laender=dict(FRA=0), regionen=dict(DACH=80, EU=40, WELT=5), gruppen=[dict(name='Werke', laender=['CZE'], gewicht=95)])
        self.assertEqual([profil.place(p, [c])[0] for c in ('DEU', 'FRA', 'ESP', 'CZE', 'JPN')], [80, 0, 40, 95, 5])
        self.assertEqual(profil.place(p, ['JPN', 'DEU']), (80, 'DEU'))

    def test_rejects(self):
        good = profil.standard()
        change = lambda **k: dict(copy.deepcopy(good), **k)
        org = lambda **k: change(organisation=dict(good['organisation'], **k))
        for bad in (None, [], change(version=2), change(version=True), change(fremd=1), change(branchen={'Banken': 101}), change(branchen={'Banken': 50.0}), change(branchen={'Banken': True}), change(branchen={'X': 1}), change(laender={'XXX': 1}),
                    change(regionen={'MARS': 1}), change(arten={'X': 1}), change(vorlage='x'), change(eigene_branchen=[dict(name='Banken', woerter=['abc'], gewicht=1)]), change(eigene_branchen=[dict(name='Neu', woerter=['ab'], gewicht=1)]),
                    change(eigene_branchen=[dict(name='Neu', woerter=[], gewicht=1)]), change(gruppen=[dict(name='x', laender=['XXX'], gewicht=1)]), change(gruppen=[dict(name='', laender=['DEU'], gewicht=1)]), org(groesse='viele'), org(regeln=['X']),
                    org(branche='X'), org(name='a\x00'), org(schluesselwoerter=['ab']), org(standorte=['x']*41), org(passwort='x')):
            with self.assertRaises(ValueError, msg=str(bad)[:80]):
                profil.check(bad, LANDS)


class RelevanceTest(unittest.TestCase):
    def cve(self, checked=True, **change):
        return risiko.cve(dict(dict(score=9.8, epss=.9, added=TODAY, ransom=1, day=TODAY, hits=[('bestaetigt', 100, 'Fortinet FortiOS 7.4.3')], hosts=2, critical=True), **change), TODAY, checked)

    def case(self, profile=None, suppliers=(), **change):
        return risiko.case(profile or profil.template('banken'), dict(dict(title='x', text='Sparkasse gehackt', sector='Finanzwesen', codes=['DEU'], origins=[], topic='Ransomware', status='bestaetigt', day=TODAY), **change), TODAY, suppliers)

    def test_highest(self):
        r = self.cve()
        self.assertEqual((r['score'], r['level']), (100, 'Sehr hohe persönliche Relevanz'))
        self.assertEqual(r['reasons'][:3], ['Eigene Systeme betroffen laut Tenable: 2', 'Eingesetzte Version ist betroffen: Fortinet FortiOS 7.4.3', 'Aktive Ausnutzung bestätigt, auch durch Ransomware'])

    def test_related_signs_count_once(self):
        both, one = self.cve(flag='Zero-Day'), self.cve()
        self.assertEqual(both['score'], one['score'])
        self.assertEqual(self.cve(hits=[('bestaetigt', 100, 'a'), ('bestaetigt', 100, 'b'), ('moeglich', 100, 'c')])['score'], one['score'])

    def test_order(self):
        steps = [self.cve(), self.cve(hosts=0), self.cve(hosts=0, hits=[('moeglich', 100, 'x')]), self.cve(hosts=0, hits=[('moeglich', 0, 'x')]), self.cve(hosts=0, hits=[]), self.cve(hosts=0, hits=[], added=None, epss=.01)]
        self.assertEqual([s['score'] for s in steps], sorted((s['score'] for s in steps), reverse=True))
        self.assertEqual(len({s['score'] for s in steps}), len(steps))

    def test_missing_is_never_low(self):
        unknown = self.cve(score=None, epss=None, hosts=0, hits=[], checked=False)
        self.assertGreater(unknown['score'], self.cve(score=1, epss=None, hosts=0, hits=[])['score'])
        self.assertEqual(len(unknown['gaps']), 3)
        self.assertGreater(self.case(sector='Unbekannt', codes=[])['score'], self.case(sector='Gastgewerbe', codes=['JPN'], text='x')['score'])
        self.assertIn('Das betroffene Land ist nicht bekannt', self.case(codes=[])['gaps'])

    def test_not_affected(self):
        r = self.cve(hosts=0, hits=[('nicht', 100, 'x')])
        self.assertEqual((r['score'], r['off']), (0, True))
        self.assertGreater(self.cve(hosts=1, hits=[('nicht', 100, 'x')])['score'], 80, 'Tenable hat es gefunden')

    def test_cases(self):
        self.assertGreater(self.case()['score'], self.case(status='berichtet')['score'])
        self.assertGreater(self.case(status='berichtet')['score'], self.case(status='behauptet')['score'])
        self.assertGreater(self.case(suppliers=[('gemeldet', 100, 'Muster AG')])['score'], self.case()['score'])
        own = profil.template('banken')
        own['organisation'].update(name='Musterbank', ausschluss=['Übung'], schluesselwoerter=['Kernbanksystem'])
        self.assertGreaterEqual(self.case(own, text='Musterbank gehackt', sector='Unbekannt', codes=[])['score'], 90)
        self.assertEqual(self.case(own, text='Sparkasse: Übung zum Cyberangriff')['score'], 0)
        ignored = dict(own, branchen=dict(own['branchen'], Handel=0))
        self.assertTrue(self.case(ignored, text='Laden', sector='Handel')['off'])
        self.assertFalse(self.case(ignored, text='Laden', sector='Handel', suppliers=[('gemeldet', None, 'Laden')]).get('off'), 'Ein eigener Lieferant zählt trotzdem')

    def test_origin_is_not_place(self):
        p = dict(profil.template('banken'), herkunft=dict(RUS=100))
        self.assertEqual(self.case(codes=['JPN'], origins=['RUS'])['parts'][3]['text'], 'Land JPN, Gewicht 25')
        self.assertEqual(self.case(p, codes=['JPN'], origins=['RUS'])['parts'][3]['text'], 'Zugeschriebene Herkunft RUS, Gewicht 100')


class NamedTest(unittest.TestCase):
    def profile(self, *terms):
        p = profil.template('banken')
        p['begriffe'] = [dict(name=n, auch=list(also), gewicht=w) for n, w, *also in terms]
        return profil.check(p, LANDS)

    def test_spellings(self):
        find = profil.finder(self.profile(('HanseMerkur', 100), ('Google Mail', 75, 'Gmail'), ('ABB', 50), ('Aus', 0)))
        for text, wanted in (('Hackerangriff auf HanseMerkur', ['HanseMerkur']), ('Hanse Merkur meldet Datenleck', ['HanseMerkur']), ('HanseMerkurs Kunden betroffen', ['HanseMerkur']), ('Gmail users targeted by Google Mail phishing', ['Google Mail']),
                             ('ABB und HanseMerkur', ['HanseMerkur', 'ABB']), ('Abbau von Stellen', []), ('a BB gun', []), ('Merkur berichtet über Hanse', []), ('Google Maps und Mail', []), ('Aus für Hacker', [])):
            self.assertEqual([n for _, n in find(text)], wanted, text)

    def test_high_impact(self):
        p = self.profile(('HanseMerkur', 100))
        row = dict(title='x', text='HanseMerkur gehackt', sector='Unbekannt', codes=[], origins=[], topic='Angriff', status='bestaetigt', day=TODAY)
        plain, marked = risiko.case(profil.template('banken'), row, TODAY), risiko.case(p, row, TODAY, (), profil.finder(p)(row['text']))
        self.assertGreaterEqual(marked['score'], risiko.IMPORTANT)
        self.assertGreater(marked['score'], plain['score']+30)
        self.assertEqual((marked['names'], marked['reasons'][0]), (['HanseMerkur'], 'Wichtiger Name: HanseMerkur'))
        low = risiko.case(p, row, TODAY, (), [(25, 'HanseMerkur')])
        self.assertLess(low['score'], marked['score'], 'Die Wichtigkeit entscheidet')

    def test_rejects(self):
        good = profil.standard()
        for bad in ([dict(name='ab', auch=[], gewicht=1)], [dict(name='abc', auch=['x'], gewicht=1)], [dict(name='abc', gewicht=1)], [dict(name='abc', auch=[], gewicht=101)], [dict(name='abc', auch=[], gewicht=1)]*2, 'abc'):
            with self.assertRaises(ValueError, msg=str(bad)):
                profil.check(dict(good, begriffe=bad), LANDS)


class LevelTest(unittest.TestCase):
    FULL = [('a', 60, True, ''), ('b', 40, True, '')]

    def level(self, own, around=(), coverage=FULL):
        rows = lambda values: [dict(title='r', score=v) for v in values]
        return risiko.level(rows(own), rows(around), coverage)

    def test_worst_risk_leads(self):
        self.assertEqual((self.level([])['score'], self.level([])['level']), (0, 'Niedrig'))
        self.assertGreater(self.level([95])['score'], self.level([40]*50)['score'], 'Viele kleine Meldungen ergeben keine hohe Stufe')
        self.assertLessEqual(self.level([], [100]*50)['score'], risiko.AROUND)
        self.assertEqual(self.level([100]*5, [100]*5)['score'], 100)
        self.assertEqual(self.level([90], [60]), self.level([90], [60]))

    def test_gaps(self):
        r = self.level([90], coverage=[('a', 60, True, ''), ('b', 40, False, 'b fehlt')])
        self.assertEqual((r['score'], r['level'], r['missing']), (None, 'Unbekannt', ['b fehlt']))


class OwnLevelTest(Web):
    def setUp(self):
        super().setUp()
        self.member = None
        self.nvd(dict(id='CVE-2025-1000', configurations=[], metrics=self.score(9.8)))
        with app.database() as db:
            for source in app.SOURCES:
                db.execute('INSERT OR REPLACE INTO fetches VALUES(?,?,NULL,?,NULL)', (source, app.now(), app.now()))
            db.execute("INSERT INTO claims VALUES('c1','ransomware.live','Muster Bank AG','','alpha','Finanzwesen','DEU','2025-01-28T00:00:00Z','https://www.ransomware.live/','','2025-01')")
            db.execute("INSERT INTO reports VALUES('Muster Bank AG bestätigt Ransomware-Angriff','2025-01-29','https://p.example/1','P','Ransomware')")
            db.execute("INSERT INTO report_meta VALUES('Muster Bank AG bestätigt Ransomware-Angriff','2025-01-29T00:00:00Z','Finanzwesen')")
        app.changed()

    def save(self, change):
        known = json.loads(self.call('GET', '/profil')[1])
        body = json.dumps(dict(data=change(known['data']), mark=known['mark']))
        code, data, _ = self.call('POST', '/profil/speichern', body, Origin='http://'+self.host)
        return code, json.loads(data)

    def test_profile_only_moves_own_level(self):
        before = json.loads(self.call('GET', '/overview')[1])
        self.assertEqual(self.save(lambda d: profil.template('banken'))[0], 200)
        after = json.loads(self.call('GET', '/overview')[1])
        self.assertEqual(before['threat'], after['threat'], 'Die weltweite Stufe bleibt unberührt')
        self.assertNotEqual(before['mine']['near'][0]['score'], after['mine']['near'][0]['score'])

    def test_one_incident_counts_once(self):
        risks = app.load_risks()
        self.assertEqual(len([r for r in risks['around'] if 'Muster Bank' in r['title']]), 1)
        self.assertEqual(risks['around'][0]['status'], 'bestaetigt')
        app.own_save({'name': 'Muster Bank AG'}, None)
        app.changed()
        risks = app.load_risks()
        self.assertEqual(([r['suppliers'] for r in risks['own']], risks['around']), ([['Muster Bank AG']], []), 'Der Vorfall beim eigenen Lieferanten ist jetzt ein eigenes Risiko')

    def test_important_name_becomes_own_risk(self):
        before = app.load_risks()['own']
        self.assertEqual(self.save(lambda d: dict(d, begriffe=[dict(name='Muster Bank', auch=[], gewicht=100)]))[0], 200)
        risks = app.load_risks()
        self.assertEqual((before, [r['names'] for r in risks['own']]), ([], [['Muster Bank']]))
        news = json.loads(self.call('GET', '/data?filter=news&relevance=80')[1])
        self.assertEqual([r['relevance']['names'] for r in news['rows']], [['Muster Bank']])
        row = json.loads(self.call('GET', '/risiken')[1])['rows'][0]
        self.assertEqual((row['names'], row['urgency']), (['Muster Bank'], 'Heute handeln'))
        self.assertNotIn('Wichtiger Name', self.sql('SELECT data FROM archive')[0][0], 'Das Archiv enthält nur Öffentliches')
        self.assertNotIn('begriffe', json.dumps(app.ai_facts(True)))

    def test_no_recalculation_during_a_fetch(self):
        calls, real = [], app.load_risks
        with patch.object(app, 'load_risks', lambda: calls.append(1) or real()):
            app.changed()
            app.query({})
            app.status['job'] = 'CISA'
            for _ in range(5):
                app.changed()
                app.query({})
            self.assertEqual(len(calls), 1)
            app.status['job'] = ''
            app.query({})
            self.assertEqual(len(calls), 2, 'Danach gilt der neue Stand')

    def news(self, title, url, day='2025-01-29', topic='Angriff', source='P'):
        with app.database() as db:
            db.execute('INSERT OR REPLACE INTO reports VALUES(?,?,?,?,?)', (title, day, url, source, topic))
            db.execute('INSERT OR REPLACE INTO report_meta VALUES(?,?,?)', (title, day+'T00:00:00Z', 'Finanzwesen'))

    def test_same_incident_keeps_its_key(self):
        """Eine weitere Quelle macht aus einem Vorfall keinen neuen. Sonst käme derselbe Hinweis noch einmal."""
        self.save(lambda d: dict(d, begriffe=[dict(name='Volksbank Musterstadt', auch=[], gewicht=100)]))
        app.watch_add(dict(vendor='Cisco', product='ASA', version='9.16'))
        app.rule_save(dict(name='Namen', gruppen=[[dict(feld='name', op='ist', wert='ja')]]), dict(name='A', mail=''))
        self.news('Volksbank Musterstadt meldet Cyberangriff', 'https://z.example/1')
        app.evaluate()
        first = self.sql('SELECT key FROM risk_log WHERE gone IS NULL')
        self.news('Cyberangriff auf Volksbank Musterstadt legt Filialen lahm', 'https://a.example/1', source='A')
        app.evaluate()
        self.assertEqual(self.sql('SELECT key FROM risk_log WHERE gone IS NULL'), first)
        self.assertEqual((self.sql('SELECT count(*) FROM risk_log'), self.sql('SELECT count(*) FROM alerts')), ([(len(first),)], [(1,)]))

    def test_names_in_breaches_and_advisories(self):
        self.save(lambda d: dict(d, begriffe=[dict(name='HanseMerkur', auch=[], gewicht=100)]))
        with app.database() as db:
            db.execute("INSERT INTO breaches VALUES('HanseMerkur','HanseMerkur','hansemerkur.example','2025-01-01','2025-01-28T00:00:00Z',500000,'','bestätigt','','Text','https://haveibeenpwned.com/Breach/HanseMerkur')")
            db.execute("INSERT INTO breaches VALUES('Falsch','HanseMerkur 2','','2025-01-01','2025-01-28T00:00:00Z',5,'','erfunden','','Text','https://haveibeenpwned.com/Breach/Falsch')")
        app.store_advisories('Fortinet', [self.advisory('A-1', ids=(), title='Schwachstelle im Portal der HanseMerkur')])
        app.changed()
        own = {r['key']: r for r in app.load_risks()['own']}
        self.assertEqual(own['panne HanseMerkur']['names'], ['HanseMerkur'])
        self.assertGreaterEqual(own['panne HanseMerkur']['score'], 85)
        self.assertIn('hinweis A-1', own)
        self.assertNotIn('panne Falsch', own, 'Erfundene Datenpannen zählen nicht')
        self.assertEqual([f[1]['name'] for f in app.load_risks()['facts'] if f[0] in own], ['ja', 'ja'])
        self.assertEqual({b['id']: b['names'] for b in app.overview({})['breaches']}, dict(HanseMerkur=['HanseMerkur'], Falsch=[]))
        self.assertEqual([r['id'] for r in app.query({'filter': 'advisory', 'relevance': '60'})['rows']], ['A-1'])
        self.assertEqual(app.query({'filter': 'advisory', 'relevance': '60'})['advisory_count'], 1)

    def test_names_are_marked_on_the_start_page(self):
        self.save(lambda d: dict(d, begriffe=[dict(name='Charité', auch=[], gewicht=100)]))
        self.news('Charité bestätigt Cyberangriff, Betrieb gestört', 'https://c.example/1')
        app.changed()
        self.assertEqual([r['names'] for r in app.overview({})['top'] if 'Charité' in r['de']['title']], [['Charité']])

    def test_open_supplier_case_stays_a_risk(self):
        """Ein offener Fall ohne laufende Meldung ist weiter ein Risiko, bis ihn jemand klärt."""
        app.own_save({'name': 'Stille Werke GmbH', 'weight': 'hoch'}, None)
        number = self.sql('SELECT id FROM suppliers')[0][0]
        with app.database() as db:
            fall = db.execute("INSERT INTO supplier_cases(supplier,first) VALUES(?,'2024-11-01')", (number,)).lastrowid
            db.execute("INSERT INTO supplier_proofs VALUES(?,'eigene 1',?,2,'2024-11-01','Eigene Angabe','Lieferant hat uns informiert','','{\"eigene\": 2}')", (number, fall))
        app.changed()
        risks = app.load_risks()
        self.assertEqual([(r['key'], r['suppliers']) for r in risks['own']], [('fall {}'.format(fall), ['Stille Werke GmbH'])])
        self.assertNotIn('Stille', json.dumps(risks['stored']))
        self.assertEqual(app.affects({})['rows'][0]['sources'], [])

    def test_supplier_change_counts_at_once(self):
        app.watch_add(dict(vendor='Cisco', product='ASA', version='9.16'))
        before = app.own_level()['score']
        code = self.call('POST', '/eigene/speichern', json.dumps(dict(name='Muster Bank AG')), Origin='http://'+self.host)[0]
        self.assertEqual(code, 200)
        self.assertGreater(app.own_level()['score'], before)

    def test_page_opened_during_evaluation(self):
        """Wer während der Auswertung abruft, hinterlässt keinen alten Stand."""
        app.watch_add(dict(vendor='Cisco', product='ASA', version='9.16'))
        app.affects({})
        app.own_save({'name': 'Muster Bank AG'}, None)
        app.status['job'] = app.REVIEW
        real = app.load_risks
        with patch.object(app, 'load_risks', lambda: (app.affects({}), real())[1]):
            app.save_day()
        app.status['job'] = ''
        a = app.affects({})
        self.assertEqual((len(a['rows']), a['total']), (1, 1))

    def test_zero_day_facts_match_the_tracker(self):
        with app.database() as db:
            db.execute("INSERT INTO k VALUES('CVE-2025-1000','2025-01-10','X Y','T','S','A',0)")
        app.changed()
        self.assertEqual(next(f[1]['zeroday'] for f in app.load_risks()['facts'] if f[0] == 'cve CVE-2025-1000'), 'ja')

    def test_relevance_filters(self):
        for path in ('/data?relevance=60', '/data?sort=relevance', '/data?filter=news&sort=relevance', '/data?filter=advisory&sort=relevance&relevance=35', '/ransomware?sort=relevance&relevance=35'):
            code, data, _ = self.call('GET', path)
            self.assertEqual(code, 200, path)
            scores = [(r.get('relevance') or {}).get('score', -1) for r in json.loads(data)['rows']]
            self.assertEqual(scores, sorted(scores, reverse=True), path)
        for path in ('/data?relevance=1', '/ransomware?relevance=x', '/ransomware?sort=x', '/radar?tage=8', '/radar?branche=x'):
            self.assertEqual(self.call('GET', path)[0], 400, path)

    def test_products_are_grouped(self):
        for number in range(3):
            self.nvd(dict(id='CVE-2025-200{}'.format(number), metrics=self.score(9.8), affected=self.product('Fortinet', 'FortiOS', dict(version='7.4.0', lessThan='7.4.9', status='affected', versionType='custom'))))
        self.sql("DELETE FROM affected")
        with app.database() as db:
            data = json.dumps(dict(default='unaffected', ranges=[['7.4.0', '7.4.9', '', 'affected']], complete=True))
            db.executemany("INSERT INTO affected VALUES(?,'Fortinet','FortiOS',?)", [('CVE-2025-200{}'.format(n), data) for n in range(3)])
        app.watch_add(dict(vendor='Fortinet', product='FortiOS', version='7.4.3'))
        risks = app.load_risks()
        self.assertEqual([(r['title'], len(r['cves']), r['confirmed']) for r in risks['own']], [('Fortinet FortiOS 7.4.3', 3, 3)])
        number = self.sql('SELECT id FROM watch')[0][0]
        score = risks['own'][0]['score']
        app.watch_rate(dict(id=number, weight=0, category='Netzwerkkomponente'))
        self.assertLess(app.load_risks()['own'][0]['score'], score)
        for bad in (dict(id=number, weight=101), dict(id=number, weight=5, category='x'), dict(id=99, weight=5), dict(id=True, weight=5)):
            with self.assertRaises(ValueError):
                app.watch_rate(bad)

    def test_days(self):
        self.assertEqual(app.own_level()['level'], 'Unbekannt', 'Ohne eigene Produkte lässt sich die eigene Lage nicht einstufen')
        app.watch_add(dict(vendor='Cisco', product='ASA', version='9.16'))
        app.save_day()
        with app.database() as db:
            for day, own, mark in (('2025-01-29', 10, 'standard'), ('2025-01-23', 20, 'anders')):
                db.execute('INSERT INTO days VALUES(?,?)', (day, json.dumps(dict(world=5, own=own, formula=risiko.FORMULA, profile=mark))))
        mine = app.own_level()
        self.assertEqual((mine['changes']['day']['value'], mine['changes']['day']['same'], mine['changes']['week']['same']), (mine['score']-10, True, False))
        self.assertEqual([c['day'] for c in mine['course']], ['2025-01-23', '2025-01-29', '2025-01-30'])

    def test_rights_and_conflicts(self):
        app.entra.save(app.DB, dict(app.entra.DEFAULTS, enabled=True, tenant='00000000-0000-0000-0000-000000000001', client='00000000-0000-0000-0000-000000000002', secret='geheim'))
        with app.database() as db:
            db.execute("INSERT INTO people VALUES('m@firma.example','mitglied','aktiv','oid-m','M',0,?,'x',NULL)", (app.now(),))
            member = 'lagebild_session='+app.open_session(db, 'm@firma.example', 'oid-m')
        body = json.dumps(dict(data=profil.standard(), mark='standard'))
        self.assertEqual(self.call('GET', '/profil', Cookie=member)[0], 200)
        self.assertEqual(self.call('POST', '/profil/speichern', body, Origin='http://'+self.host, Cookie=member)[0], 403)
        self.assertEqual(self.call('GET', '/profil', Cookie='')[0], 401)
        self.assertEqual(self.save(lambda d: profil.template('it'))[0], 200)
        self.assertEqual(self.call('POST', '/profil/speichern', body, Origin='http://'+self.host)[0], 409)
        self.assertEqual(self.save(lambda d: dict(d, version=9))[0], 400)

    def test_never_reaches_the_ai(self):
        self.save(lambda d: dict(d, organisation=dict(d['organisation'], name='Geheime Firma', systeme=['srv-geheim'])))
        app.own_save({'name': 'Muster Bank AG'}, None)
        self.assertNotIn('eheim', json.dumps(app.ai_facts(True), ensure_ascii=False))

    def test_empty_database_is_unknown(self):
        self.sql('DELETE FROM fetches')
        app.changed()
        self.assertEqual(app.own_level()['level'], 'Unbekannt')
        app.save_day()
        self.assertEqual(self.sql('SELECT count(*) FROM days'), [(0,)])

    def test_migration(self):
        app.watch_add(dict(vendor='Cisco', product='', version=''))
        with app.database() as db:
            db.executescript('CREATE TABLE alt AS SELECT id,vendor,product,version,created FROM watch; DROP TABLE watch; CREATE TABLE watch(id INTEGER PRIMARY KEY, vendor TEXT COLLATE NOCASE, product TEXT COLLATE NOCASE, version TEXT COLLATE NOCASE, created TEXT, UNIQUE(vendor,product,version)); INSERT INTO watch SELECT * FROM alt; DROP TABLE alt; DROP TABLE days; DROP TABLE profiles')
        app.init()
        self.assertEqual(self.sql('SELECT vendor,weight,category FROM watch'), [('Cisco', None, '')])


if __name__ == '__main__':
    unittest.main()
