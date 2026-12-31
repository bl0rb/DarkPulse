"""Tests für Risikoprofil, Relevanz und eigene Bedrohungsstufe."""
import copy
import json
import unittest
from unittest.mock import patch

import analysis
import app
import profil
import risiko
import sprache
from test_lagebild import Base, Web, browser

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

    PAGE = """
     const open=[],info=mark=>({data:{data:{gewicht:mark},mark}});answer=()=>new Promise(done=>open.push(done))
     page='risikoprofil';state={me:{admin:true}};let drawn=0;profileDraw=()=>{drawn++};refreshOverview=async()=>{}
    """

    def test_change_while_loading_is_kept(self):
        """Mit den Eingaben bleibt auch der alte Vergleichsstand, sonst überschriebe das Speichern fremde Änderungen."""
        found = browser(self.PAGE + """
         const first=profilePage();await rest();open[0](info(1));await first
         const second=profilePage();await rest();P.data.gewicht=50;open[1](info(2));await second
         const seen=[P.data.gewicht,P.info.mark,isDirty()]
         P.data.gewicht=1;const field=new Element('textarea'),third=profilePage();await rest();$('page-risikoprofil').append(field);field.closest=()=>field;field.focus();open[2]?.(info(3));await third
         show([...seen,P.info.mark])""")
        self.assertEqual(found, [50, 1, True, 1])

    def test_late_profile_does_not_replace_newer(self):
        found = browser(self.PAGE + """
         const all=[profilePage(),profilePage()];await rest();open[1](info(2));await rest();open[0](info(1));await Promise.all(all)
         const seen=[P.info.mark,drawn],late=profilePage();await rest()
         P.data.gewicht=50;const saved=profileSave();await rest();open[3]({data:{mark:3}});await saved;open[2](info(2));await late
         show([...seen,P.data.gewicht,P.info.mark])""")
        self.assertEqual(found, [2, 1, 50, 3])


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

    def test_short_genitive(self):
        """„Ciscos“ gibt es nur auf Deutsch. Mehrzahlen und andere Wörter mit s am Ende treffen nicht."""
        names = 'Cisco', 'SAP', 'Okta', 'eBay', 'Bun', 'Visa', 'Team', 'Post', 'Apple', 'Axi', 'Slack', 'D Link'
        find = profil.finder(self.profile(*((n, 50) for n in names)))
        for text, wanted in (('Ciscos Firewalls angegriffen', ['Cisco']), ('SAPs Cloud gestört', ['SAP']), ('Datenleck bei Oktas Dienstleister', ['Okta']), ('Oktas Dienste', ['Okta']), ('Apples neues Update schließt Lücken', ['Apple']), ('SAP’s and Okta’s customers are at risk', ['SAP', 'Okta']), ('eBays Nutzer betroffen', ['eBay']),
                             ('Rückruf für Buns und Brote', []), ('Fresh Buns Recalled', []), ('Saps der Bäume', []), ('SAPS warnt vor Betrug', []), ('Neue Lücke in Axis Kameras', []), ('Microsoft Teams ist gestört', []), ('Posts auf Facebook gelöscht', []),
                             ('US suspends visas after attack', []), ('Visas delayed after the attack', []), ('US Suspends Visas', []), ('Bad Apples in the App Store', []), ('He slacks off', []), ('Slacks Recalled Nationwide', []), ('D Links neue Router sind unsicher', [])):
            self.assertEqual([n for _, n in find(text)], wanted, text)

    def test_other_name_with_s(self):
        self.assertEqual(profil.finder(self.profile(('Canva', 100)))('Lernplattform Canvas nach Cyberangriff offline'), [])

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

    def test_course_has_one_tab_stop(self):
        """Ein Tabstopp für das ganze Diagramm, die Pfeiltasten erreichen jeden Punkt beider Reihen."""
        found = browser("""
         const box=$('x');levelCourse(box,[{day:'2025-01-01',own:40,world:50},{day:'2025-01-02',own:null,world:55},{day:'2025-01-03',own:45,world:60}])
         const dots=box.querySelectorAll('circle'),stops=()=>dots.filter(d=>d.getAttribute('tabindex')==='0').map(d=>d.getAttribute('aria-label')),seen=[stops()]
         dots.find(d=>d.getAttribute('tabindex')==='0').focus()
         for(const key of ['ArrowRight','ArrowLeft','ArrowLeft','ArrowLeft','Home','ArrowLeft','ArrowRight','End','Tab']){document.activeElement.onkeydown?.({key,preventDefault(){}});seen.push(document.activeElement.getAttribute('aria-label'))}
         show([...seen,stops()])""")
        own, world = 'Eigene Stufe {} · {}.01.2025', 'Weltweite Stufe {} · {}.01.2025'
        last = own.format(45, '03')
        self.assertEqual(found, [[last], last, world.format(60, '03'), world.format(55, '02'), own.format(40, '01'), world.format(50, '01'), world.format(50, '01'), own.format(40, '01'), last, last, [last]])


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

    def test_one_incident_with_two_topics_counts_once(self):
        """Ein Bericht nennt Ransomware, der andere nur den Angriff. Gemeint ist derselbe Vorfall."""
        self.news('Ransomware-Angriff auf Volksbank Musterstadt', 'https://p.example/2', topic='Ransomware')
        self.news('Volksbank Musterstadt nach Cyberangriff offline', 'https://p.example/3')
        self.news('Cyberangriff auf Stadtwerke Beispielhausen', 'https://p.example/4')
        app.evaluate()
        mine = lambda rows: [r for r in rows if 'Musterstadt' in r['title']]
        risks = app.load_risks()
        self.assertEqual([len(r['reports']) for r in mine(risks['around'])], [2])
        self.assertEqual(len([r for r in risks['around'] if 'Beispielhausen' in r['title']]), 1, 'Andere Vorfälle bleiben getrennt')
        self.assertEqual(len([1 for d, in self.sql('SELECT data FROM archive') if 'Musterstadt' in d]), 1)
        self.assertEqual({risks['by_url']['https://p.example/%d' % n]['score'] for n in (2, 3)}, {mine(risks['around'])[0]['score']})
        self.assertEqual([len(i['reports']) for i in app.incidents() if 'Musterstadt' in i['victim']], [1], 'Die Vorfälle im Zwischenspeicher bleiben unverändert')
        self.save(lambda d: dict(d, begriffe=[dict(name='Volksbank Musterstadt', auch=[], gewicht=100)]))
        self.assertEqual(len(mine(app.load_risks()['own'])), 1)

    def test_other_victims_and_vendor_reports_stay_apart(self):
        """Gleiche Stadt oder ein genannter Hersteller machen aus zwei Vorfällen keinen."""
        def fresh(*reports):
            for table in ('reports', 'report_meta', 'claims', 'archive', 'archive_refs'):
                self.sql('DELETE FROM '+table)
            for n, (title, topic, sector) in enumerate(reports):
                self.news(title, 'https://p.example/%d' % n, topic=topic)
                self.sql('UPDATE report_meta SET sector=? WHERE title=?', sector, title)
            app.evaluate()
            risks = app.load_risks()
            return {r['title']: (r['status'], len(r['reports'])) for r in risks['own']+risks['around'] if r['kind'] == 'vorfall'}
        found = fresh(('Ransomware-Angriff auf Klinikum Fürth', 'Ransomware', 'Gesundheitswesen'), ('Cyberangriff auf Stadtwerke Fürth', 'Angriff', 'Energie und Versorgung'))
        self.assertEqual(sorted(n for _, n in found.values()), [1, 1], found)
        self.assertEqual(len(self.sql('SELECT key FROM archive')), 2)
        self.save(lambda d: dict(d, begriffe=[dict(name='Citrix', auch=[], gewicht=100)]))
        found = fresh(('Ransomware-Angriff auf Klinikum Fürth über Citrix-Lücke', 'Ransomware', 'Gesundheitswesen'), ('Citrix bestätigt Ausnutzung einer Lücke in NetScaler', 'Ausnutzung', 'Unbekannt'))
        self.assertEqual([v for k, v in found.items() if 'Klinikum' in k], [('berichtet', 1)], found)

    def test_joined_incident_stays_one_when_the_leak_site_names_it(self):
        self.sql('DELETE FROM reports')
        self.sql('DELETE FROM claims')
        self.news('Ransomware-Angriff auf Klinikum Fürth', 'https://p.example/2', topic='Ransomware')
        self.news('Cyberangriff legt Klinik in Fürth lahm', 'https://p.example/3')
        app.evaluate()
        mine = lambda: [len(r['reports']) for r in app.load_risks()['around'] if 'Fürth' in r['title']]
        self.assertEqual((mine(), len(self.sql('SELECT key FROM archive'))), ([2], 1))
        self.sql("INSERT INTO claims(id,source,victim,domain,grp,sector,country,discovered,url,press,period) VALUES('c9','ransomware.live','Klinikum Fürth','','alpha','','DEU','2025-01-30T00:00:00Z','','','')")
        app.evaluate()
        self.assertEqual((mine(), len(self.sql('SELECT key FROM archive'))), ([2], 1))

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
        self.assertIn('hinweis name HanseMerkur', own)
        self.assertNotIn('panne Falsch', own, 'Erfundene Datenpannen zählen nicht')
        self.assertEqual([f[1]['name'] for f in app.load_risks()['facts'] if f[0] in ('panne HanseMerkur', 'hinweis A-1')], ['ja', 'ja'])
        self.assertEqual({b['id']: b['names'] for b in app.overview({})['breaches']}, dict(HanseMerkur=['HanseMerkur'], Falsch=[]))
        self.assertEqual([r['id'] for r in app.query({'filter': 'advisory', 'relevance': '60'})['rows']], ['A-1'])
        self.assertEqual(app.query({'filter': 'advisory', 'relevance': '60'})['advisory_count'], 1)

    def test_advisory_is_no_exploitation(self):
        self.save(lambda d: dict(profil.template('banken'), begriffe=[dict(name='Nextcloud', auch=[], gewicht=100)]))
        app.store_advisories('Fortinet', [self.advisory('A-1', ids=(), title='XSS in Nextcloud'), self.advisory('A-2', ids=('CVE-2025-7000',), title='Lücke in Nextcloud', exploited=True)])
        app.changed()
        rated = {k: r['reasons'] for k, r in app.load_risks()['by_note'].items()}
        reason = 'Für euch wichtige Angriffsart: Aktive Ausnutzung'
        self.assertEqual((reason in rated['A-1'], reason in rated['A-2']), (False, True))
        self.assertEqual([r['advice'] for r in app.affects({})['rows']], ['Sicherheitshinweise zu „Nextcloud“ lesen und prüfen, ob ihr betroffen seid'])
        self.assertNotIn('„', sprache.english('Sicherheitshinweise zu „Nextcloud“ lesen und prüfen, ob ihr betroffen seid'))
        app.store_advisories('Fortinet', [], ['A-2'])
        app.changed()
        self.assertEqual([r['advice'] for r in app.affects({})['rows']], ['Sicherheitshinweis zu „Nextcloud“ lesen und prüfen, ob ihr betroffen seid'])

    def nextcloud(self):
        self.save(lambda d: dict(profil.template('banken'), begriffe=[dict(name='Nextcloud', auch=[], gewicht=100)]))
        app.watch_add(dict(vendor='Cisco', product='ASA', version='9.16'))

    def test_advisories_for_one_name_are_one_risk(self):
        self.nextcloud()
        app.rule_save(dict(name='Namen', gruppen=[[dict(feld='name', op='ist', wert='ja')]]), dict(name='A', mail=''))
        app.store_advisories('Fortinet', [self.advisory('A-2', ids=(), title='XSS in Nextcloud'), self.advisory('A-1', ids=(), title='Lücke in Nextcloud Talk', updated='2025-01-29')])
        app.evaluate()
        risk, = app.load_risks()['own']
        self.assertEqual((risk['title'], [r['title'] for r in risk['reports']]), ('Lücke in Nextcloud Talk', ['Lücke in Nextcloud Talk', 'XSS in Nextcloud']), 'Das stärkste zuerst, alle als Quelle')
        self.assertLess(risk['score'], risiko.IMPORTANT, 'Ein Sicherheitshinweis hat keinen Mindestwert')
        self.assertEqual(self.sql('SELECT title FROM alerts ORDER BY title'), [('Lücke in Nextcloud Talk',), ('XSS in Nextcloud',)])
        self.assertEqual([len(r['sources']) for r in app.affects({})['rows']], [2])
        app.store_advisories('Fortinet', [self.advisory('A-3', ids=(), title='Noch eine Lücke in Nextcloud', updated='2025-01-30', exploited=True)], ['A-1'])
        app.evaluate()
        self.assertEqual(self.sql('SELECT key,gone FROM risk_log'), [(risk['key'], None)], 'Der Schlüssel hängt am Namen, nicht am Hinweis')
        self.assertEqual(self.sql('SELECT title FROM alerts ORDER BY id DESC LIMIT 1'), [('Noch eine Lücke in Nextcloud',)], 'Ein neuer Hinweis meldet sich, auch wenn das Risiko schon bekannt ist')
        app.evaluate()
        self.assertEqual(self.sql('SELECT count(*) FROM alerts'), [(3,)])
        app.store_advisories('Fortinet', [], ['A-2', 'A-3'])
        app.evaluate()
        self.assertEqual(self.sql('SELECT reason FROM risk_log'), [('abgelaufen',)])

    def test_own_name_keeps_its_least_value_in_advisories(self):
        self.save(lambda d: dict(d, begriffe=[dict(name='Nextcloud', auch=[], gewicht=100)], organisation=dict(d['organisation'], name='Musterwerke')))
        app.store_advisories('Fortinet', [self.advisory('A-1', ids=(), title='Musterwerke betreibt Nextcloud ohne Schutz')])
        app.changed()
        self.assertGreaterEqual(app.load_risks()['own'][0]['score'], risiko.NAMED)

    def test_old_advisory_risks_become_one(self):
        """Bis Fassung 1 der Formel war jeder Hinweis ein eigenes Risiko. Das Update beendet sie nicht und meldet nichts noch einmal."""
        self.nextcloud()
        app.store_advisories('Fortinet', [self.advisory('A-%d' % n, ids=(), title='Lücke %d in Nextcloud' % n) for n in (1, 2)]+[self.advisory('A-3', ids=(), title='Anderes Produkt')])
        me = dict(name='A', mail='')
        app.rule_save(dict(name='Namen', gruppen=[[dict(feld='name', op='ist', wert='ja')]]), me)
        self.sql('DELETE FROM reported')
        link = dict(art='risiko', titel='t', url='')
        app.task_save(dict(titel='x', bezug=[dict(link, ref='hinweis A-1'), dict(link, ref='hinweis A-2'), dict(link, ref='cve X')]), me)
        with app.database() as db:
            db.executemany("INSERT INTO reported VALUES(1,?,'2025-01-29')", [('hinweis A-1',), ('hinweis A-2',)])
            db.executemany("INSERT INTO risk_log VALUES(?,?,'2025-01-29',?,?,'t','vorfall',85,?,NULL)", [('hinweis A-1', '2025-01-20', None, None, 85), ('hinweis A-2', '2025-01-10', None, None, 90), ('hinweis A-3', '2025-01-10', None, None, 85), ('hinweis A-1', '2025-01-02', '2025-01-05', 'neu bewertet', 85)])
        for _ in range(2):
            app.evaluate()
            self.assertEqual(self.sql('SELECT key,first,gone,reason,peak FROM risk_log ORDER BY key,first'), [('hinweis A-1', '2025-01-02', '2025-01-05', 'neu bewertet', 85), ('hinweis A-3', '2025-01-10', '2025-01-30', 'neu bewertet', 85), ('hinweis name Nextcloud', '2025-01-10', None, None, 90)])
            self.assertEqual(self.sql('SELECT count(*) FROM alerts'), [(0,)])
            row, = app.affects({})['rows']
            self.assertEqual((row['task'] or {}).get('id'), 1)
            self.assertEqual([b['ref'] for b in json.loads(self.sql('SELECT data FROM tasks')[0][0])['bezug']], ['hinweis name Nextcloud', 'cve X'])

    def fortios(self, version='7.6.3', cve='CVE-2025-1000', others=(), **extra):
        """Eine Lücke in FortiOS bis 7.4.9, eingesetzt ist die genannte Version."""
        self.nvd(dict(dict(id=cve, metrics=self.score(9.8), descriptions=[dict(lang='en', value='A flaw in Fortinet FortiOS allows access')]), **extra))
        self.sql('DELETE FROM affected WHERE cve=?', cve)
        with app.database() as db:
            data = json.dumps(dict(default='unaffected', ranges=[['7.4.0', '7.4.9', '', 'affected']], complete=True))
            db.executemany('INSERT INTO affected VALUES(?,?,?,?)', [(cve, v, p, data) for v, p in (('Fortinet', 'FortiOS'), *others)])
        app.watch_add(dict(vendor='Fortinet', product='FortiOS', version=version))

    def test_confirmed_hit_without_score_counts(self):
        """Fehlt der CVSS-Wert, zählt die Hälfte. Bisher galt die Lücke als harmlos und fehlte ganz."""
        self.fortios('7.4.3', 'CVE-2025-3000', metrics={})
        risk, = app.load_risks()['own']
        self.assertEqual((risk['title'], risk['cves'], risk['confirmed']), ('Fortinet FortiOS 7.4.3', ['CVE-2025-3000'], 1))
        self.assertIn('CVSS-Wert fehlt', risk['rating']['gaps'])
        self.sql("UPDATE watch SET version=''")
        app.refresh_matches()
        self.assertEqual((self.sql("SELECT status FROM matches WHERE kind='cve'"), app.load_risks()['own']), ([('moeglich',)], []), 'Nur möglich und ohne Wert genügt nicht')
        self.sql("UPDATE watch SET version='7.4.3'")
        self.fortios_score(5)
        self.assertEqual(app.load_risks()['own'], [], 'Ein bekannter Wert unter 7 bleibt unter der Schwelle')

    def fortios_score(self, value):
        self.sql('UPDATE n SET score=?', value)
        app.refresh_matches()

    def test_not_affected_beats_an_important_name(self):
        def state(*names, hosts=0):
            self.save(lambda d: dict(d, begriffe=[dict(name=n, auch=[], gewicht=100) for n in names]))
            self.sql('DELETE FROM scan')
            if hosts:
                self.sql("INSERT INTO scan VALUES('CVE-2025-1000',4,1,?)", hosts)
            app.changed()
            risks = app.load_risks()
            return [r['key'] for r in risks['own']], risks['ratings']['CVE-2025-1000']['score'] > 0
        app.store_advisories('Fortinet', [self.advisory('A-1', title='Fortinet FortiOS: Lücke')])
        self.fortios()
        self.assertEqual(state('Fortinet'), ([], False), 'Auch der Sicherheitshinweis dazu ist kein eigenes Risiko')
        self.assertEqual(state('FortiOS'), ([], False))
        self.assertEqual(state('Fortinet', hosts=2), (['cve CVE-2025-1000'], True), 'Tenable hat es gefunden')
        self.sql("UPDATE n SET description='A flaw in Fortinet FortiOS, reported by Nextcloud'")
        self.assertEqual(state('Fortinet', 'Nextcloud'), (['name Nextcloud'], True), 'Ein anderer Name zählt weiter')

    def test_cleared_name_is_not_fixed(self):
        """Das Update beendet solche Risiken, behoben wurde aber nichts."""
        self.save(lambda d: dict(d, begriffe=[dict(name='Fortinet', auch=[], gewicht=100)]))
        self.fortios()
        self.sql("INSERT INTO risk_log VALUES('name Fortinet','2025-01-20','2025-01-29',NULL,NULL,'Fortinet','produkt',49,49,'CVE-2025-1000')")
        app.save_day()
        self.assertEqual(self.sql('SELECT reason FROM risk_log'), [('neu bewertet',)])

    def test_related_product_is_not_cleared(self):
        """„IOS“ steckt auch in „IOS XE“. Dass IOS nicht betroffen ist, sagt nichts über Geräte mit IOS XE."""
        for n, (vendor, mine, version, other, ranges) in enumerate((('Cisco', 'IOS', '15.9', 'IOS XE Software', ['17.3.0', '17.9.4', '', 'affected']), ('Mozilla', 'Firefox', '141.0', 'Firefox ESR', ['128.0', '128.5', '', 'affected']),
                                                                   ('Microsoft', 'Windows', '10.0.22631.4169', 'Windows Server 2019', ['10.0.17763.0', '10.0.17763.6000', '', 'affected']))):
            cve = 'CVE-2025-400%d' % n
            self.nvd(dict(id=cve, metrics=self.score(9.8), descriptions=[dict(lang='en', value='A flaw in {} {}'.format(vendor, other))]))
            for table in ('affected', 'watch', 'matches'):
                self.sql('DELETE FROM '+table)
            self.sql('INSERT INTO affected VALUES(?,?,?,?)', cve, vendor, other, json.dumps(dict(default='unaffected', ranges=[ranges], complete=True)))
            app.watch_add(dict(vendor=vendor, product=mine, version=version))
            self.save(lambda d: dict(d, begriffe=[dict(name=vendor, auch=[], gewicht=100)]))
            self.assertIn('name '+vendor, [r['key'] for r in app.load_risks()['own']], other)

    def test_name_stays_when_another_product_may_be_affected(self):
        self.save(lambda d: dict(d, begriffe=[dict(name='Fortinet', auch=[], gewicht=100)]))
        self.fortios(others=[('Fortinet', 'FortiProxy')])
        self.assertEqual([r['key'] for r in app.load_risks()['own']], ['name Fortinet'], 'FortiProxy kann ebenso im Haus sein')
        self.save(lambda d: dict(d, begriffe=[dict(name='FortiOS', auch=[], gewicht=100)]))
        self.assertEqual(app.load_risks()['own'], [], 'FortiProxy ist nicht gemeint')
        # Der Hersteller heißt in einer weiteren Zeile anders, gemeint ist dieselbe Firma.
        self.sql('DELETE FROM watch')
        with app.database() as db:
            data = json.dumps(dict(default='unaffected', ranges=[['7.0', '8.0', '', 'affected']], complete=True))
            db.execute('DELETE FROM affected')
            db.executemany("INSERT INTO affected VALUES('CVE-2025-1000',?,?,?)", [('VMware', 'vCenter Server', data), ('Broadcom', 'ESXi', data)])
        self.sql("UPDATE n SET description='A flaw in VMware vCenter Server'")
        app.watch_add(dict(vendor='VMware', product='vCenter Server', version='9.0'))
        self.save(lambda d: dict(d, begriffe=[dict(name='VMware', auch=[], gewicht=100)]))
        self.assertEqual([r['key'] for r in app.load_risks()['own']], ['name VMware'])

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

    def test_incident_uses_its_own_evidence(self):
        """Ein zweiter, bestätigter Fall beim selben Lieferanten macht aus einer Behauptung keine Meldung."""
        self.sql("DELETE FROM reports")
        app.own_save({'name': 'Muster Bank AG'}, None)
        app.changed()
        score = lambda: next(r for r in app.load_risks()['own'] if r['key'] == 'vorfall c1')['rating']['parts'][0]['points']
        alone = score()
        app.own_case(dict(action='melden', id=self.sql('SELECT id FROM suppliers')[0][0]), dict(name='A', mail=''))
        app.changed()
        self.assertEqual([c['kind'] for c in app.own_list({})['rows'][0]['open']], ['gemeldet', 'behauptet'])
        self.assertEqual(score(), alone)

    def test_stored_incident_is_not_expired(self):
        """„Nicht mehr im Datenbestand“ heißt älter als 30 Tage. Eine eigene Entscheidung ist etwas anderes."""
        app.watch_add(dict(vendor='Cisco', product='ASA', version='9.16'))
        reason = lambda key: self.sql('SELECT reason FROM risk_log WHERE key=? ORDER BY first DESC', key)[0][0]
        with app.database() as db:
            db.execute("INSERT INTO breaches VALUES('Muster','Muster Bank','','2025-01-01','2025-01-28T00:00:00Z',5,'','bestätigt','','Text','https://haveibeenpwned.com/Breach/Muster')")
        app.store_advisories('Fortinet', [self.advisory('A-1', ids=(), title='Lücke bei Hausbank')])
        self.sql('DELETE FROM reports')
        self.sql('DELETE FROM claims')
        self.save(lambda d: dict(d, begriffe=[dict(name=n, auch=[], gewicht=100) for n in ('Muster Bank', 'Hausbank')]))
        self.news('Muster Bank meldet Cyberangriff', 'https://p.example/5')
        app.evaluate()
        self.sql("DELETE FROM reports")
        app.evaluate()
        first = self.sql("SELECT key,reason FROM risk_log WHERE key LIKE 'meldung %'")
        self.assertEqual([r for _, r in first], ['abgelaufen'])
        self.news('Muster Bank meldet Cyberangriff', 'https://p.example/5')
        app.evaluate()
        self.save(lambda d: dict(d, begriffe=[]))
        self.assertEqual([reason(k) for k in (first[0][0], 'panne Muster', 'hinweis name Hausbank')], ['neu bewertet']*3)

    def test_report_judged_only_for_a_name_is_not_expired(self):
        app.watch_add(dict(vendor='Cisco', product='ASA', version='9.16'))
        self.save(lambda d: dict(d, begriffe=[dict(name='Citrix', auch=[], gewicht=100)]))
        self.news('Citrix schließt kritische Lücke in NetScaler', 'https://p.example/6', topic='Ausnutzung')
        app.evaluate()
        self.save(lambda d: dict(d, begriffe=[]))
        self.assertEqual(self.sql("SELECT reason FROM risk_log WHERE title LIKE 'Citrix%'"), [('neu bewertet',)])

    def test_wrong_supplier_is_not_expired(self):
        app.watch_add(dict(vendor='Cisco', product='ASA', version='9.16'))
        app.own_save({'name': 'Muster Bank AG'}, None)
        app.save_day()
        case = self.sql('SELECT id FROM supplier_cases')[0][0]
        app.own_case(dict(action='falsch', case=case), dict(name='A', mail=''))
        app.save_day()
        self.assertEqual(self.sql('SELECT reason FROM risk_log'), [('neu bewertet',)])

    def test_tenable_counts_only_with_current_data(self):
        """Eine tote oder leere Verbindung zu Tenable ist eine Lücke in der Datenlage."""
        app.tenable.save(app.DB, dict(app.tenable.DEFAULTS, url='https://sc.intern.example', access='a'*32, secret='b'*32, enabled=True))
        def state(ok, error, *cves):
            with app.database() as db:
                db.execute('INSERT OR REPLACE INTO fetches VALUES(?,?,NULL,?,?)', (app.SCAN, ok, app.now(), error))
                db.execute('DELETE FROM scan')
                db.executemany('INSERT INTO scan VALUES(?,4,1,1)', ((c,) for c in cves))
            app.changed()
            level = app.load_risks()['level']
            return level['level'], level['coverage'], [m for m in level['missing'] if m.startswith(('Tenable', 'Der letzte'))], 'Tenable' in app.report_facts()['stale']
        self.assertEqual(state(app.now(), None, 'CVE-2025-1000')[1:], (100, [], False))
        self.assertEqual(state(app.now(), None), ('Unbekannt', 65, ['Tenable liefert keine CVEs'], True))
        app.watch_add(dict(vendor='Cisco', product='ASA', version=''))
        self.assertEqual(state('2024-06-01T00:00:00Z', 'Anmeldung abgelehnt', 'CVE-2025-1000')[1:], (90, ['Der letzte Abgleich mit Tenable ist vom 01.06.2024 und muss erneuert werden'], True))
        self.assertEqual(state(app.now(), 'Anmeldung abgelehnt', 'CVE-2025-1000')[1:], (100, ['Der letzte Abgleich mit Tenable ist gescheitert'], True))
        self.assertEqual(state(None, 'Anmeldung abgelehnt')[1:], (90, ['Tenable hat noch keine Daten geliefert'], True))
        for text in ('Der letzte Abgleich mit Tenable ist vom 01.06.2024 und muss erneuert werden', 'Der letzte Abgleich mit Tenable ist gescheitert', 'Tenable liefert keine CVEs', 'Tenable hat noch keine Daten geliefert', 'Sicherheitshinweis zu „Nextcloud“ lesen und prüfen, ob ihr betroffen seid'):
            self.assertNotEqual(sprache.english(text), text)

    def test_table_holds_every_risk(self):
        with app.database() as db:
            db.executemany("INSERT INTO catalog VALUES(?,'2025-01-20','P',?,'',0)", [('CVE-2024-%d' % n, 'Lücke %d' % n) for n in range(1000, 1060)])
            db.executemany('INSERT INTO scan VALUES(?,4,1,1)', [('CVE-2024-%d' % n,) for n in range(1000, 1060)])
        app.changed()
        self.assertEqual((app.affects({})['total'], len(app.affects({})['rows'])), (60, 30))
        self.assertEqual(app.table_file(dict(art='risiken')).decode('utf-8').count('Lücke'), 60)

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

    def test_new_formula_is_marked(self):
        app.watch_add(dict(vendor='Cisco', product='ASA', version='9.16'))
        app.save_day()
        self.sql('INSERT INTO days VALUES(?,?)', '2025-01-29', json.dumps(dict(world=5, own=10, risks=0, coverage=100, formula=1, profile='standard', top=[])))
        self.assertEqual(app.own_level()['changes']['day']['same'], False)
        c = app.course(dict(a='2025-01-29', b='2025-01-30'))
        self.assertEqual(([d['formula'] for d in c['course']], c['compare']['same']), ([1, risiko.FORMULA], False))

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
