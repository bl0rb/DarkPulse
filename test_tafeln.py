"""Tests für die Dashboards: Prüfung, Anordnung, Speicherung, Trennung der Personen und Rechte."""
import copy
import json
import random
import shutil
import subprocess
import unittest

import app
import sprache
import tafeln
from test_lagebild import Base, Web, browser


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

    def test_browser_reads_dates_like_server(self):
        cases = ['28.12.2026', '01.01.', '28.12.2026, 10:05 Uhr', 'noch nie', '12.31.2024', '10.20.1000', '10.00.2025']
        lines = [l for l in (app.ROOT/'sprache.js').read_text(encoding='utf-8').split('\n') if l.startswith(('const MONTHS=', 'const localDate='))]
        script = '\n'.join(lines)+'\nconsole.log(JSON.stringify(JSON.parse(require("fs").readFileSync(0,"utf8")).map(localDate)))'
        found = json.loads(subprocess.run(['node', '-e', script], input=json.dumps(cases), capture_output=True, text=True, check=True).stdout)
        self.assertEqual(found, ['28 Dec 2026', '1 Jan', '28 Dec 2026, 10:05', 'never', '12.31.2024', '10.20.1000', '10.00.2025'])
        self.assertEqual(found, [sprache.local_date(c) for c in cases])


class BoardPageTest(unittest.TestCase):
    """Dashboards im Browser: zwei gespeicherte, das erste ist offen."""
    BOARDS = """
     WIDGETS=%s;page='uebersicht';state={ai:{active:false},fetches:[]}
     const place={x:0,y:0,w:4,h:4},board=(id,name)=>({id,name,changed:'alt',data:{version:1,gesperrt:false,widgets:[{id:'w1',art:'notiz',titel:'',zu:false,optionen:{text:''},platz:{gross:{...place},mittel:{...place},klein:{...place,w:2}}}]}})
     const list=()=>({templates:[],start:null,wechsel:[],takt:60,wahl:{},namen:{},rows:[board(1,'Eins'),board(2,'Zwei')]})
     takeBoards(list());drawBoard()
     const lost=()=>{throw new TypeError('Failed to fetch')},conflict={status:409,data:{error:'Dieses Dashboard wurde inzwischen in einem anderen Fenster geändert'}}
     let posts=0
    """ % json.dumps(tafeln.WIDGETS)

    def run_page(self, script, **env):
        return browser(self.BOARDS+script, **env)

    def test_catalogue(self):
        """Jedes Widget hat eine Skizze. Zu verlieren gibt es im Katalog nichts, deshalb schließt ihn ein Klick daneben. Formulare bleiben offen."""
        found = self.run_page("""
         GROUPS=%s;const mode=()=>$('detail').getAttribute('closedby'),seen=[]
         catalog();const drawn=$('info').querySelectorAll('.sketch');seen.push(drawn.length===Object.keys(WIDGETS).length&&drawn.every(s=>s.children.length),mode())
         settings(widgetOf('w1'));seen.push(mode())
         closeDialog();catalog();show([...seen,mode()])""" % json.dumps(tafeln.REGISTER['gruppen']))
        self.assertEqual(found, [True, 'any', 'closerequest', 'any'])

    def test_other_buttons_do_not_drag(self):
        """Rechtsklick und zweiter Finger beginnen kein Ziehen und dürfen das Zeichnen nicht anhalten."""
        found = self.run_page("""
         const press=more=>({button:0,isPrimary:true,pointerId:1,clientX:5,clientY:5,currentTarget:new Element('button'),preventDefault(){},...more}),seen=[]
         for(const more of [{button:2},{isPrimary:false}]){grab(press(more),widgetOf('w1'),'x');seen.push(!!B.dragging)}
         const e=press();grab(e,widgetOf('w1'),'x');seen.push(!!B.dragging)
         grab(press({isPrimary:false}),widgetOf('w1'),'x');seen.push(!!B.dragging)
         e.currentTarget.onpointerup();seen.push(!!B.dragging)
         show(seen)""")
        self.assertEqual(found, [False, False, True, True, False])

    def test_saving_recovers_after_conflict_and_lost_connection(self):
        found = self.run_page("""
         answer=path=>path==='/tafeln/speichern'?(posts++,conflict):lost()
         alter(data=>{data.widgets[0].titel='Neu'})
         await save().catch(()=>{})
         const after=[!!storing,!!boardNow().offen,$('boardSaved').textContent,[...timers.values()].some(t=>t.run===save)]
         answer=path=>path==='/tafeln/speichern'?(posts++,conflict):{data:list()}
         await save();after.push(posts,!!boardNow().offen,widgetOf('w1').titel)
         await openBoard(2);after.push(B.id)
         show(after)""")
        self.assertEqual(found, [False, True, 'Nicht gespeichert. Keine Verbindung zum lokalen Server', True, 2, False, '', 2])

    def test_rejection_stays_visible_after_editing(self):
        found = self.run_page("""
         answer=()=>({status:400,data:{error:'Grund'}})
         setEdit(true);alter(data=>{data.widgets[0].titel='Neu'});await save()
         setEdit(false);const after=[$('boardSaved').textContent]
         answer=()=>({data:{id:1,changed:'neu'}});await save();setEdit(true);after.push($('boardSaved').textContent)
         show(after)""")
        self.assertEqual(found, ['Nicht gespeichert. Grund', ''])

    def test_rejected_board_is_not_sent_again(self):
        """Was der Server ablehnt, wird durch Wiederholen nicht richtig. Ein Ausfall dagegen geht vorbei."""
        script = """
         answer=()=>({status:%d,data:{error:'Grund'}})
         alter(data=>{data.widgets[0].titel='Neu'})
         await save()
         show([$('boardSaved').textContent,!!boardNow().offen,[...timers.values()].filter(t=>t.run===save).map(t=>t.ms)])"""
        self.assertEqual(self.run_page(script % 400), ['Nicht gespeichert. Grund', True, []])
        self.assertEqual(self.run_page(script % 503), ['Nicht gespeichert. Grund', True, [8000]])

    def test_change_during_rejection_is_still_sent(self):
        found = self.run_page("""
         let reply;answer=()=>{posts++;return posts===1?new Promise(done=>{reply=done}):{data:{id:1,changed:'neu'}}}
         alter(data=>{data.widgets[0].titel='Falsch'})
         const first=save();await rest()
         alter(data=>{data.widgets[0].titel='Richtig'})
         reply({status:400,data:{error:'Grund'}});await first
         for(const t of [...timers.values()].filter(t=>t.run===save))await t.run()
         show([posts,!!boardNow().offen,$('boardSaved').textContent])""")
        self.assertEqual(found, [2, False, 'Gespeichert'])

    def test_shortcuts_match_the_server(self):
        found = self.run_page("""
         const seen={},w={...widgetOf('w1'),art:'links'}
         boardNow().data.widgets=[w]
         for(const page of [...Object.keys(PAGES),'constructor','geheim']){
          w.optionen={links:[{name:'x',url:'#'+page}]};$('detail').open=false;settings(w)
          await $('info').querySelector('form').onsubmit({preventDefault(){}})
          seen[page]=!$('detail').open
         }
         show(seen)""")
        self.assertEqual({p for p, fine in found.items() if fine}, set(tafeln.PAGES))

    def test_last_update_uses_local_day(self):
        found = self.run_page("show(VIEWS.stand({d:{fetches:[{ok:'2026-12-29T23:30:00Z'}]}}).textContent)", TZ='Europe/Berlin')
        self.assertEqual(found, '00:30letzter Abruf am 30.12.2026')

    # Eine Wand, deren Uhr der Test stellt. „said“ zählt, wie oft der Stempel neu geschrieben und damit angesagt wird.
    WALL = """
     let now=Date.parse('2026-12-30T09:05:00Z'),said=0;Date.now=()=>now
     const el=$('wallStamp'),write=el.replaceChildren;el.replaceChildren=function(...list){said++;write.apply(this,list)}
     const down=()=>{answer=lost},up=()=>{answer=()=>({data:state})},text=()=>{tick();return el.textContent}
     state.fetches=[{ok:'2026-12-29T22:00:00Z'},{ok:'2026-12-30T09:00:00Z'},{ok:null,error:'Grund'}];render=()=>{};progress=()=>false
    """

    def test_wall_shows_a_stamp_only_while_the_overview_is_missing(self):
        found = self.run_page(self.WALL+"""
         down();await refreshOverview();const seen=[text()]
         up();await refreshOverview();wall(true);seen.push(text())
         down();await refreshOverview();seen.push(el.textContent,text())
         answer=path=>path==='/overview'?{status:500,data:{error:'Grund'}}:{data:{}}
         await watchJob();seen.push(text());await get('/data');seen.push(text(),said)
         up();await watchJob();seen.push(text(),stale)
         down();await refreshOverview();seen.push(text());wall(false);seen.push(el.textContent)
         show(seen)""", TZ='Europe/Berlin')
        gone, refused = 'Datenstand 30.12.2026, 10:00 · Keine Verbindung zum lokalen Server', 'Datenstand 30.12.2026, 10:00 · Grund'
        self.assertEqual(found, ['', '', gone, gone, refused, refused, 2, '', False, gone, ''])
        self.assertEqual(sprache.english(gone), 'Data as of 30 Dec 2026, 10:00 · No connection to the local server')

    def test_wall_notices_failed_polling_for_hours(self):
        """Jeder gescheiterte Versuch zeigt denselben Text und sagt ihn nicht noch einmal an."""
        found = self.run_page(self.WALL+"""
         wall(true);down();const seen=[]
         for(let i=0;i<3;i++){await watchJob();now+=4*36e5;text()}
         seen.push(text(),said);up();await watchJob();state.fetches=[{ok:'2026-12-30T21:00:00Z'}];seen.push(text(),said)
         answer=()=>new Promise(()=>{});watchJob();now+=6e4;seen.push(text());now+=36e5;seen.push(text())
         up();await get('/data');seen.push(text())
         show(seen)""", TZ='Europe/Berlin')
        self.assertEqual(found, ['Datenstand 30.12.2026, 10:00 · Keine Verbindung zum lokalen Server', 1, '', 2, '', 'Datenstand 30.12.2026, 22:00 · Der Server antwortet nicht', ''])
        self.assertEqual(sprache.english(found[5]), 'Data as of 30 Dec 2026, 22:00 · The server is not responding')

    def test_wall_notices_old_data(self):
        """Antwortet der Server, holt aber nichts mehr ab, sind die Zahlen trotzdem alt."""
        found = self.run_page(self.WALL+"""
         wall(true);const seen=[text()];now+=25*36e5;up();await get('/data');seen.push(text())
         state.fetches=[{ok:null}];show([...seen,text()])""", TZ='Europe/Berlin')
        self.assertEqual(found, ['', 'Datenstand 30.12.2026, 10:00 · Seit über 24 Stunden kein neuer Abruf', 'Datenstand noch nie · Noch kein erfolgreicher Abruf'])
        self.assertEqual([sprache.english(t.replace('noch nie', 'never')) for t in found[1:]], ['Data as of 30 Dec 2026, 10:00 · No new update for more than 24 hours', 'No data yet · No successful update yet'])

    def test_wall_notices_that_no_source_answers(self):
        found = self.run_page(self.WALL+"""
         wall(true);const tried='2026-12-30T09:30:00Z',ok='2026-12-30T09:00:00Z',seen=[]
         for(const errors of [['x',null],['x','x']]){state.fetches=errors.map(error=>({ok,tried,error}));seen.push(text())}
         show(seen)""", TZ='Europe/Berlin')
        self.assertEqual((found[0], found[1].split(' · ')[-1]), ('', 'Keine Quelle erreichbar'))

    def test_wall_stamp_is_announced_politely(self):
        page = (app.ROOT/'index.html').read_text(encoding='utf-8')
        self.assertIn('<p id="wallStamp" role="status"></p>', page)
        style = (app.ROOT/'style.css').read_text(encoding='utf-8')
        self.assertNotRegex(style, r'#wallStamp[^}]*display:none', 'Ein ausgeblendeter Bereich sagt seine Änderung nicht an')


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
