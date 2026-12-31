"""Tests für Maßnahmen, persönliche Briefings, Berichte und Exporte."""
import csv
import io
import json
import re
import unittest
from unittest.mock import patch

import app
import berichte
import ki
import massnahmen
from test_lagebild import Web, browser


class TaskRuleTest(unittest.TestCase):
    def test_check(self):
        t = massnahmen.check(dict(titel=' Update  einspielen '))
        self.assertEqual((t['titel'], t['status'], t['prioritaet'], t['bezug']), ('Update einspielen', 'offen', 'mittel', []))
        link = dict(art='cve', ref='CVE-2025-1', titel='x', url='https://nvd.nist.gov/')
        self.assertEqual(len(massnahmen.check(dict(titel='x', bezug=[link, link]))['bezug']), 1)
        for bad in (None, {}, dict(titel=''), dict(titel='x', status='x'), dict(titel='x', status=[]), dict(titel='x', prioritaet='x'), dict(titel='x', faellig='31.12.2025'), dict(titel='x', faellig=5), dict(titel='x', status='akzeptiert'), dict(titel='x', status='akzeptiert', begruendung='kurz'),
                    dict(titel='x', fremd=1), dict(titel='x', bezug=[dict(link, url='http://x')]), dict(titel='x', bezug=[dict(link, url='javascript:1')]), dict(titel='x', bezug=[dict(link, art='x')]), dict(titel='x', bezug=[link]*31), dict(titel='x', beschreibung='a\x00')):
            with self.assertRaises(ValueError, msg=str(bad)[:90]):
                massnahmen.check(bad)

    def test_due(self):
        due = lambda **k: massnahmen.due(massnahmen.check(dict(dict(titel='x'), **k)), '2025-01-10')
        self.assertEqual([due(faellig='2025-01-09'), due(faellig='2025-01-17'), due(faellig='2025-02-17'), due(faellig='2025-01-01', status='behoben')], ['ueberfaellig', 'bald', '', ''])
        self.assertEqual(due(status='akzeptiert', begruendung='Wird im März abgelöst', wiedervorlage='2025-01-10'), 'vorlage')

    LIST = """
     page='massnahmen';for(const id of ['tkQ','tkState','tkPrio','tkDue','tkWho'])$(id).value=''
     let total=31;const task=id=>({id,titel:'Maßnahme '+id,status:'offen',prioritaet:'mittel',verantwortlich:'',faellig:'',frist:'',changed:'x'})
     const all=()=>Array.from({length:total},(_,i)=>task(i+1)),reply=path=>{const from=+new URLSearchParams(path.split('?')[1]).get('page')*30;return {data:{total,rows:all().slice(from,from+30),people:[],counts:{offen:total},active:total,late:0,soon:0,again:0}}}
     answer=reply;const footer=()=>[$('tkTotal').textContent,!!$('tkPrev').disabled,!!$('tkNext').disabled]
    """

    def test_list_stays_within_its_pages(self):
        found = browser(self.LIST + """
         await taskPage();const seen=[footer()]
         $('tkNext').onclick();seen.push([!!$('tkPrev').disabled,!!$('tkNext').disabled]);await rest();seen.push(footer())
         total=30;await taskPage();seen.push(footer(),M.page)
         total=0;await taskPage();seen.push(footer())
         show(seen)""")
        self.assertEqual(found, [['1–30 von 31', True, False], [True, True], ['31–31 von 31', False, True], ['1–30 von 30', True, True], 0, ['Keine Treffer', True, True]])

    def test_failed_page_change_returns(self):
        found = browser(self.LIST + """
         await taskPage();answer=()=>({status:500,data:{error:'Grund'}})
         $('tkNext').onclick();await rest();const seen=[M.page,...footer(),$('notice').textContent]
         answer=reply;$('tkNext').onclick();await rest();show([...seen,...footer()])""")
        self.assertEqual(found, [0, '1–30 von 31', True, False, 'Daten konnten nicht geladen werden. Grund', '31–31 von 31', False, True])

    def test_late_task_does_not_replace_newer_dialog(self):
        found = browser(self.LIST + """
         const open=[],title=()=>$('info').querySelector('h1').textContent;answer=()=>new Promise((done,lost)=>open.push({done,lost}))
         taskOpen(1);taskOpen(2);taskForm({titel:'Angefangen'});await rest()
         open[0].done({data:task(1)});open[1].lost(Error('zu spät'));await rest();const seen=[title(),$('notice').textContent]
         taskOpen(3);await rest();open[2].done({data:task(3)});await rest();show([...seen,title()])""")
        self.assertEqual(found, ['Neue Maßnahme', '', 'Maßnahme 3'])


class TaskWebTest(Web):
    def send(self, path, data, cookie=None):
        code, body, _ = self.call('POST', path, json.dumps(data), Origin='http://'+self.host, Cookie=cookie or self.local)
        return code, json.loads(body)

    def get(self, path):
        return json.loads(self.call('GET', path)[1])

    def test_life_cycle(self):
        number = self.send('/massnahmen/speichern', dict(titel='FortiOS aktualisieren', verantwortlich='Kim', faellig='2025-01-01', prioritaet='hoch', bezug=[dict(art='risiko', ref='produkt fortinet fortios', titel='FortiOS', url='')]))[1]['id']
        page = self.get('/massnahmen')
        self.assertEqual((page['total'], page['late'], page['people']), (1, 1, ['Kim']))
        t = self.get('/massnahmen?id={}'.format(number))
        form = {k: t[k] for k in massnahmen.FIELDS}
        self.assertEqual(self.send('/massnahmen/speichern', dict(form, id=number, changed=t['changed'], status='akzeptiert'))[0], 400, 'Ohne Begründung')
        self.assertEqual(self.send('/massnahmen/speichern', dict(form, id=number, changed=t['changed'], status='akzeptiert', begruendung='Wird im März abgelöst'))[0], 200)
        self.assertEqual(self.send('/massnahmen/speichern', dict(form, id=number, changed=t['changed']))[0], 409)
        self.assertEqual(self.send('/massnahmen/kommentar', dict(id=number, text='Zeile 1\nZeile 2'))[0], 200)
        log = self.get('/massnahmen?id={}'.format(number))['log']
        self.assertEqual([x['kind'] for x in log], ['kommentar', 'geaendert', 'angelegt'])
        self.assertEqual((log[1]['who'], log[1]['text'][-2:] and ['Status', 'Offen', 'Risiko akzeptiert'] in log[1]['text']), ('Chefin', True))
        self.assertEqual([self.get('/massnahmen?'+q)['total'] for q in ('status=aktiv', 'status=akzeptiert', 'q=forti', 'q=cisco', 'person=kim', 'prioritaet=gering')], [0, 1, 1, 0, 1, 0])
        self.assertEqual(self.call('GET', '/massnahmen?status=x')[0], 400)
        self.assertEqual(self.call('GET', '/massnahmen?id=99')[0], 404)

    def test_rights(self):
        app.entra.save(app.DB, dict(app.entra.DEFAULTS, enabled=True, tenant='00000000-0000-0000-0000-000000000001', client='00000000-0000-0000-0000-000000000002', secret='geheim'))
        with app.database() as db:
            db.execute("INSERT INTO people VALUES('m@firma.example','mitglied','aktiv','oid-m','M',0,?,'x',NULL)", (app.now(),))
            member = 'lagebild_session='+app.open_session(db, 'm@firma.example', 'oid-m')
        number = self.send('/massnahmen/speichern', dict(titel='x'), member)[1]['id']
        self.assertEqual(self.send('/massnahmen/loeschen', dict(id=number), member)[0], 403)
        self.assertEqual(self.send('/massnahmen/loeschen', dict(id=number))[0], 200)
        self.assertEqual(self.sql('SELECT count(*) FROM task_log'), [(0,)])
        self.assertEqual([self.call('GET', '/tabelle.csv?art='+k, Cookie=member)[0] for k in ('lieferanten', 'risiken')], [403, 200], 'Die Lieferantenliste speichert nur ein Verwalter')
        for path in ('/massnahmen', '/briefings', '/bericht.pdf', '/bericht.json', '/tabelle.csv?art=risiken'):
            self.assertEqual(self.call('GET', path, Cookie='')[0], 401, path)

    def test_reports(self):
        self.nvd(dict(id='CVE-2025-1000', metrics=self.score(9.8)))
        self.send('/massnahmen/speichern', dict(titel='=HYPERLINK("x")', status='akzeptiert', begruendung='Nur ein Test (mit Klammer)'))
        for kind in berichte.REPORTS:
            for lang in ('', '&lang=en'):
                code, data, headers = self.call('GET', '/bericht.pdf?art='+kind+lang)
                self.assertEqual((code, headers['Content-Type'], data[:5]), (200, 'application/pdf', b'%PDF-'), kind)
                for i, offset in enumerate(re.findall(rb'(\d{10}) 00000 n', data), 1):
                    self.assertTrue(data[int(offset):].startswith(b'%d 0 obj' % i))
        report = self.get('/bericht.json?art=dora&teile=lage')
        self.assertEqual([s['key'] for s in report['sections']], ['lage', 'rahmen', 'daten'], 'Der Hinweis zu den Grenzen lässt sich nicht abwählen')
        self.assertIn(berichte.NO_PROOF, [i['text'] for s in report['sections'] for i in s['items']])
        for bad in ('/bericht.pdf?art=x', '/bericht.pdf?teile=x', '/bericht.json?tage=8', '/tabelle.csv', '/tabelle.csv?art=x', '/briefings?art=x'):
            self.assertEqual(self.call('GET', bad)[0], 400, bad)
        for kind in app.TABLES:
            code, data, headers = self.call('GET', '/tabelle.csv?art='+kind)
            self.assertEqual((code, headers['Content-Type']), (200, 'text/csv; charset=utf-8'), kind)
        rows = list(csv.reader(io.StringIO(self.call('GET', '/tabelle.csv?art=massnahmen')[1].decode('utf-8-sig')), delimiter=';'))
        self.assertEqual(rows[1][1], '\'=HYPERLINK("x")', 'Excel darf nichts ausführen')

    def test_briefings_work_without_anything(self):
        for kind in berichte.BRIEFINGS:
            b = self.get('/briefings?art='+kind)
            self.assertTrue(all(s['items'] or s['empty'] for s in b['sections']), kind)


class PersonalAiTest(Web):
    def settings(self, url, **extra):
        return ki.update(dict(ki.DEFAULTS), dict(dict(enabled=True, watch=False, url=url, model='m', personal=True), **extra))

    def test_only_within_the_own_network(self):
        for url in ('https://api.example.com/v1', 'https://8.8.8.8/v1', 'https://134744072/v1', 'https://0x08080808/v1', 'https://[::ffff:8.8.8.8]/v1'):
            with self.assertRaises(ValueError):
                self.settings(url)
        local = self.settings('http://host.docker.internal:11434/v1')
        app.own_save({'name': 'Geheimer Lieferant AG'}, None)
        self.assertIn(app.PERSONAL, app.ai_personal(local))
        self.assertEqual(app.ai_personal(dict(local, url='https://api.example.com/v1')), {}, 'Auch unmittelbar vor dem Senden geprüft')
        self.assertEqual(app.ai_personal(dict(local, personal=False)), {})

    def test_prompts(self):
        sent = []
        with patch.object(ki, 'ask', side_effect=lambda s, prompt: sent.append(prompt) or 'Text.'):
            ki.save(app.DB, ki.update(dict(ki.DEFAULTS), dict(enabled=True, watch=True, url='https://api.example.com/v1', model='m')))
            app.task_save(dict(titel='Geheime Maßnahme'), dict(name='A', mail=''))
            app.summarize(ki.load(app.DB), True)
            self.assertNotIn('Geheime', ''.join(sent))
            ki.save(app.DB, self.settings('http://localhost:11434/v1'))
            app.summarize(ki.load(app.DB), True)
            self.assertIn('Geheime Maßnahme', sent[-1])



if __name__ == '__main__':
    unittest.main()
