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
import funktionen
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
        both = massnahmen.check(dict(titel='x', faellig='2025-01-12', wiedervorlage='2025-01-10'))
        self.assertEqual((massnahmen.due(both, '2025-01-10'), massnahmen.again(both, '2025-01-10')), ('bald', True), 'Eine nahe Frist verdeckt die Wiedervorlage nicht')

    LIST = """
     page='massnahmen';for(const id of ['tkQ','tkState','tkPrio','tkDue','tkWho'])$(id).value=''
     let total=31;const task=id=>({id,titel:'Maßnahme '+id,status:'offen',prioritaet:'mittel',verantwortlich:'',person:'',faellig:'',wiedervorlage:'',beschreibung:'',begruendung:'',empfehlung:'',bezug:[],log:[],frist:'',changed:'2026-12-31T08:00:00Z x'})
     const all=()=>Array.from({length:total},(_,i)=>task(i+1)),reply=path=>{const from=+new URLSearchParams(path.split('?')[1]).get('page')*30;return {data:{total,rows:all().slice(from,from+30),people:[],others:[],ich:'0',konten:[['0','Test']],counts:{offen:total},active:total,late:0,soon:0,again:0}}}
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
         const open=[],title=()=>$('info').querySelector('h1').textContent;answer=()=>new Promise((done,lost)=>open.push({done,lost}));knowPeople({ich:'0',konten:[['0','Test']]})
         taskOpen(1);taskOpen(2);newTask({titel:'Angefangen'});await rest()
         open[0].done({data:task(1)});open[1].done({data:task(2)});await rest();const seen=[title(),$('detail').open,!!$('task').open]
         closeDialog();taskOpen(3);await rest();open[2].done({data:task(3)});await rest();show([...seen,TK.task.id,!!$('task').open,!!$('detail').open])""")
        self.assertEqual(found, ['Neue Maßnahme', True, False, 3, True, False])


class TaskFieldTest(unittest.TestCase):
    OLD = massnahmen.check(dict(titel='Alt', verantwortlich='Kim', faellig='2025-02-01', wiedervorlage='2025-03-01', beschreibung='Text', bezug=[dict(art='cve', ref='CVE-2025-1', titel='x', url='')]))

    def test_only_given_fields_change(self):
        """Was eine Ansicht ausblendet, schickt sie nicht mit. Es darf dadurch nicht verschwinden."""
        new = massnahmen.changed(self.OLD, dict(status='arbeit'))
        self.assertEqual(massnahmen.differences(self.OLD, new), [['Status', 'Offen', 'In Bearbeitung']])
        self.assertEqual({k: v for k, v in new.items() if k != 'status'}, {k: v for k, v in self.OLD.items() if k != 'status'})
        for bad in (dict(fremd=1), dict(status='x'), dict(status='akzeptiert'), dict(titel=''), dict(person='Kim'), None):
            with self.assertRaises(ValueError, msg=str(bad)):
                massnahmen.changed(self.OLD, bad)

    def test_free_name_ends_the_assignment(self):
        mine = massnahmen.changed(self.OLD, dict(person='a'*16))
        self.assertEqual(massnahmen.differences(self.OLD, mine), [['Verantwortlich', 'Kim', 'Kim (Konto)']])
        self.assertEqual(massnahmen.changed(mine, dict(verantwortlich='Firma Schulz'))['person'], '')
        self.assertEqual(massnahmen.changed(mine, dict(titel='Neu'))['person'], 'a'*16)

    def test_older_tasks_lack_new_fields(self):
        old = {k: v for k, v in self.OLD.items() if k not in massnahmen.EMPTY}
        self.assertEqual(massnahmen.differences(old, massnahmen.changed(dict(massnahmen.EMPTY, **old), {})), [])

    def test_twins(self):
        rows = [dict(self.OLD, id=1), dict(self.OLD, id=2, status='behoben'), dict(self.OLD, id=3, titel='Anderes', bezug=[])]
        found = lambda **k: [t['id'] for t in massnahmen.twins(rows, massnahmen.check(dict(dict(titel='Neu'), **k)))]
        self.assertEqual([t['id'] for t in massnahmen.twins([dict(self.OLD, id=1, titel='Проверить сервер', bezug=[])], massnahmen.check(dict(titel='Обновить пароли')))], [], 'Andere Schriften sind nicht alle gleich')
        self.assertEqual([found(), found(titel=' ALT '), found(bezug=[dict(art='cve', ref='CVE-2025-1', titel='y', url='')]), found(bezug=[dict(art='meldung', ref='CVE-2025-1', titel='y', url='')])], [[], [1], [1], []])

    def test_order_and_filters(self):
        make = lambda i, **k: dict(massnahmen.check(dict(dict(titel='T{}'.format(i)), **k)), id=i, changed='2025-01-0{}'.format(i))
        rows = [make(1, prioritaet='gering', faellig='2025-01-01'), make(2, prioritaet='kritisch', bezug=[dict(art='hinweis', ref='7', titel='h', url='')]), make(3, status='behoben', verantwortlich='Kim')]
        for r in rows:
            r['frist'], r['wieder'] = massnahmen.due(r, '2025-01-05'), massnahmen.again(r, '2025-01-05')
        order = lambda *a: [r['id'] for r in massnahmen.ordered(rows, *a)]
        self.assertEqual([order(), order('prioritaet'), order('faellig'), order('neu'), order('geaendert'), order('geaendert', True), order('titel', True)], [[1, 2, 3], [2, 3, 1], [1, 2, 3], [3, 2, 1], [3, 2, 1], [1, 2, 3], [3, 2, 1]])
        fits = lambda **k: [r['id'] for r in rows if massnahmen.chooser(k, 'x')(r)]
        self.assertEqual([fits(status='fertig'), fits(herkunft='hinweis'), fits(herkunft='selbst'), fits(frist='ohne'), fits(zustaendig='niemand'), fits(zustaendig='ich'), fits(bezug='h 7')], [[3], [2], [1, 3], [2, 3], [1, 2], [], [2]])
        for bad in (dict(herkunft='x'), dict(zustaendig='x'), dict(frist='x')):
            with self.assertRaises(ValueError):
                massnahmen.chooser(bad)
        with self.assertRaises(ValueError):
            massnahmen.ordered(rows, 'x')


class TaskPageTest(unittest.TestCase):
    """Liste, Board, Detailansicht und Schnellerfassung im Browser."""
    TASK = """
     location.hash='#massnahmen';page='massnahmen';world={};const TASKS=[{id:1,status:'offen'},{id:2,status:'arbeit'},{id:3,status:'behoben'}].map(t=>({titel:'Maßnahme '+t.id,prioritaet:'mittel',verantwortlich:'',person:'',faellig:'',wiedervorlage:'2027-01-01',beschreibung:'Alt',begruendung:'',empfehlung:'Update einspielen',bezug:[],log:[],frist:'',wieder:false,changed:'2026-12-31T08:00:00Z x',...t}))
     const asked=[],sent=[];let refuse=null
     const base={people:[],others:[],ich:'0000000000000000',konten:[['0000000000000000','Test'],['1111111111111111','Anna']],counts:{},active:2,late:0,soon:0,again:0,mine:0,nobody:2}
     answer=(path,o)=>{
      if(o?.method==='POST'){const body=JSON.parse(o.body);sent.push([path,body]);if(refuse)return refuse;if(path==='/massnahmen/speichern'&&body.id){const t=TASKS.find(t=>t.id===body.id);Object.assign(t,body,{changed:t.changed+'x'});return {data:{id:t.id,changed:t.changed}}}return {data:{id:9,changed:'n'}}}
      asked.push(path);const q=new URLSearchParams(path.split('?')[1]||'')
      if(path.startsWith('/massnahmen/bezuege'))return {data:{rows:{'cve CVE-2026-1':[{id:1,titel:'Maßnahme 1',status:'offen',frist:'',verantwortlich:''}]}}}
      if(q.get('id'))return {data:{...TASKS.find(t=>t.id===+q.get('id')),...base}}
      if(q.get('ansicht'))return {data:{...base,total:3,spalten:LANES.map(s=>({status:s,total:TASKS.filter(t=>t.status===s).length,rows:TASKS.filter(t=>t.status===s)})),entscheidungen:['akzeptiert','nicht'].map(s=>({status:s,total:TASKS.filter(t=>t.status===s).length,rows:TASKS.filter(t=>t.status===s)}))}}
      return {data:{...base,total:3,rows:TASKS}}}
     const lanes=()=>[...$('tkBoard').querySelectorAll('.lane')].map(l=>[l.dataset.lane,[...l.querySelectorAll('.card')].map(c=>+c.dataset.task)]).map(([s,ids])=>s+':'+ids),event={preventDefault(){},submitter:{}}
    """

    def page(self, script, **features):
        s = funktionen.merge(funktionen.clean({}), dict(funktionen={'tasks.'+k: v for k, v in features.items()}), dict.fromkeys(('tenable', 'ki', 'ki_persoenlich', 'verwalter'), True)) if features else funktionen.clean({})
        return browser(self.TASK + script, settings=funktionen.full(s))

    def test_without_kanban(self):
        """Kein Umschalter, keine Abfrage des Boards, nichts zum Ziehen."""
        found = self.page("""M.view='board';await taskPage();show([!!$('tkView').hidden,$('tkView').childElementCount,asked,$('tkBoard').childElementCount,!!$('tkList').hidden])""")
        self.assertEqual((found[0], found[1], found[3], found[4]), (True, 0, 0, False))
        self.assertFalse([p for p in found[2] if 'board' in p])

    def test_board_moves_and_comes_back(self):
        found = self.page("""
         M.view='board';await taskPage();const seen=[lanes()]
         await boardMove(M.data.spalten[0].rows[0],'arbeit');seen.push(sent[0],lanes())
         refuse={status:409,data:{error:'Diese Maßnahme wurde inzwischen geändert. Bitte neu öffnen'}}
         const wait=boardMove(M.data.spalten[1].rows[0],'behoben');seen.push(lanes());await wait;seen.push(lanes(),$('toast').textContent.startsWith('Nicht verschoben.'))
         show(seen)""", kanban=True)
        self.assertEqual(found[0], ['offen:1', 'arbeit:2', 'pruefung:', 'behoben:3'])
        self.assertEqual(found[1], ['/massnahmen/speichern', dict(id=1, changed='2026-12-31T08:00:00Z x', status='arbeit')])
        self.assertEqual(found[2:], [['offen:', 'arbeit:1,2', 'pruefung:', 'behoben:3'], ['offen:', 'arbeit:2', 'pruefung:', 'behoben:1,3'], ['offen:', 'arbeit:1,2', 'pruefung:', 'behoben:3'], True])

    def test_board_by_keyboard(self):
        found = self.page("""
         M.view='board';await taskPage();const card=$('tkBoard').querySelectorAll('.card')[0]
         card.onkeydown({...event,key:'ArrowLeft',altKey:true});card.onkeydown({...event,key:'ArrowRight',altKey:false});const none=sent.length
         card.onkeydown({...event,key:'ArrowRight',altKey:true});await rest();show([none,sent[0][1].status,$('tkSay').textContent])""", kanban=True)
        self.assertEqual(found, [0, 'arbeit', 'Verschoben nach In Bearbeitung'])

    def test_hidden_parts_are_never_sent(self):
        """Ohne Wiedervorlage, Kommentare, Person und Empfehlung fehlen die Felder, und beim Speichern bleiben ihre Werte unberührt."""
        found = self.page("""
         await taskOpen(1);const text=$('taskMain').textContent,words=['Wiedervorlage','Verantwortlich','Handlungsempfehlung','Kommentieren','Fälligkeit'].map(w=>text.includes(w))
         setDraft({titel:'Neu'});await taskSave();show([words,sent[0][1],TASKS[0].wiedervorlage,TASKS[0].empfehlung])""", reminders=False, comments=False, assignments=False, recommendations=False)
        self.assertEqual(found, [[False, False, False, False, True], dict(id=1, changed='2026-12-31T08:00:00Z x', titel='Neu'), '2027-01-01', 'Update einspielen'])

    def test_filters_follow_the_features(self):
        found = self.page("""
         await taskPage();const quick=()=>[...$('tkQuick').children].map(b=>b.dataset.key),heads=()=>[...$('tkRows').querySelectorAll('th')].length
         const seen=[quick(),heads(),$('tkCards').childElementCount];setFilter({zustaendig:'ich',frist:'vorlage'},true);await rest();show([...seen,asked.at(-1)])""", reminders=False, assignments=False)
        self.assertEqual(found[:3], [['schnell aktiv', 'schnell ueberfaellig', 'schnell fertig', 'schnell alle'], 6, 3])
        self.assertNotRegex(found[3], 'zustaendig|frist')

    def test_unsaved_changes_are_kept(self):
        found = self.page("""
         await taskOpen(1);setDraft({beschreibung:'Neu'});taskOpen(2);await rest()
         const seen=[TK.task.id,$('taskFoot').textContent.includes('ungespeicherte')];closeTask();seen.push(TK.task?.id)
         $('taskFoot').querySelectorAll('button')[2].onclick();seen.push(TK.draft.beschreibung,!!$('task').open)
         taskOpen(2);await rest();$('taskFoot').querySelectorAll('button')[1].onclick();await rest();show([...seen,TK.task.id,Object.keys(TK.draft).length,sent.length])""")
        self.assertEqual(found, [1, True, 1, 'Neu', True, 2, 0, 0])

    def test_opening_the_same_task_again_keeps_everything(self):
        found = self.page("""
         await taskOpen(1);setDraft({beschreibung:'Neu'});await taskOpen(1);const seen=[TK.draft.beschreibung,asked.filter(p=>p.includes('id=1')).length]
         taskMove(TASKS[0],'akzeptiert');await rest();show([...seen,TK.draft.beschreibung,TK.decide,!!$('taskFoot').querySelector('textarea')])""")
        self.assertEqual(found, ['Neu', 1, 'Neu', 'akzeptiert', True])

    def test_started_comment_stays_with_its_task(self):
        found = self.page("""
         await taskOpen(1);TK.comment='Nur für 1';taskOpen(2);await rest();const seen=[TK.task.id,$('taskFoot').textContent.includes('ungespeicherte')]
         $('taskFoot').querySelectorAll('button')[0].onclick();await rest();show([...seen,sent,TK.task.id,TK.comment||''])""")
        self.assertEqual(found, [1, True, [['/massnahmen/kommentar', dict(id=1, text='Nur für 1')]], 2, ''])

    def test_comment_does_not_hide_a_foreign_change(self):
        """Der Kommentar lädt nur den Verlauf nach. Sonst überschriebe das nächste Speichern die Fassung der anderen Person ohne Warnung."""
        found = self.page("""
         await taskOpen(1);setDraft({beschreibung:'Meins'});Object.assign(TASKS[0],{changed:'fremd',beschreibung:'Von Ben',log:[{at:'2026-12-31T08:00:00Z',who:'Ben',kind:'kommentar',text:'Hallo'}]})
         TK.comment='x';await commentForm().onsubmit(event);const seen=[TK.draft.beschreibung,$('taskMain').textContent.includes('Hallo')];await taskSave();show([...seen,sent.at(-1)[1].changed])""")
        self.assertEqual(found, ['Meins', True, '2026-12-31T08:00:00Z x'])

    def test_double_click_saves_once(self):
        found = self.page("""
         await taskOpen(1);setDraft({beschreibung:'A'});const first=taskSave(),second=taskSave();setDraft({titel:'Weiter getippt'});await Promise.all([first,second]);await rest()
         show([sent.length,TK.draft,TK.error??null,$('taskFoot').textContent.includes('inzwischen')])""")
        self.assertEqual(found, [1, dict(titel='Weiter getippt'), None, False])

    def test_answer_for_another_task_changes_nothing_here(self):
        found = self.page("""
         await taskOpen(1);const wait=taskStep('arbeit');TK.draft={};await taskOpen(2);setDraft({beschreibung:'Für 2'});await wait;await rest();show([TK.task.id,TK.draft,TASKS[0].status])""")
        self.assertEqual(found, [2, dict(beschreibung='Für 2'), 'arbeit'])

    def test_hidden_parts_take_no_focus(self):
        found = self.page("""
         const parts={},real=document.querySelector.bind(document),seen=[],look=()=>seen.push(['main','#side','#top'].map(p=>!!parts[p]?.inert))
         document.querySelector=p=>['main','#side','#top'].includes(p)?parts[p]||(parts[p]=document.createElement('div')):real(p)
         globalThis.innerWidth=1300;await taskOpen(1);look();innerWidth=900;taskCover();look();innerWidth=390;taskCover();look();closeTask(true);look();show(seen)""")
        self.assertEqual(found, [[False, False, False], [True, False, False], [True, True, True], [False, False, False]])

    def test_typing_a_date_keeps_the_field(self):
        """Beim Tippen meldet das Feld Zwischenstände. Würde es dabei ersetzt, landete die Frist im Jahr 0002."""
        found = self.page("""
         let due='';const box=duePick('',v=>{due=v}),field=()=>box.querySelector('input'),first=field(),type=(v,ok)=>{first.value=v;first.checkValidity=()=>ok;first.onchange({target:first})}
         type('0002-03-15',false);const seen=[due];type('2027-03-15',true);seen.push(due,field()===first,first.getAttribute('min'))
         box.querySelectorAll('button')[0].onclick();show([...seen,due===inDays(0),field()===first,first.value===due,box.querySelectorAll('button').map(b=>b.getAttribute('aria-pressed'))])""")
        self.assertEqual(found, ['', '2027-03-15', True, '2000-01-01', True, True, True, ['true', 'false', 'false', 'false', 'false']])

    def test_decision_form_stays_after_an_error(self):
        found = self.page("""
         await taskOpen(1);taskStep('akzeptiert');const form=()=>$('taskFoot').querySelector('form');refuse={status:503,data:{error:'Datenbank belegt'}};form().querySelector('textarea').value='Lange Begründung';form().onsubmit(event);await rest()
         const before=form();setDraft({wiedervorlage:'2027-01-02'});show([before===form(),before.textContent.includes('Datenbank belegt')])""")
        self.assertEqual(found, [True, True])

    def test_late_answer_unlocks_the_other_task(self):
        found = self.page("""
         await taskOpen(1);const wait=taskStep('arbeit');await taskOpen(1);const same=asked.filter(p=>p.includes('id=1')).length;await taskOpen(2);await wait;await rest()
         show([same,TK.task.id,$('taskFoot').querySelectorAll('button').map(b=>!!b.disabled).at(-1)])""")
        self.assertEqual(found, [1, 2, False])

    def test_comment_is_not_sent_twice_after_a_conflict(self):
        found = self.page("""
         await taskOpen(1);setDraft({titel:'Meins'});TK.comment='Einmal gemeint';const real=answer
         answer=(path,o)=>path==='/massnahmen/speichern'?{status:409,data:{error:'Inzwischen geändert'}}:real(path,o);const ok=await saveAll()
         show([ok,TK.comment,$('taskMain').querySelector('[data-key="kommentar"]').value,TK.draft.titel,$('taskFoot').textContent.includes('Inzwischen geändert')])""")
        self.assertEqual(found, [False, '', '', 'Meins', True])

    def test_lost_connection_is_named_in_german(self):
        found = self.page("await taskOpen(1);setDraft({titel:'Neu'});answer=()=>Promise.reject(new TypeError('Failed to fetch'));await taskSave();show([$('taskFoot').textContent.includes('Keine Verbindung zum lokalen Server'),$('taskFoot').textContent.includes('Failed'),TK.draft.titel])")
        self.assertEqual(found, [True, False, 'Neu'])

    def test_reason_survives_errors_and_typing(self):
        found = self.page("""
         await taskOpen(1);setDraft({wiedervorlage:'2027-06-30'});taskStep('akzeptiert');const form=()=>$('taskFoot').querySelector('form'),area=()=>form().querySelector('textarea')
         area().value='Eine lange Begründung';area().oninput({target:area()});const day=form().querySelector('input').value;setDraft({titel:'Neu'});const seen=[day,area().value]
         refuse={status:409,data:{error:'Diese Maßnahme wurde inzwischen geändert. Bitte neu öffnen'}};form().onsubmit(event);await rest();seen.push(area().value,form().textContent.includes('Neuen Stand laden'))
         refuse=null;form().querySelector('.linkish').onclick();await rest();seen.push(area().value);form().onsubmit(event);await rest();show([...seen,sent.at(-1)[1],TK.decide])""")
        self.assertEqual(found[:5], ['2027-06-30', 'Eine lange Begründung', 'Eine lange Begründung', True, 'Eine lange Begründung'])
        self.assertEqual(found[5:], [dict(id=1, changed='2026-12-31T08:00:00Z x', titel='Neu', wiedervorlage='2027-06-30', status='akzeptiert', begruendung='Eine lange Begründung'), ''])

    def test_dialog_mode_asks_before_closing(self):
        found = self.page("""
         await taskOpen(1);const seen=[$('detail').getAttribute('closedby')];setDraft({titel:'Neu'});closeTask();seen.push($('detail').open,$('taskFoot').textContent.includes('ungespeicherte'))
         TK.ask=null;taskDelete(TK.task);seen.push($('taskFoot').textContent.includes('endgültig'),$('detail').open);$('taskFoot').querySelectorAll('button')[1].onclick();seen.push(TK.draft.titel)
         closeTask(true);show([...seen,$('detail').open,TK.task])""", detailPanel=False)
        self.assertEqual(found, ['none', True, True, True, True, 'Neu', False, None])

    def test_decided_tasks_open_from_the_board(self):
        found = self.page("TASKS[1].status='akzeptiert';await taskPage();const d=$('tkBoard').querySelectorAll('details')[0];d.querySelector('.linkish').onclick();await rest();show([d.textContent.startsWith('Risiko akzeptiert 1'),TK.task.id])", kanban=True, list=False)
        self.assertEqual(found, [True, 2])

    def test_conflict_keeps_the_own_entries(self):
        found = self.page("""
         await taskOpen(1);setDraft({beschreibung:'Meins'});refuse={status:409,data:{error:'Diese Maßnahme wurde inzwischen geändert. Bitte neu öffnen'}}
         await taskSave();const seen=[$('taskFoot').textContent.includes('inzwischen geändert'),TK.draft.beschreibung]
         refuse=null;TASKS[0].changed='neu';TASKS[0].titel='Vom anderen';$('taskFoot').querySelector('.linkish').onclick();await rest()
         seen.push(TK.task.titel,TK.draft.beschreibung);await taskSave();show([...seen,sent.at(-1)[1]])""")
        self.assertEqual(found, [True, 'Meins', 'Vom anderen', 'Meins', dict(id=1, changed='neu', beschreibung='Meins')])

    def test_accepting_a_risk_asks_for_a_reason(self):
        found = self.page("""
         await taskOpen(1);taskStep('akzeptiert');const form=$('taskFoot').querySelector('form'),area=form.querySelector('textarea'),before=[area.getAttribute('required'),area.getAttribute('minlength'),sent.length]
         area.value='Wird im März abgelöst';form.onsubmit(event);await rest();show([...before,sent[0][1],TASKS[0].status])""")
        self.assertEqual(found, ['', '10', 0, dict(id=1, changed='2026-12-31T08:00:00Z x', status='akzeptiert', begruendung='Wird im März abgelöst'), 'akzeptiert'])

    def test_steps(self):
        found = self.page("""
         const names=[];for(const id of [1,2,3]){await taskOpen(id);names.push($('taskFoot').querySelector('[data-key=schritt]').textContent)}
         await taskStep('offen');show([names,TASKS[2].status])""")
        self.assertEqual(found, [['Bearbeitung starten', 'Zur Prüfung geben', 'Wieder öffnen'], 'offen'])

    def test_without_panel_a_dialog_opens(self):
        found = self.page("await taskOpen(1);setDraft({titel:'Neu'});await taskSave();show([!!$('task').open,$('detail').open,$('info').querySelector('h1').textContent,sent.length])", detailPanel=False)
        self.assertEqual(found, [False, True, 'Maßnahme 1', 1])

    def test_duplicates_ask_first(self):
        found = self.page("""
         refuse={status:409,data:{error:'Dazu gibt es schon eine offene Maßnahme',vorhanden:[{id:1,titel:'Maßnahme 1',status:'offen'}]}}
         await newTask({titel:'Patchen',bezug:[refOf('cve','CVE-2026-1','x')]});const form=$('info').querySelector('form'),save=()=>[...form.querySelectorAll('button')].find(b=>b.getAttribute('type')==='submit')
         await form.onsubmit(event);const seen=[save().textContent,form.textContent.includes('Dazu läuft schon etwas'),'doppelt' in sent[0][1]]
         refuse=null;await form.onsubmit(event);await rest();show([...seen,sent[1][1].doppelt,$('detail').open,$('toast').textContent])""")
        self.assertEqual(found, ['Trotzdem anlegen', True, False, True, False, 'Maßnahme angelegtÖffnen'])

    def test_task_from_a_vulnerability(self):
        """Übernommen wird nur, was in den Daten steht. Danach geht es zurück zur Schwachstelle."""
        found = self.page("""
         await loadTaskLinks();const r={id:'CVE-2026-1',title:'Lücke',added:'2026-12-30',score:9.8,summary:'Text',actions:[{kind:'update',text:'Auf 7.4.5 aktualisieren'}],matches:[{status:'bestaetigt'}]}
         dialog('Quelle',taskSource('tasks.fromCves',cveTask(r)));const box=$('info').querySelector('.taskHere'),seen=[box.textContent]
         box.querySelectorAll('button').at(-1).onclick();await rest();const form=$('info').querySelector('form');seen.push(form.querySelector('input').value)
         await form.onsubmit(event);await rest();show([...seen,sent[0][1],$('info').querySelector('h1').textContent,cvePriority({score:5}),cvePriority({epss:.2,score:5}),cvePriority({added:'x'}),cvePriority({score:null})])""")
        self.assertEqual(found[0], 'Dazu gibt es schon eine MaßnahmeMaßnahme 1OffenWeitere Maßnahme anlegen')
        self.assertEqual({k: v for k, v in found[2].items() if v}, dict(titel='CVE-2026-1: Lücke', prioritaet='kritisch', beschreibung='Text', empfehlung='Auf 7.4.5 aktualisieren', bezug=[dict(art='cve', ref='CVE-2026-1', titel='Lücke', url='https://nvd.nist.gov/vuln/detail/CVE-2026-1')]))
        self.assertEqual((found[1], found[3:]), ('CVE-2026-1: Lücke', ['Quelle', 'gering', 'hoch', 'hoch', 'mittel']))

    def test_sources_without_the_feature(self):
        found = self.page("dialog('Quelle',taskSource('tasks.fromCves',{bezug:[refOf('cve','CVE-2026-1','x')]}),h('p',{text:'da'}));await loadTaskLinks();show([$('info').textContent,asked])", fromCves=False, atSource=False)
        self.assertEqual(found, ['Quelleda', []])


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

    def test_partial_change_and_reopening(self):
        number = self.send('/massnahmen/speichern', dict(titel='Patchen', beschreibung='Text', wiedervorlage='2025-03-01', empfehlung='Update'))[1]['id']
        for change, wanted in ((dict(status='behoben'), 'behoben'), (dict(status='offen'), 'offen'), (dict(status='nicht'), 'nicht')):
            t = self.get('/massnahmen?id={}'.format(number))
            code, saved = self.send('/massnahmen/speichern', dict(change, id=number, changed=t['changed']))
            self.assertEqual((code, saved['changed'] == t['changed']), (200, False))
            t = self.get('/massnahmen?id={}'.format(number))
            self.assertEqual((t['status'], t['beschreibung'], t['wiedervorlage'], t['empfehlung']), (wanted, 'Text', '2025-03-01', 'Update'))
        self.assertEqual(len(t['log']), 4)
        same = self.send('/massnahmen/speichern', dict(id=number, changed=t['changed'], titel='Patchen'))[1]
        self.assertEqual((same['changed'], len(self.get('/massnahmen?id={}'.format(number))['log'])), (t['changed'], 4), 'Ohne Änderung kein Eintrag im Verlauf')

    def test_duplicates(self):
        link = dict(art='cve', ref='CVE-2025-1', titel='x', url='')
        first = self.send('/massnahmen/speichern', dict(titel='A', bezug=[link]))[1]['id']
        code, answer = self.send('/massnahmen/speichern', dict(titel='B', bezug=[link]))
        self.assertEqual((code, [t['id'] for t in answer['vorhanden']], answer['error']), (409, [first], 'Dazu gibt es schon eine offene Maßnahme'))
        self.assertEqual(self.send('/massnahmen/speichern', dict(titel='B', bezug=[link], doppelt=True))[0], 200)
        self.assertEqual(self.send('/massnahmen/speichern', dict(titel='b'))[0], 409)
        self.assertEqual(self.get('/massnahmen')['total'], 2)
        rows = self.get('/massnahmen/bezuege')['rows']
        self.assertEqual([t['titel'] for t in rows['cve CVE-2025-1']], ['A', 'B'])
        self.assertEqual(set(rows['cve CVE-2025-1'][0]), {'id', 'titel', 'status', 'frist', 'verantwortlich'}, 'Lange Texte gehören nicht in die Übersicht')

    def test_board_shows_everything_open(self):
        for n in range(35):
            self.send('/massnahmen/speichern', dict(titel='Offen {}'.format(n)))
        with patch.object(app, 'TASK_DONE', 2):
            for n in range(3):
                self.send('/massnahmen/speichern', dict(titel='Fertig {}'.format(n), status='behoben'))
            self.send('/massnahmen/speichern', dict(titel='Nein', status='nicht'))
            board = self.get('/massnahmen?ansicht=board&status=aktiv')
            lanes = {l['status']: (l['total'], len(l['rows'])) for l in board['spalten']}
            self.assertEqual((list(lanes), lanes['offen'], lanes['behoben'], {l['status']: (l['total'], len(l['rows'])) for l in board['entscheidungen']}), (['offen', 'arbeit', 'pruefung', 'behoben'], (35, 35), (3, 2), dict(akzeptiert=(0, 0), nicht=(1, 1))))
            self.assertEqual(board['spalten'][3]['rows'][0]['titel'], 'Fertig 2', 'Zuletzt Geändertes steht vorn')
            self.assertNotIn('beschreibung', board['spalten'][0]['rows'][0])
            self.assertEqual(len(self.get('/massnahmen?ansicht=board&alle=1')['spalten'][3]['rows']), 3)
            self.assertEqual(self.get('/massnahmen?ansicht=board&q=fertig')['total'], 3)
        self.assertEqual([len(self.get('/massnahmen?'+q)['rows']) for q in ('', 'anzahl=15', 'anzahl=15&page=2', 'anzahl=100')], [30, 15, 9, 39])
        for bad in ('anzahl=31', 'anzahl=x', 'sort=x', 'herkunft=x', 'zustaendig=x'):
            self.assertEqual(self.call('GET', '/massnahmen?'+bad)[0], 400, bad)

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
        for path in ('/massnahmen', '/massnahmen/bezuege', '/briefings', '/bericht.pdf', '/bericht.json', '/tabelle.csv?art=risiken'):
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
