"""Persönliche Funktionsauswahl: Regeln, Speicherung je Person, Migration, Rechte und das Verhalten der Oberfläche."""
import itertools
import json
import random
import re
import shutil
import subprocess
import unittest
import unittest.mock

import app
import funktionen
import tafeln
import test_tafeln
from test_lagebild import Base, Web, browser

NOTHING = dict(tenable=False, ki=False, ki_persoenlich=False, verwalter=False)
ALL = dict.fromkeys(NOTHING, True)


def on(settings, facts=ALL):
    chosen = funktionen.values(settings)
    return {k for k in funktionen.FEATURES if funktionen.enabled(k, chosen, facts)}


class RegisterTest(unittest.TestCase):
    def test_every_name_exists(self):
        F = funktionen.FEATURES
        for key, f in F.items():
            for other in (*funktionen.needs(key), *f.get('eine', ()), *f.get('mindestens', ())):
                self.assertIn(other, F, key)
            self.assertIn(f.get('wenn', 'tenable'), funktionen.REGISTER['bedingungen'])
            self.assertTrue(f['name'] and f['text'] and type(f['standard']) is bool, key)
            # Module stehen in einem Bereich, Unterfunktionen bei ihrem Modul.
            self.assertEqual('bereich' in f, not funktionen.parent(key), key)
        self.assertEqual({p for _, _, pages in funktionen.REGISTER['menue'] for p in pages}, set(funktionen.PAGES))
        for page in funktionen.PAGES.values():
            self.assertLessEqual(set(page['funktionen']), set(F))
        for profile in funktionen.PROFILES.values():
            self.assertLessEqual({*(() if profile['an'] == '*' else profile['an']), *profile.get('aus', ())}, set(F))
            self.assertIn(profile['vorlage'], tafeln.TEMPLATES)
        for art, w in tafeln.WIDGETS.items():
            self.assertLessEqual(set(w.get('braucht', ())), set(F), art)

    def test_scripts_and_page_name_known_features(self):
        """Ein Tippfehler in einer Kennung blendete etwas für immer aus, ohne dass es jemand merkt."""
        known = set(funktionen.FEATURES)
        page = (app.ROOT/'index.html').read_text(encoding='utf-8')
        self.assertEqual({k for names in re.findall(r'data-f="([^"]+)"', page) for k in names.split()} - known, set())
        for name in re.findall(r'src="/(\w+\.js)"', page):
            code = (app.ROOT/name).read_text(encoding='utf-8')
            self.assertEqual(set(re.findall(r"(?:isFeatureEnabled|featureRow|taskSource)\('([\w.]*\w)'", code)) - known, set(), name)

    def test_same_names_as_the_page(self):
        code = (app.ROOT/'theme.js').read_text(encoding='utf-8')
        keys = lambda name: tuple(re.findall(r"(?:[{,]\s*)'?(\w*)'?:[\['\"]", re.search(r'const '+name+r'=(\{.*?\})\n', code, re.S)[1]))
        self.assertEqual(keys('THEMES'), funktionen.THEMES)
        self.assertEqual(keys('ICONS'), funktionen.ICONS)
        self.assertEqual(keys('ACCENTS'), funktionen.PARTS['aussehen']['akzent'][1])
        for icon in funktionen.ICONS:
            self.assertTrue((app.ROOT/'icons'/(icon+'.svg')).exists(), icon)
        tasks = (app.ROOT/'massnahmen.js').read_text(encoding='utf-8')
        for name, wanted in (('T_COLUMNS', funktionen.COLUMNS), ('T_SORTS', funktionen.SORTS), ('T_QUICK', funktionen.QUICK)):
            self.assertEqual(set(re.findall(r"(?:[{,])(\w+):[\[']", re.search('const '+name+r'=(\{.*\})', tasks)[1])) & set(wanted), set(wanted), name)

    def test_every_new_design_defines_all_colours(self):
        style = (app.ROOT/'style.css').read_text(encoding='utf-8')
        # Diese Werte unterscheiden die Designs. Fehlte einer, schiene Graphite durch.
        for theme in ('slate', 'sage', 'carbon', 'paper'):
            block = re.search(r':root\[data-theme='+theme+r'\]\{(.*?)\}', style, re.S)[1]
            for name in ('page', 'side', 'head', 'box', 'raised', 'inset', 'line', 'edge', 'hover', 'active', 'ink', 'muted', 'hint', 'accent', 'accent-hover', 'link', 'primary', 'primary-ink', 's1', 'track', 'gridline'):
                self.assertIn('--'+name+':', block, (theme, name))

    def test_contrast(self):
        """WCAG AA: 4,5 zu 1 für Text, 3 zu 1 für Bedienelemente und Linien in Diagrammen."""
        style = (app.ROOT/'style.css').read_text(encoding='utf-8')
        values = lambda block: dict(re.findall(r'--([\w-]+):(#[0-9a-f]{3,8})\b', block))
        root = values(re.search(r'\n:root\{(.*?)\}\n', style, re.S)[1])

        def light(colour):
            colour = colour.lstrip('#')
            colour = ''.join(c*2 for c in colour) if len(colour) == 3 else colour
            parts = [int(colour[i:i+2], 16)/255 for i in (0, 2, 4)]
            return sum(w*(c/12.92 if c <= .03928 else ((c+.055)/1.055)**2.4) for w, c in zip((.2126, .7152, .0722), parts))

        ratio = lambda a, b: (max(light(a), light(b))+.05)/(min(light(a), light(b))+.05)
        for theme in ('graphite', 'slate', 'sage', 'carbon', 'paper'):
            c = dict(root, **values(re.search(r':root\[data-theme='+theme+r'\]\{(.*?)\}', style, re.S)[1]) if theme != 'graphite' else {})
            for text, ground in [*itertools.product(('ink', 'muted'), ('page', 'side', 'head', 'box', 'raised', 'inset', 'hover', 'active')), *itertools.product(('hint', 'link'), ('page', 'side', 'box', 'raised', 'inset')),
                                 *itertools.product(('critical', 'serious', 'warning', 'low', 'good', 'info'), ('box', 'page')), ('primary-ink', 'primary'), ('primary-ink', 'primary-hover'), ('tip-ink', 'tip')]:
                self.assertGreaterEqual(ratio(c[text], c[ground]), 4.5, (theme, text, ground, round(ratio(c[text], c[ground]), 2)))
            # Kennzeichen stehen auf ihrer eigenen getönten Fläche, rote Schrift auch auf der gewählten Zeile. Das gilt für jede Akzentfarbe.
            number = lambda name: float((re.search(r':root\[data-theme='+theme+r'\]\{.*?--'+name+r':(\d+)%', style, re.S) if theme == 'paper' else re.search('--'+name+r':(\d+)%', style))[1])/100
            mix = lambda a, b, part: '#'+''.join('%02x' % round(int(a[i:i+2], 16)*part+int(b[i:i+2], 16)*(1-part)) for i in (1, 3, 5))
            full = lambda colour: '#'+''.join(x*2 for x in colour[1:]) if len(colour) == 4 else colour
            for text in ('critical', 'serious', 'warning', 'low', 'good', 'info', 'idle', 'muted'):
                ground = mix(full(c[text]), full(c['box']), number('tint'))
                self.assertGreaterEqual(ratio(c[text], ground), 4.5, (theme, 'Kennzeichen', text, round(ratio(c[text], ground), 2)))
            for accent in ('blau', 'tuerkis', 'gruen', 'grau', 'violett'):
                own = re.search(r':root\[data-theme=paper\]\[data-akzent='+accent+r'\]\{(.*?)\}', style) or re.search(r':root\[data-theme=paper\]:is\([^)]*\)\{(.*?)\}', style) if theme == 'paper' else re.search(r':root\[data-akzent='+accent+r'\]\{(.*?)\}', style)
                ground = mix(values(own[1])['accent'], c['side'], number('pick'))
                for text in ('ink', 'muted', 'critical'):
                    self.assertGreaterEqual(ratio(c[text], ground), 4.5, (theme, accent, 'gewählte Fläche', text, round(ratio(c[text], ground), 2)))
            for part, ground in (('accent', 'page'), ('accent', 'box'), ('off', 'box'), ('s1', 'box'), ('axis', 'box')):
                self.assertGreaterEqual(ratio(c[part], c[ground]), 3, (theme, part, ground, round(ratio(c[part], c[ground]), 2)))


class RuleTest(unittest.TestCase):
    def test_new_people_start_with_the_standard_profile(self):
        fresh = on(funktionen.blank())
        self.assertLessEqual({'dashboard', 'alerts', 'tasks', 'tasks.list', 'tasks.detailPanel', 'briefing', 'news', 'cves', 'watchlist', 'riskProfile', 'analytics', 'search'}, fresh)
        self.assertFalse({'tasks.kanban', 'ransomware', 'threatActors', 'sectorRadar', 'supplyChain', 'history', 'tenable'} & fresh)

    def test_people_from_before_keep_everything(self):
        self.assertEqual(set(funktionen.FEATURES) - on(funktionen.clean({})), {'tasks.kanban'})

    def test_module_switches_its_parts_and_remembers_them(self):
        s = funktionen.merge(funktionen.clean({}), dict(funktionen={'tasks.comments': False, 'tasks.kanban': True}), ALL)
        off = funktionen.merge(s, dict(funktionen=dict(tasks=False)), ALL)
        self.assertFalse([k for k in on(off) if k.startswith('tasks')])
        self.assertEqual((funktionen.values(off)['tasks.kanban'], funktionen.values(off)['tasks.comments']), (True, False), 'Die Auswahl darunter bleibt gemerkt')
        self.assertEqual(on(funktionen.merge(off, dict(funktionen=dict(tasks=True)), ALL)), on(s))

    def test_dependencies(self):
        s = funktionen.clean({})
        without = lambda *keys: on(funktionen.merge(s, dict(funktionen=dict.fromkeys(keys, False)), ALL))
        self.assertNotIn('ai.briefing', without('briefing.personal'))
        self.assertNotIn('supplyChain.dependencies', without('supplyChain.own'))
        self.assertNotIn('tasks.fromAlerts', without('alerts'))
        self.assertIn('reports.pdf', without('briefing'), 'Berichte brauchen Briefing oder Auswertung')
        self.assertNotIn('reports.pdf', without('briefing', 'analytics'))

    def test_nothing_unavailable_and_no_rights(self):
        """Einschalten hilft nicht, wenn etwas nicht eingerichtet oder nicht erlaubt ist."""
        s = dict(funktionen.blank('alles'))
        self.assertEqual(on(s) - on(s, NOTHING), {'tenable', 'ai', 'ai.summaries', 'ai.briefing', 'alerts.rules', 'supplyChain.import'})
        with self.assertRaises(PermissionError):
            funktionen.merge(s, dict(funktionen={'alerts.rules': True}), NOTHING)
        self.assertFalse(funktionen.merge(s, dict(funktionen={'alerts.rules': False}), NOTHING)['funktionen']['alerts.rules'], 'Ausblenden darf es jeder')

    def test_one_view_and_one_page_remain(self):
        s = funktionen.clean({})
        with self.assertRaises(ValueError):
            funktionen.merge(s, dict(funktionen={'tasks.list': False}), ALL)
        self.assertIn('tasks.kanban', on(funktionen.merge(s, dict(funktionen={'tasks.list': False, 'tasks.kanban': True}), ALL)))
        # Ohne einen Teil davon wäre die Seite leer.
        for parts in (('supplyChain.own', 'supplyChain.awards'), ('analytics.statistics', 'analytics.heatmap', 'analytics.breaches', 'analytics.zeroDays')):
            with self.assertRaises(ValueError):
                funktionen.merge(s, dict(funktionen=dict.fromkeys(parts, False)), ALL)
            funktionen.merge(s, dict(funktionen=dict.fromkeys(parts[1:], False)), ALL)
        self.assertIn('tasks.list', on(funktionen.clean(dict(funktionen={'tasks.list': False}))), 'Auch ein alter Stand ohne Ansicht bleibt benutzbar')
        with self.assertRaises(ValueError):
            funktionen.merge(s, dict(funktionen={k: False for k in funktionen.FEATURES if not funktionen.parent(k)}), ALL)
        # Tenable allein reicht nicht, solange es nicht eingerichtet ist.
        with self.assertRaises(ValueError):
            funktionen.merge(s, dict(funktionen={k: False for k in funktionen.FEATURES if not funktionen.parent(k) and k != 'tenable'}), dict(ALL, tenable=False))

    def test_invalid_changes_are_refused(self):
        for bad in (None, {}, [], dict(fremd={}), dict(funktionen=[]), dict(funktionen=dict(gibtsnicht=True)), dict(funktionen=dict(tasks=1)), dict(navigation=dict(start='x')), dict(navigation=dict(aus=['x'])), dict(navigation=dict(aus=['briefing', 'briefing'])),
                    dict(navigation=dict(aus='briefing')), dict(navigation=dict(aus=[[]])), dict(massnahmen=dict(anzahl=31)), dict(massnahmen=dict(anzahl=True)), dict(massnahmen=dict(spalten=['status'])), dict(massnahmen=dict(fremd=1)), dict(aussehen=dict(thema='pink')), dict(aussehen=dict(thema=None)), dict(profil='alles')):
            with self.assertRaises(ValueError, msg=str(bad)):
                funktionen.merge(funktionen.blank(), bad, ALL)

    def test_stored_rubbish_is_ignored(self):
        """Etwa nach dem Zurückgehen auf eine ältere Fassung. Die Seite bleibt benutzbar."""
        for stored in (None, [], 'x', {}, dict(version=99, neu=dict(a=1), funktionen=dict(gibtsnicht=True, tasks='ja'), navigation=dict(start='x', aus=['briefing', 5]), massnahmen=[], aussehen=dict(thema='pink'), profil='weg', profile=[5, dict(id=1), dict(id='eigen1', name='Mein', funktionen=5)])):
            s = funktionen.clean(stored)
            self.assertEqual((s['navigation'], s['funktionen'], s['aussehen'], s['profil']), ({}, {}, {}, ''))
            self.assertEqual(funktionen.full(s)['aussehen']['thema'], 'graphite')

    def test_only_given_fields_change(self):
        s = funktionen.merge(funktionen.blank(), dict(navigation=dict(start='briefing', aus=['meldungen'])), ALL)
        s = funktionen.merge(s, dict(navigation=dict(favoriten=['hinweise']), aussehen=dict(thema='paper')), ALL)
        self.assertEqual((s['navigation'], s['aussehen'], s['profil']), (dict(start='briefing', aus=['meldungen'], favoriten=['hinweise']), dict(thema='paper'), 'standard'))

    def test_profiles(self):
        minimal = funktionen.profile(funktionen.blank(), dict(aktion='anwenden', id='minimal'), NOTHING)
        self.assertEqual(funktionen.pages(minimal, NOTHING), ['uebersicht', 'meldungen', 'watchlist'])
        management = funktionen.profile(minimal, dict(aktion='anwenden', id='leitung'), NOTHING)
        self.assertEqual(funktionen.pages(management, NOTHING), ['uebersicht', 'briefing', 'risikoprofil'])
        self.assertEqual(({'reports.pdf', 'briefing.personal', 'metrics'} <= on(management), 'reports.csv' in on(management)), (True, False))
        self.assertIn('tasks.kanban', on(funktionen.blank('betrieb')))
        self.assertIn('tenable', on(funktionen.blank('betrieb')))
        self.assertNotIn('tenable', on(funktionen.blank('betrieb'), dict(ALL, tenable=False)))
        self.assertEqual(on(funktionen.blank('alles')), set(funktionen.FEATURES))

    def test_profile_replaces_changes_but_keeps_habits(self):
        s = funktionen.merge(funktionen.blank(), dict(funktionen={'tasks.kanban': True}, navigation=dict(aus=['briefing'], ordnung=['massnahmen', 'uebersicht'], favoriten=['hinweise']), aussehen=dict(thema='sage')), ALL)
        s = funktionen.profile(s, dict(aktion='anwenden', id='lage'), ALL)
        self.assertEqual((s['profil'], s['funktionen'], s['navigation'], s['aussehen']), ('lage', {}, dict(aus=['briefing'], ordnung=['massnahmen', 'uebersicht'], favoriten=['hinweise']), dict(thema='sage')))

    def test_own_profiles(self):
        s = funktionen.merge(funktionen.blank(), dict(funktionen={'tasks.kanban': True}, navigation=dict(start='massnahmen')), ALL)
        s = funktionen.profile(s, dict(aktion='speichern', name='  Mein   Tag '), ALL)
        self.assertEqual((s['profil'], s['funktionen'], s['profile'][0]['name']), ('eigen1', {}, 'Mein Tag'))
        mine = on(s)
        s = funktionen.profile(s, dict(aktion='anwenden', id='minimal'), ALL)
        s = funktionen.profile(s, dict(aktion='anwenden', id='eigen1'), ALL)
        self.assertEqual((on(s), s['navigation']['start']), (mine, 'massnahmen'))
        s = funktionen.profile(s, dict(aktion='umbenennen', id='eigen1', name='Neu'), ALL)
        gone = funktionen.profile(s, dict(aktion='loeschen', id='eigen1'), ALL)
        self.assertEqual((on(gone), gone['profil'], gone['profile']), (mine, '', []), 'Nach dem Löschen bleibt die Auswahl')
        for bad in (dict(aktion='speichern', name='neu'), dict(aktion='speichern', name=''), dict(aktion='speichern', name='x'*41), dict(aktion='loeschen', id='minimal'), dict(aktion='anwenden', id='x'), dict(aktion='anwenden'), dict(aktion='x'), dict(aktion='anwenden', id=[]), dict(aktion='anwenden', id='minimal', fremd=1)):
            with self.assertRaises(ValueError, msg=str(bad)):
                funktionen.profile(s, bad, ALL)
        two = funktionen.profile(s, dict(aktion='speichern', name='Zwei'), ALL)
        with self.assertRaises(ValueError):
            funktionen.profile(two, dict(aktion='umbenennen', id='eigen2', name='NEU'), ALL)
        self.assertEqual(funktionen.profile(two, dict(aktion='umbenennen', id='eigen2', name='zwei'), ALL)['profile'][1]['name'], 'zwei')
        for n in range(funktionen.OWN-1):
            s = funktionen.profile(s, dict(aktion='speichern', name='P{}'.format(n)), ALL)
        with self.assertRaises(ValueError):
            funktionen.profile(s, dict(aktion='speichern', name='zu viel'), ALL)

    def test_reset(self):
        s = funktionen.profile(funktionen.blank(), dict(aktion='speichern', name='Mein'), ALL)
        s = funktionen.merge(funktionen.profile(s, dict(aktion='anwenden', id='minimal'), ALL), dict(funktionen=dict(briefing=True), navigation=dict(start='briefing'), aussehen=dict(thema='paper')), ALL)
        self.assertEqual(funktionen.reset(s, 'navigation')['navigation'], {})
        part = funktionen.reset(s, 'funktionen')
        self.assertEqual((part['profil'], part['funktionen'], part['aussehen']), ('minimal', {}, dict(thema='paper')))
        everything = funktionen.reset(s, 'alles')
        self.assertEqual((everything['profil'], everything['aussehen'], [p['name'] for p in everything['profile']]), ('standard', {}, ['Mein']))
        for bad in ('x', None, [], {}):
            with self.assertRaises(ValueError):
                funktionen.reset(s, bad)

    def test_lost_module_does_not_block_other_settings(self):
        """Nur Tenable war an, dann trennt ein Verwalter die Verbindung. Das Design lässt sich trotzdem ändern."""
        s = funktionen.merge(funktionen.clean({}), dict(funktionen={k: False for k in funktionen.FEATURES if not funktionen.parent(k) and k != 'tenable'}), ALL)
        self.assertEqual(funktionen.merge(s, dict(aussehen=dict(thema='paper')), dict(ALL, tenable=False))['aussehen'], dict(thema='paper'))
        with self.assertRaises(ValueError):
            funktionen.merge(s, dict(funktionen=dict(relevance=False)), dict(ALL, tenable=False))

    def test_a_new_feature_gets_its_default(self):
        """Eine spätere Fassung bringt eine Funktion mit. Wer kein Profil nutzt, bekommt ihre Vorgabe, das Profil „Minimal“ bleibt schlank."""
        with unittest.mock.patch.dict(funktionen.FEATURES, {'neu.an': dict(name='x', text='x', standard=True, bereich='lage'), 'neu.aus': dict(name='x', text='x', standard=False, bereich='lage')}):
            self.assertEqual({k for k in on(funktionen.clean(dict(funktionen=dict(tasks=False)))) if k.startswith('neu')}, {'neu.an'})
            self.assertEqual({k for k in on(funktionen.blank('minimal')) if k.startswith('neu')}, set())


class PeopleTest(test_tafeln.BoardWebTest):
    """Zwei Mitglieder und der Admin, jede Person mit eigenen Einstellungen."""
    # Die Tests der Dashboards laufen schon dort.
    test_life_cycle = test_people_are_separate = test_access = None

    def settings(self, cookie):
        return json.loads(self.call('GET', '/einstellungen', Cookie=cookie)[1])

    def test_everyone_has_their_own(self):
        self.assertEqual(self.send('/einstellungen/profil', dict(aktion='anwenden', id='minimal'), self.anna)[0], 200)
        self.assertEqual(self.send('/einstellungen/speichern', dict(funktionen={'tasks.kanban': True}, aussehen=dict(thema='paper')), self.ben)[0], 200)
        anna, ben, admin = (self.settings(c) for c in (self.anna, self.ben, self.local))
        self.assertEqual((anna['data']['profil'], ben['data']['profil'], ben['data']['funktionen'], ben['data']['aussehen']['thema']), ('minimal', 'standard', {'tasks.kanban': True}, 'paper'))
        self.assertEqual((anna['data']['aussehen']['thema'], admin['data']['profil'], admin['data']['funktionen']), ('graphite', 'standard', {}))
        self.assertEqual(len({p['person']['id'] for p in (anna, ben, admin)}), 3)
        self.assertNotIn('oid-', json.dumps([anna, ben]), 'Die Kennung bei Microsoft geht niemanden etwas an')

    def test_settings_survive_signing_out(self):
        self.send('/einstellungen/speichern', dict(navigation=dict(start='briefing')), self.anna)
        self.assertEqual(self.send('/login/ende', {}, self.anna)[0], 200)
        self.assertEqual(self.call('GET', '/einstellungen', Cookie=self.anna)[0], 401)
        with app.database() as db:
            again = 'lagebild_session='+app.open_session(db, 'anna@firma.example', 'oid-anna')
        self.assertEqual(self.settings(again)['data']['navigation']['start'], 'briefing')

    def test_access(self):
        change = dict(funktionen=dict(tasks=False))
        for path in ('/einstellungen/speichern', '/einstellungen/profil', '/einstellungen/zuruecksetzen'):
            self.assertEqual(self.send(path, change, '')[0], 401)
            self.assertEqual(self.call('POST', path, json.dumps(change), Origin='http://evil.example')[0], 403)
        self.assertEqual(self.send('/einstellungen/speichern', dict(change, owner='oid-ben'), self.anna)[0], 400, 'Fremde Einstellungen lassen sich nicht ansprechen')
        self.assertEqual(self.send('/einstellungen/speichern', dict(funktionen=dict(gibtsnicht=True)), self.anna)[0], 400)
        self.assertEqual(self.send('/einstellungen/zuruecksetzen', dict(teil='x'), self.anna)[0], 400)

    def test_switching_on_gives_no_rights(self):
        code, answer = self.send('/einstellungen/speichern', dict(funktionen={'alerts.rules': True}), self.anna)
        self.assertEqual((code, answer['error']), (403, 'Das dürfen nur Verwalter'))
        self.assertEqual(self.send('/einstellungen/profil', dict(aktion='anwenden', id='alles'), self.anna)[0], 200)
        self.assertFalse(self.settings(self.anna)['verfuegbar']['verwalter'])
        for path, body in (('/regeln/speichern', {}), ('/melden', {}), ('/tenable', {}), ('/ai', {}), ('/eigene/leeren', dict(sure=True)), ('/people', {})):
            self.assertEqual(self.send(path, body, self.anna)[0], 403, path)
        self.assertEqual(self.call('GET', '/eigene.csv', Cookie=self.anna)[0], 403)

    def test_hidden_modules_change_nothing_for_others(self):
        """Ausgeschaltet heißt nur ausgeblendet. Daten, Abrufe und die Ansicht der anderen bleiben."""
        number = self.send('/massnahmen/speichern', dict(titel='Bleibt'), self.anna)[1]['id']
        self.send('/einstellungen/speichern', dict(funktionen=dict(tasks=False)), self.anna)
        self.assertEqual(json.loads(self.call('GET', '/massnahmen?id={}'.format(number), Cookie=self.ben)[1])['titel'], 'Bleibt')
        self.send('/einstellungen/speichern', dict(funktionen=dict(tasks=True)), self.anna)
        self.assertEqual(json.loads(self.call('GET', '/massnahmen', Cookie=self.anna)[1])['total'], 1)

    def test_leaving_removes_the_settings(self):
        self.send('/einstellungen/speichern', dict(navigation=dict(start='briefing')), self.anna)
        self.assertEqual(self.send('/people', dict(action='delete', mail='anna@firma.example'))[0], 200)
        self.assertEqual(self.sql("SELECT count(*) FROM preferences WHERE owner='oid-anna'"), [(0,)])

    def test_page_brings_the_own_settings(self):
        self.send('/einstellungen/speichern', dict(aussehen=dict(thema='sage')), self.anna)
        self.send('/einstellungen/profil', dict(aktion='speichern', name='</script><b>'), self.anna)
        page = self.call('GET', '/', Cookie=self.anna)[1].decode()
        head = re.search(r'<html[^>]*>', page)[0]
        self.assertIn('data-aussehen="{&quot;thema&quot;: &quot;sage&quot;}"', head)
        start = re.search(r'<script type="application/json" id="start">(.*?)</script>', page)[1]
        self.assertNotIn('<', start)
        start = json.loads(start)
        self.assertEqual((start['data']['aussehen']['thema'], start['data']['profile'][0]['name'], start['register']['version'], start['person']['name']), ('sage', '</script><b>', 1, 'anna'))
        self.assertNotIn('data-person', self.call('GET', '/', Cookie='')[1].decode(), 'Die Anmeldeseite kennt niemanden')

    def test_broken_settings_do_not_lock_anyone_out(self):
        self.sql("INSERT OR REPLACE INTO preferences VALUES('oid-anna','{kaputt','x')")
        with unittest.mock.patch('builtins.print'):
            self.assertEqual(self.call('GET', '/', Cookie=self.anna)[0], 200)
            self.assertEqual(self.send('/einstellungen/speichern', dict(aussehen=dict(thema='paper')), self.anna)[0], 200)
        self.assertEqual(self.settings(self.anna)['data']['aussehen']['thema'], 'paper')

    def test_people_can_be_assigned_by_account(self):
        anna, ben = (self.settings(c)['person']['id'] for c in (self.anna, self.ben))
        number = self.send('/massnahmen/speichern', dict(titel='Prüfen', person=anna), self.ben)[1]['id']
        page = lambda query, who: json.loads(self.call('GET', '/massnahmen'+query, Cookie=who)[1])
        self.assertEqual((page('?zustaendig=ich', self.anna)['total'], page('?zustaendig=ich', self.ben)['total'], page('', self.anna)['mine']), (1, 0, 1))
        self.assertEqual(page('?id={}'.format(number), self.ben)['verantwortlich'], 'anna')
        # Ein gleicher Name ist noch keine Zuordnung.
        self.send('/massnahmen/speichern', dict(titel='Freier Name', verantwortlich='anna'), self.ben)
        self.assertEqual(page('?zustaendig=ich', self.anna)['total'], 1)
        self.assertEqual([page('?zustaendig='+w, self.ben)['total'] for w in ('k:'+anna, 'n:anna', 'niemand')], [1, 1, 0])
        # Ein neuer Name ändert nichts an der Zuordnung.
        self.sql("UPDATE people SET name='Anna Neu' WHERE oid='oid-anna'")
        self.assertEqual((page('?zustaendig=ich', self.anna)['rows'][0]['verantwortlich'], page('?q=neu', self.ben)['total']), ('Anna Neu', 1))
        # Wer geht, bleibt mit dem letzten Namen auffindbar.
        self.assertEqual(self.send('/people', dict(action='delete', mail='anna@firma.example'))[0], 200)
        left = page('?zustaendig=n:Anna%20Neu', self.ben)
        self.assertEqual((left['total'], left['rows'][0]['verantwortlich'], 'Anna Neu' in left['others']), (1, 'Anna Neu', True))
        self.assertEqual(self.send('/massnahmen/speichern', dict(titel='x', person='0'*16), self.ben)[0], 400)
        self.assertEqual(self.send('/massnahmen/speichern', dict(titel='x', person='anna'), self.ben)[0], 400)


class MigrationTest(Web):
    def test_people_from_before(self):
        """Eine Datenbank ohne diese Tabelle: Wer schon da war, behält alles, und ein zweiter Start ändert nichts mehr."""
        self.sql("INSERT INTO people VALUES('a@firma.example','mitglied','aktiv','oid-a','A',0,'2026-01-01','x',NULL)")
        self.sql("INSERT INTO people VALUES('b@firma.example','mitglied','eingeladen',NULL,'',0,'2026-01-01','x',NULL)")
        app.task_save(dict(titel='Alt'), dict(name='x', mail='', owner=app.LOCAL))
        self.sql('DROP TABLE preferences')
        self.sql("DELETE FROM meta WHERE key='preferences_since'")
        app.init()
        self.assertEqual({r[0] for r in self.sql('SELECT owner FROM preferences')}, {app.LOCAL, 'oid-a'})
        self.sql("UPDATE preferences SET data='{\"version\":1,\"profil\":\"minimal\"}' WHERE owner='oid-a'")
        self.sql("INSERT INTO people VALUES('c@firma.example','mitglied','aktiv','oid-c','C',0,'2026-01-01','x',NULL)")
        app.init()
        with app.database() as db:
            of = lambda owner: app.preference_row(db, dict(owner=owner))[0]['profil']
            self.assertEqual([of(o) for o in (app.LOCAL, 'oid-a', 'oid-c')], ['', 'minimal', 'standard'])
        self.assertEqual(self.sql('SELECT count(*) FROM tasks'), [(1,)])

    def test_new_installation_starts_with_the_standard(self):
        self.assertEqual(json.loads(self.call('GET', '/einstellungen')[1])['data']['profil'], 'standard')


@unittest.skipUnless(shutil.which('node'), 'node fehlt')
class PageTest(unittest.TestCase):
    """Dieselben Regeln im Browser und das Verhalten der Seite bei ausgeschalteten Funktionen."""

    def test_browser_and_server_agree(self):
        dice, cases = random.Random(7), []
        for _ in range(60):
            s = funktionen.clean(dict(profil=dice.choice(['', *funktionen.PROFILES]), funktionen={k: dice.random() < .5 for k in dice.sample(list(funktionen.FEATURES), 25)}))
            facts = {k: dice.random() < .5 for k in NOTHING}
            cases.append((s, facts))
        found = browser("""
         const out=[]
         for(const [data,facts] of %s){SET=data;FACTS=facts;countFeatures();out.push([Object.keys(ON).filter(isFeatureEnabled),enabledPages()])}
         show(out)""" % json.dumps([(funktionen.full(s), f) for s, f in cases]))
        for (s, facts), (features, pages) in zip(cases, found):
            self.assertEqual((set(features), pages), (on(s, facts), funktionen.pages(s, facts)))

    def page(self, script, *changes, profile='', facts=None, **env):
        s = funktionen.clean(dict(profil=profile))
        for change in changes:
            s = funktionen.merge(s, change, ALL)
        return browser(script, settings=funktionen.full(s), facts=facts, **env)

    def test_only_cves_and_watchlist(self):
        """Wer nur Schwachstellen beobachtet, sieht zwei Seiten, und die Meldungen heißen danach."""
        off = dict(funktionen={k: False for k in funktionen.FEATURES if not funktionen.parent(k) and k not in ('cves', 'watchlist')})
        found = self.page("""
         page='';location.hash='';const asked=[];answer=path=>{asked.push(path);return {data:{}}}
         const links=[...$('sideNav').querySelectorAll('a')].map(a=>a.textContent)
         filter=4;load(true);await rest()
         show([homePage(),links,!!$('bell').hidden,!!$('qForm').hidden,KEYS[filter],asked.some(p=>p.includes('filter=all')),FIELDS.length>0])""", off)
        self.assertEqual(found, ['meldungen', ['Schwachstellen', 'Watchlist'], True, True, 'all', True, True])

    def test_switched_off_page_explains_itself(self):
        found = self.page("""
         const sent=[];answer=(path,o)=>{sent.push([path,o&&JSON.parse(o.body)]);return new Promise(()=>{})}
         location.hash='#ransomware';showPage(false)
         const seen=[page,P_OFF,$('page-aus').hidden,$('page-aus').textContent.includes('Die Daten sind noch da'),sent.length]
         $('page-aus').querySelector('button').onclick();await rest()
         show([...seen,sent.find(s=>s[0]==='/einstellungen/speichern'),page,isFeatureEnabled('ransomware')])""", dict(funktionen=dict(ransomware=False)))
        self.assertEqual(found, ['aus', 'ransomware', False, True, 0, ['/einstellungen/speichern', dict(funktionen=dict(ransomware=True))], 'ransomware', True])

    def test_saving_does_not_reload_settings_again_and_again(self):
        """Die vorliegende Übersicht kennt nur den alten Stand. Verglichen wird deshalb erst mit einer frisch geladenen."""
        found = self.page("""
         page='einstellungen';const asked=[],fresh={data:SET,verfuegbar:FACTS,person:ME};SETMARK='alt'
         answer=path=>{asked.push(path);return {data:{...fresh,stand:'neu'}}};globalThis.settingsPage=()=>{}
         const d={einstellungen:'alt',verfuegbar:FACTS};state=d;route=()=>render.toString();await changeSettings('aussehen',{dichte:'kompakt'});await rest();const quiet=asked.filter(p=>p==='/einstellungen').length
         noticeSettings({einstellungen:'anderes Gerät',verfuegbar:FACTS});await rest();noticeSettings({einstellungen:'neu',verfuegbar:FACTS});await rest()
         show([quiet,asked.filter(p=>p==='/einstellungen').length,/noticeSettings/.test(render.toString())])""")
        self.assertEqual(found, [0, 1, False])

    def test_folding_a_menu_group_leaves_the_page_alone(self):
        found = self.page("""
         let drawn=0;page='meldungen';route=()=>{drawn++};answer=(path,o)=>({data:{data:SET,verfuegbar:FACTS,person:ME,stand:'x'}})
         await changeSettings('navigation',{zu:['lage']});await rest();const folded=drawn;await setFeatureEnabled('watchlist',false);await rest();show([folded,drawn])""")
        self.assertEqual(found, [0, 1])

    def test_second_click_closes_a_menu(self):
        found = self.page("""
         const box=$('boardMenu'),button=document.createElement('button'),other=document.createElement('button');let open=false
         box.showPopover=()=>{open=true};box.hidePopover=()=>{open=false};box.matches=()=>open;box.getBoundingClientRect=button.getBoundingClientRect=other.getBoundingClientRect=()=>({left:0,right:0,top:0,bottom:0})
         const items=[['Eins',()=>{}]],seen=[]
         menu(button,items);seen.push(open);menuWas=button;open=false;menu(button,items);seen.push(open)
         menu(button,items);seen.push(open);menuWas=button;open=false;menu(other,items);seen.push(open);show(seen)""")
        self.assertEqual(found, [True, False, True, True])

    def test_start_page_falls_back(self):
        found = self.page("""
         location.hash='';showPage(false);show([homePage(),page,location.hash])""", dict(navigation=dict(start='verlauf')), dict(funktionen=dict(history=False, dashboard=False)))
        self.assertEqual(found, ['hinweise', 'hinweise', ''])

    def test_hidden_menu_item_stays_reachable(self):
        found = self.page("""
         const links=()=>[...$('sideNav').querySelectorAll('a')].map(a=>a.dataset.page);location.hash='#briefing';showPage(false)
         show([links().includes('briefing'),links()[0],page,$('sideFoot').textContent])""", dict(navigation=dict(aus=['briefing'], favoriten=['verlauf'])))
        self.assertEqual(found, [False, 'verlauf', 'briefing', 'Einstellungen'])

    def test_empty_groups_disappear_and_old_addresses_work(self):
        found = self.page("""
         const groups=[...$('sideNav').querySelectorAll('.sideTitle')].map(t=>t.textContent);location.hash='#zugang';const a=target();location.hash='#constructor';show([groups,a,target()[0]])""", dict(funktionen=dict(analytics=False, history=False)))
        self.assertEqual(found, [['Arbeitsbereich', 'Bedrohungslage', 'Meine Umgebung'], ['einstellungen', 'sicherheit'], 'uebersicht'])

    def test_failed_save_returns_to_the_last_state(self):
        found = self.page("""
         location.hash='#einstellungen/module';showPage(false);const seen=[]
         answer=()=>({status:503,data:{error:'Datenbank nicht verfügbar'}})
         const wait=setFeatureEnabled('briefing',false);seen.push(isFeatureEnabled('briefing'));await wait
         seen.push(isFeatureEnabled('briefing'),$('peSay').textContent,$('peSay').getAttribute('role'))
         answer=()=>Promise.reject(new TypeError('x'));await setFeatureEnabled('briefing',false);seen.push(isFeatureEnabled('briefing'),$('peSay').textContent)
         location.hash='#watchlist';showPage(false);await setFeatureEnabled('briefing',false);show([...seen,$('toast').textContent])""")
        self.assertEqual(found, [False, True, 'Nicht gespeichert. Datenbank nicht verfügbar.', 'alert', True, 'Nicht gespeichert. Keine Verbindung zum lokalen Server.', 'Nicht gespeichert. Keine Verbindung zum lokalen Server.✕'])

    def test_last_view_cannot_be_switched_off(self):
        found = self.page("""
         page='einstellungen';const sent=[];answer=(path,o)=>{sent.push(path);return new Promise(()=>{})}
         flipFeature('tasks.list',false);await rest();show([sent,$('peSay').textContent,isFeatureEnabled('tasks.list')])""")
        self.assertEqual(found, [[], 'Mindestens eine Ansicht bleibt an.', True])

    def test_switching_on_brings_what_is_needed(self):
        found = self.page("""
         const sent=[];answer=(path,o)=>{sent.push(JSON.parse(o.body));return new Promise(()=>{})}
         setFeatureEnabled('supplyChain.dependencies',true);await rest();show(sent)""", dict(funktionen={'supplyChain': False, 'supplyChain.own': False, 'supplyChain.dependencies': False}))
        self.assertEqual(found, [dict(funktionen={'supplyChain': True, 'supplyChain.own': True, 'supplyChain.dependencies': True})])

    def test_only_admins_see_admin_settings(self):
        found = self.page("location.hash='#einstellungen/sicherheit';showPage(false);show([E.part,[...$('peNav').querySelectorAll('a')].map(a=>a.dataset.part)])", facts=dict(verwalter=False))
        self.assertEqual((found[0], {'integrationen', 'ki', 'sicherheit'} & set(found[1])), ('allgemein', set()))

    BOARD = """
     const spot=(x,y,w,h)=>({gross:{x,y,w,h},mittel:{x:0,y,w:6,h},klein:{x:0,y,w:2,h}}),widget=(id,art,x,y,w,optionen={})=>({id,art,titel:'',zu:false,optionen,platz:spot(x,y,w,6)})
     WIDGETS=%s.widgets;state={ai:{active:true,texts:{}},tenable:{active:true},fetches:[],scan:{}};page='uebersicht'
     B.rows=[{id:1,name:'x',changed:'a',data:{version:1,gesperrt:false,widgets:[widget('w1','notiz',0,0,6,{text:'a'}),widget('w2','massnahmen',6,0,6,{anzahl:5}),widget('w3','notiz',0,6,12,{text:'b'})]}}];B.id=1
     const asked=[];answer=path=>{asked.push(path);return new Promise(()=>{})}
     const before=JSON.stringify(B.rows[0].data),places=()=>[...boxes].map(([id,b])=>[id,b.el.style.gridArea])
    """ % json.dumps(tafeln.REGISTER)

    def test_widgets_of_switched_off_modules(self):
        """Kein Platz, keine Abfrage, und nach dem Einschalten steht alles wieder an seiner Stelle."""
        found = self.page(self.BOARD + """
         document.body.append($('board'));B.wall=false;$('board').clientWidth=1200
         drawBoard();const off=[places(),asked.length,JSON.stringify(B.rows[0].data)===before]
         SET.funktionen={};countFeatures();drawBoard();await rest()
         show([...off,places(),asked,JSON.stringify(B.rows[0].data)===before])""", dict(funktionen=dict(tasks=False)))
        self.assertEqual(found[:3], [[['w1', '1 / 1 / span 6 / span 12'], ['w3', '7 / 1 / span 6 / span 12']], 0, True], 'Der Nachbar füllt die Lücke')
        self.assertEqual((dict(found[3]), found[5]), ({'w1': '1 / 1 / span 6 / span 6', 'w2': '1 / 7 / span 6 / span 6', 'w3': '7 / 1 / span 6 / span 12'}, True))
        self.assertEqual([p.split('?')[0] for p in found[4]], ['/massnahmen'])

    def test_overview_asks_only_for_its_widgets(self):
        found = self.page(self.BOARD + "B.ready=Promise.resolve();await boardPage(state);await rest();show(asked.map(p=>p.split('?')[0]))", dict(funktionen=dict(tasks=False)))
        self.assertEqual(found, [], 'Weltkarte und Kennzahlen stehen nicht auf diesem Dashboard')

    def test_profile_decides_the_first_dashboard(self):
        script = "takeBoards({rows:[],templates:%s,start:null,wechsel:[],takt:60,wahl:{},namen:{}});show(B.rows[0].name)" % json.dumps(tafeln.templates())
        self.assertEqual([self.page(script, profile=p) for p in ('standard', 'leitung')], ['Lage auf einen Blick', 'Executive Dashboard'])

    def test_new_profile_brings_its_dashboard_at_once(self):
        """Solange nichts Eigenes gespeichert ist, folgt das Dashboard dem Profil. Danach bleibt es, wie es ist."""
        script = """
         page='uebersicht';state={ai:{active:false},fetches:[],changes:{}};answer=()=>new Promise(()=>{})
         WIDGETS=%s;drawBoard=jumps=hotSuppliers=loadAttacks=()=>{};B.ready=Promise.resolve();takeBoards({rows:[],templates:%s,start:null,wechsel:[],takt:60,wahl:{},namen:{}})
         const seen=[B.rows[0].name];SET.profil='leitung';await boardPage(state);seen.push(B.rows[0].name);B.rows[0].offen=true;SET.profil='standard';await boardPage(state);show([...seen,B.rows[0].name])""" % (json.dumps(tafeln.WIDGETS), json.dumps(tafeln.templates()))
        self.assertEqual(self.page(script, profile='standard'), ['Lage auf einen Blick', 'Executive Dashboard', 'Executive Dashboard'])

    def test_changing_the_default_dashboard_keeps_the_other_one(self):
        """„Rückgängig“ gilt nur dem Dashboard, an dem etwas geändert wurde. Ein Fehler steht dort, wo man ihn sieht."""
        found = self.page(self.BOARD+"""
         drawBoard=()=>{};partDraw=()=>{};B.rows.push({...copyOf(B.rows[0]),id:2,name:'y'});B.start=1;const two=JSON.stringify(B.rows[1].data)
         answer=path=>({data:path==='/tafeln/speichern'?{id:1,changed:'b'}:{}});alter(d=>{d.widgets.pop()});B.edit=true
         page='einstellungen';await startBoard('2');undo();const seen=[B.id,B.start,B.edit,B.undo.length,JSON.stringify(B.rows[1].data)===two,B.rows[0].data.widgets.length]
         answer=()=>Promise.reject(new TypeError('x'));await startBoard('1');show([...seen,B.start,B.id,$('peSay').textContent])""")
        self.assertEqual(found, [2, 2, False, 0, True, 2, 2, 2, 'Nicht gespeichert. Keine Verbindung zum lokalen Server.'])

    def test_hidden_widget_keeps_its_place_in_the_order(self):
        found = self.page(self.BOARD+"""
         drawBoard=()=>{};const list=boardNow().data.widgets,seen=visible(list),order=()=>shownSpots(list,'gross').sort((a,b)=>a.y-b.y||a.x-b.x).map(s=>s.id);widgetOf('w2').platz.gross={x:0,y:6,w:12,h:4};widgetOf('w3').platz.gross.y=10
         const first=order();keepSpots(list,'gross',shifted(seen,'gross','w1',{h:-2}));show([first,order(),list.map(w=>w.platz.gross.y)])""", dict(funktionen=dict(tasks=False)))
        self.assertEqual(found, [['w1', 'w2', 'w3'], ['w1', 'w2', 'w3'], [0, 4, 8]])

    def test_hidden_filter_does_not_filter(self):
        found = self.page("""
         const box=(id,off,options)=>{const el=$(id);if(off)el.dataset.off='';el.replaceChildren(...options.map(([v,off])=>{const o=new Option(v,v);if(off)o.dataset.off='';return o}));el.selectedIndex=1;Object.defineProperty(el,'selectedOptions',{get(){return [this.children[this.selectedIndex]]}});return el}
         const all=[box('watch',true,[[''],['all']]),box('layer',false,[['mention'],['incident',true]]),box('sort',false,[[''],['score']])]
         dropHidden(['watch','layer','sort']);show([...all.map(e=>e.selectedIndex),/dropHidden\\(FIELDS\\)/.test(load.toString()),/dropHidden\\(R\\)/.test(loadRansom.toString())])""")
        self.assertEqual(found, [0, 0, 1, True, True])
        self.assertIn('<option value="incident" data-f="ransomware">', (app.ROOT/'index.html').read_text(encoding='utf-8'), 'Die Ebene führt zur Seite Ransomware')

    def test_no_buttons_without_effect(self):
        script = """
         answer=()=>({data:{groups:[['Akira',3]]}});const box=h('div',null,await VIEWS.gruppen({o:{anzahl:5}}))
         const own=ownTile({id:1,name:'x',state:'ruhig',links:[{key:'k',name:'x'}],open:[],past:[],proposals:[],matched:true});show([box.querySelectorAll('button').length,own.textContent.includes('Lieferkette')])"""
        self.assertEqual(self.page(script), [1, True])
        self.assertEqual(self.page(script, dict(funktionen={'threatActors': False, 'supplyChain.awards': False})), [0, False])

    def test_favourites_and_hidden_groups(self):
        found = self.page("""
         location.hash='#einstellungen/navigation';showPage(false);const sent=[];answer=(path,o)=>{sent.push(JSON.parse(o.body).navigation);return new Promise(()=>{})}
         const seen=[filledGroups()];moveGroup('umgebung',-1);await rest();seen.push(SET.navigation.gruppen,filledGroups())
         SET.navigation.favoriten=['briefing'];SET.navigation.aus=['briefing'];drawSide();show([...seen,$('sideNav').textContent.includes('Favoriten')])""", dict(funktionen=dict.fromkeys(('news', 'cves', 'advisories', 'ransomware', 'threatActors', 'sectorRadar'), False)))
        self.assertEqual(found, [['arbeit', 'umgebung', 'analyse'], ['umgebung', 'lage', 'arbeit', 'analyse'], ['umgebung', 'arbeit', 'analyse'], False])

    def test_order_of_favourites_keeps_switched_off_ones(self):
        found = self.page("""
         const sent=[];page='einstellungen';answer=(path,o)=>{if(o)sent.push(JSON.parse(o.body).navigation.favoriten);return new Promise(()=>{})};const box=h('div',null,E_DRAW.navigation())
         const move=box.querySelectorAll('button').filter(b=>/runter/.test(b.dataset.key||'')&&/watchlist/.test(b.dataset.key))[0];move.onclick();await rest();show(sent[0])""", dict(navigation=dict(favoriten=['briefing', 'watchlist', 'hinweise'])), dict(funktionen=dict(briefing=False)))
        self.assertEqual(found, ['briefing', 'hinweise', 'watchlist'])

    def test_old_look_moves_to_the_account(self):
        found = self.page("""
         const flux={thema:'flux',icon:'flux'},still={bewegung:'aus'}
         show([movedLook({...flux,...still},{}),movedLook(still,{}),movedLook({...flux,...still},{thema:'slate'}),movedLook({...flux,...still},{thema:'slate',bewegung:'dezent'}),movedLook({},{})])""")
        self.assertEqual(found, [dict(thema='flux', icon='flux', bewegung='aus'), dict(bewegung='aus'), dict(bewegung='aus'), {}, {}])

    def test_failure_within_a_series_stays_visible(self):
        found = self.page("""
         page='einstellungen';location.hash='#einstellungen';let n=0;answer=()=>++n===2?{status:500,data:{error:'Testfehler'}}:{data:{data:SET,verfuegbar:FACTS,person:ME,stand:'x'}}
         const all=['kompakt','gross','standard'].map(d=>changeSettings('aussehen',{dichte:d}));await Promise.all(all);await rest();const seen=[$('peSay').textContent]
         await changeSettings('aussehen',{dichte:'gross'});await rest();show([...seen,$('peSay').textContent])""")
        self.assertEqual(found, ['Nicht gespeichert. Testfehler.', 'Gespeichert'])

    def test_late_default_dashboard_is_drawn(self):
        found = self.page(self.BOARD+"""
         let drawn=0;drawBoard=()=>{drawn++};B.rows.push({...copyOf(B.rows[0]),id:2,name:'y'});answer=()=>({data:{}});page='uebersicht';await startBoard('2');const seen=[drawn]
         page='einstellungen';await startBoard('1');show([...seen,drawn])""")
        self.assertEqual(found, [1, 1])

    def test_failed_switch_shows_the_real_dashboard(self):
        found = self.page(self.BOARD+"""
         B.rows.push({...copyOf(B.rows[0]),id:2,name:'y'});B.rows[0].offen=true;answer=()=>Promise.reject(new TypeError('x'));drawBar(boardNow());const select=$('boardBar').querySelector('select')
         select.onchange({target:{value:'2'}});for(let i=0;i<5;i++)await rest();show([B.id,$('boardBar').querySelector('select')!==select,$('boardSaved').textContent.includes('noch nicht gespeichert')])""")
        self.assertEqual(found, [1, True, True])

    def test_sign_out_leaves_the_mark_for_the_next_person(self):
        """„person“ bleibt stehen, damit theme.js beim nächsten Konto alles Übrige löscht. Suche und Aussehen verschwinden sofort."""
        found = self.page("""
         const kept={suche:'Geheim',aussehen:'{}',person:'a',gelesen:'x',sprache:'de'},gone=[];Object.assign(stock,kept);let cleared=0
         sessionStorage={...localStorage,clear:()=>{cleared++}};location.assign=()=>{};answer=()=>({data:{}});await signOut();show([cleared,'aussehen' in stock,stock.person])""".replace('sessionStorage=', "globalThis.sessionStorage="))
        self.assertEqual(found, [1, False, 'a'])

    def test_notifications_do_not_depend_on_modules(self):
        found = self.page("""
         const told=[];define('window',globalThis);define('focus',()=>{});define('Notification',class{static permission='granted';constructor(title,{body}){told.push([title,body])}})
         stock.mitteilungCves='an';const cve=id=>({kind:'cve',id,state:'new',score:9.8,title:'Lücke '+id}),d=(...items)=>({top:[],changes:{items},watch_changes:{items:[]}})
         await tellAll(d(cve('A')));await tellAll(d(cve('A'),cve('B'),{...cve('C'),score:5}));show([isFeatureEnabled('cves'),told])""", dict(funktionen=dict(cves=False)))
        self.assertEqual(found, [False, [['DarkPulse · Kritische Schwachstellen', 'Lücke B']]], 'Der erste Stand zählt als bekannt')

    def test_monitor_view_follows_the_features(self):
        found = self.page("""
         const none={total:0,confirmed:0,no_version:0},d={fetches:[],threat:{step:1,level:'Niedrig',score:10,reason:'',factors:[]},own:{step:1,level:'Gut',parts:[]},metrics:{critical:none,kev:none,updates:none,new:none},watch:[],briefing:{updates:[{id:'CVE-1',title:'x',why:'',advice:''}]},ticker:[{id:1,title:'Schlagzeile',source:'x',day:'2026-01-01'}]};$('kiosk').hidden=false
         kioskPage(d);show(['kioskMetrics','kioskList','kioskTicker'].map(id=>$(id).textContent))""", dict(funktionen=dict(ticker=False, metrics=False, advice=False)))
        self.assertEqual(found, ['', '', ''])

    def test_search_finds_pages(self):
        found = self.page("Q.q='branchen';qData=null;drawSearch();const a=$('qPages').textContent;Q.q='ransom';drawSearch();show([a,$('qPages').textContent])", dict(navigation=dict(aus=['radar'])), dict(funktionen=dict(ransomware=False)))
        self.assertEqual(found, ['Seiten:Branchenradar', ''])

    def test_briefing_leaves_out_switched_off_modules(self):
        found = self.page("show(briefingSections({sections:['lage','risiken','massnahmen','neu','lieferanten','daten'].map(key=>({key}))}).map(s=>s.key))", profile='leitung')
        self.assertEqual(found, ['lage', 'risiken', 'daten'])

    def test_other_person_in_the_same_browser(self):
        """Nichts Persönliches der vorigen Person bleibt im Browser, die Sprache der Anmeldeseite schon."""
        script = """
         const stock={person:'alt',theme:'strix',aussehen:'{"thema":"paper"}',leiste:'schmal',radar:'["Banken"]',sprache:'en'};let session=1
         const root={dataset:%s,classList:{toggle(){}}}
         const set=(k,v)=>Object.defineProperty(globalThis,k,{value:v,configurable:true})
         set('localStorage',new Proxy({getItem:k=>stock[k]??null,setItem:(k,v)=>{stock[k]=String(v)},removeItem:k=>{delete stock[k]}},{ownKeys:()=>Object.keys(stock),getOwnPropertyDescriptor:()=>({enumerable:true,configurable:true})}))
         set('sessionStorage',{clear(){session=0}});set('matchMedia',()=>({matches:false}));set('innerWidth',1400);set('document',{documentElement:root,querySelector:()=>null,querySelectorAll:()=>[]})
         """+(app.ROOT/'theme.js').read_text(encoding='utf-8').replace("'use strict'", '').replace('const root=document.documentElement,', 'const ')+"""
         console.log(JSON.stringify([look.thema,look.icon,root.dataset.side,stock.radar??null,stock.sprache,session]))"""
        run = lambda data: json.loads(subprocess.run(['node', '-e', script % json.dumps(data)], capture_output=True, text=True, check=True).stdout)
        self.assertEqual(run(dict(person='neu', aussehen='{}')), ['graphite', 'graphite', 'offen', None, 'en', 0])
        self.assertEqual(run(dict(person='alt', aussehen='{}')), ['strix', 'strix', 'schmal', '["Banken"]', 'en', 1], 'Die frühere Wahl gilt weiter, samt Icon')
        self.assertEqual(run(dict(person='alt', aussehen='{"thema":"sage"}')), ['sage', 'strix', 'schmal', '["Banken"]', 'en', 1])
        self.assertEqual(run({}), ['paper', 'strix', 'schmal', '["Banken"]', 'en', 1], 'Die Anmeldeseite zeigt das letzte Design')


if __name__ == '__main__':
    unittest.main()
