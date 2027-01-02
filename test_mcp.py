import json
import re
import unittest
from unittest.mock import patch

import analysis
import app
import mcp_server
import test_tafeln
from test_lagebild import Base, browser, span

TOOLS = mcp_server.catalogue(analysis.SECTORS)
PUBLIC = {name for name, t in TOOLS.items() if not t['own']}
ABOUT = dict(name='darkpulse', version='1')


def modern(method, number=1, **params):
    return dict(jsonrpc='2.0', id=number, method=method, params=dict(params, _meta={mcp_server.META+'protocolVersion': mcp_server.MODERN, mcp_server.META+'clientCapabilities': {}}))


def heads(message):
    found = {'mcp-protocol-version': mcp_server.MODERN, 'mcp-method': message['method']}
    return dict(found, **{'mcp-name': message['params']['name']}) if 'name' in message['params'] else found


class ProtocolTest(unittest.TestCase):
    def ask(self, message, headers=None, run=lambda name, args: dict(name=name, args=args)):
        given = {k.lower(): v for k, v in (heads(message) if headers is None else headers).items()}
        return mcp_server.handle(message if isinstance(message, (bytes, str)) else json.dumps(message), lambda name: given.get(name.lower()), TOOLS, run, ABOUT)

    def code(self, message, headers=None):
        status, answer = self.ask(message, headers)
        return status, answer['error']['code']

    def test_current_version(self):
        status, answer = self.ask(modern('server/discover', 'a'))
        self.assertEqual((status, answer['id'], answer['result']['resultType'], answer['result']['supportedVersions'][0], answer['result']['capabilities']), (200, 'a', 'complete', mcp_server.MODERN, dict(tools={})))
        self.assertEqual(answer['result']['_meta'][mcp_server.META+'serverInfo'], ABOUT)
        listed = self.ask(modern('tools/list'))[1]['result']
        self.assertEqual(([t['name'] for t in listed['tools']], listed['cacheScope']), (list(TOOLS), 'private'), 'Die Liste hängt vom Zugang ab und gehört in keinen gemeinsamen Zwischenspeicher')
        status, answer = self.ask(modern('tools/call', name='darkpulse_list_news', arguments=dict(days=7)))
        self.assertEqual((status, answer['result']['isError'], answer['result']['structuredContent']['args']), (200, False, dict(days=7, page=1)))
        self.assertEqual(json.loads(answer['result']['content'][0]['text']), answer['result']['structuredContent'])

    def test_headers_must_match(self):
        call = modern('tools/call', name='darkpulse_list_news')
        for change in ({'mcp-method': 'tools/list'}, {'mcp-name': 'darkpulse_search'}, {'mcp-protocol-version': '2025-11-25'}, {'mcp-method': None}, {'mcp-name': None}, {'mcp-name': '=?base64?%%?='}):
            self.assertEqual(self.code(call, {k: v for k, v in dict(heads(call), **change).items() if v}), (400, mcp_server.MISMATCH), change)
        self.assertEqual(self.code(call, {k: v for k, v in heads(call).items() if k != 'mcp-protocol-version'}), (400, mcp_server.MISMATCH))
        self.assertEqual(self.ask(call, dict(heads(call), **{'mcp-name': '=?base64?ZGFya3B1bHNlX2xpc3RfbmV3cw==?='}))[0], 200)

    def test_version_and_method(self):
        call = modern('tools/list')
        call['params']['_meta'][mcp_server.META+'protocolVersion'] = '1900-01-01'
        status, answer = self.ask(call, {'mcp-protocol-version': '1900-01-01', 'mcp-method': 'tools/list'})
        self.assertEqual((status, answer['error']['code'], answer['error']['data']), (400, -32022, dict(supported=[mcp_server.MODERN, *mcp_server.LEGACY], requested='1900-01-01')))
        self.assertEqual(self.code(modern('prompts/list')), (404, mcp_server.METHOD))
        bare = modern('tools/list')
        del bare['params']['_meta'][mcp_server.META+'clientCapabilities']
        self.assertEqual(self.code(bare), (400, mcp_server.PARAMS))

    def test_older_programs(self):
        """Viele Programme beginnen noch mit „initialize“."""
        old = lambda method, **params: dict(jsonrpc='2.0', id=1, method=method, params=params)
        for wanted, given in (('2025-06-18', '2025-06-18'), ('2025-11-25', '2025-11-25'), ('2024-11-05', '2025-11-25')):
            answer = self.ask(old('initialize', protocolVersion=wanted, capabilities={}, clientInfo=dict(name='x', version='1')), {})[1]['result']
            self.assertEqual((answer['protocolVersion'], answer['serverInfo']), (given, ABOUT))
        self.assertEqual(self.ask(dict(jsonrpc='2.0', method='notifications/initialized'), {}), (202, None))
        for headers in ({}, {'MCP-Protocol-Version': '2025-06-18'}):
            self.assertEqual(self.ask(old('ping'), headers)[1]['result'], {})
            answer = self.ask(old('tools/list'), headers)[1]['result']
            self.assertEqual(set(answer), {'tools'})
            self.assertEqual(self.ask(old('tools/call', name='darkpulse_get_overview', arguments={}), headers)[1]['result']['isError'], False)
        self.assertEqual(self.ask(old('resources/list'), {})[1]['error']['code'], mcp_server.METHOD)

    def test_rubbish(self):
        for raw, code in (('{', mcp_server.PARSE), ('[' * 100000, mcp_server.PARSE), (b'\xff', mcp_server.PARSE), ('[]', mcp_server.INVALID), ('1', mcp_server.INVALID), ('{"id":1,"method":"x"}', mcp_server.INVALID), ('{"jsonrpc":"2.0","id":null,"method":"x"}', mcp_server.INVALID),
                          ('{"jsonrpc":"2.0","id":true,"method":"x"}', mcp_server.INVALID), ('{"jsonrpc":"2.0","id":1,"method":5}', mcp_server.INVALID), ('{"jsonrpc":"2.0","id":1,"method":"ping","params":[]}', mcp_server.PARAMS)):
            self.assertEqual(self.code(raw, {}), (400, code), raw[:60])

    def test_arguments(self):
        """Falsche Angaben kommen als lesbarer Hinweis zurück, damit das Modell sie berichtigt."""
        for name, args, hint in (('darkpulse_list_news', dict(days=8), 'one of: 7, 14, 30'), ('darkpulse_list_news', dict(days=True), 'integer'), ('darkpulse_list_news', dict(land='DEU'), 'Possible: topic'), ('darkpulse_list_news', dict(country='de'), 'alpha-3'),
                                 ('darkpulse_search', {}, 'query is required'), ('darkpulse_search', dict(query='x'*201), 'invalid'), ('darkpulse_search', dict(query='a\x00b'), 'invalid'), ('darkpulse_list_news', dict(page=0), 'between 1 and'), ('darkpulse_get_vulnerability', dict(id="' OR 1"), 'CVE-'), ('darkpulse_list_news', [], 'object')):
            result = self.ask(modern('tools/call', name=name, arguments=args))[1]['result']
            self.assertEqual(result['isError'], True, args)
            self.assertIn(hint, result['content'][0]['text'])
        self.assertEqual(mcp_server.checked(TOOLS['darkpulse_list_news']['schema'], dict(topic=None)), dict(days=30, page=1))
        self.assertEqual(self.code(modern('tools/call', name='rm')), (200, mcp_server.PARAMS))

    def test_catalogue(self):
        self.assertEqual(set(TOOLS), set(app.MCP_TOOLS))
        for t in mcp_server.listed(TOOLS):
            self.assertRegex(t['name'], r'^darkpulse_[a-z_]{3,50}$')
            self.assertEqual((t['annotations']['readOnlyHint'], t['annotations']['destructiveHint'], t['inputSchema']['additionalProperties']), (True, False, False))
            self.assertTrue(all(p.get('description') for p in t['inputSchema']['properties'].values()), t['name'])
            self.assertNotIn('own', t, 'Interne Angabe')


class DataTest(Base):
    """Was die Werkzeuge liefern, mit erfundenen eigenen Angaben."""
    USER = dict(name='Chefin', mail='', role=app.ADMIN, local=True, owner=app.LOCAL)
    SECRET = ('Geheimprodukt', 'Geheimlieferant', 'geheimserver', 'Geheimname', 'Geheimaufgabe', '10.66.66.66')

    def setUp(self):
        super().setUp()
        # Die mitgelieferten Listen mit Zehntausenden Einträgen spielen hier keine Rolle.
        for name, empty in (('shipped_awards', lambda: ('2025-01-20', [], frozenset())), ('catalogue', lambda: ('x', [app.vendor_entry('Cisco', 7, 2025, {'IOS XE': 3})]))):
            patcher = patch.object(app, name, empty)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.nvd(dict(id='CVE-2025-1000', affected=self.product('Geheimhersteller', 'Offen', span('1.0', '2.0')), descriptions=[dict(lang='en', value='Buffer overflow in service')],
                      metrics=dict(cvssMetricV31=[dict(type='Primary', cvssData=dict(baseScore=9.8, vectorString='CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'))])))
        self.sql("INSERT INTO reports VALUES('Cyberangriff auf Stadtwerke Musterstadt','2025-01-29','https://x.example/1','SANS ISC','Angriff')")
        app.watch_add(dict(vendor='Geheimhersteller', product='Offen', version='1.5'))
        app.watch_add(dict(vendor='Geheimprodukt', product='Kasse', version=''))
        app.own_save(dict(name='Geheimlieferant GmbH'), self.USER)
        app.task_save(dict(titel='Geheimaufgabe', bezug=[dict(art='cve', ref='CVE-2025-1000', titel='CVE-2025-1000', url='')]), self.USER)
        self.sql("INSERT INTO systems VALUES('s1','geheimserver','10.66.66.66','Windows','R',NULL,0)")
        self.sql("INSERT INTO plugins VALUES(1,'Buffer overflow','','',9.8)")
        self.sql("INSERT INTO hits VALUES('s1',1,4,0,0,0)")
        self.sql("INSERT INTO plugin_cves VALUES(1,'CVE-2025-1000')")
        self.sql("INSERT INTO scan VALUES('CVE-2025-1000',4,1,1)")
        with app.database() as db:
            known = app.load_profile(db)
        data = json.loads(json.dumps(known['data']))
        data['begriffe'] = [dict(name=n, auch=[], gewicht=100) for n in ('Geheimname', 'Stadtwerke')]
        app.profile_save(dict(data=data, mark=known['mark']), self.USER)
        app.changed()
        app.evaluate()
        with patch.object(app, 'fixed_rows', lambda: iter(())):
            app.index_wanted.set()
            app.index_run()

    def run_tool(self, name, **args):
        return app.mcp_run(name, mcp_server.checked(TOOLS[name]['schema'], args), self.USER)

    CALLS = [('darkpulse_get_overview', {}), ('darkpulse_list_vulnerabilities', {}), ('darkpulse_get_vulnerability', dict(id='cve-2025-1000')), ('darkpulse_list_news', {}), ('darkpulse_list_advisories', {}), ('darkpulse_list_ransomware', {}),
             ('darkpulse_get_crypto_recommendations', {}), *(('darkpulse_search', dict(query=q)) for q in ('geheim', 'geheimserver', '10.66.66.66', 'geheimlieferant', 'overflow', 'stadtwerke'))]

    def test_public_tools_give_nothing_private_away(self):
        """Die Abfragen der Oberfläche tragen Eigenes an öffentlichen Meldungen. Hier darf nichts davon stehen, auch nicht als Zahl."""
        self.assertEqual({name for name, _ in self.CALLS}, PUBLIC)
        inside = app.query({'filter': 'all'})['rows'][0]
        self.assertTrue(inside['watch'] and inside['hosts'] and inside['relevance'], 'Ohne eigene Angaben in der Quelle prüfte der Test nichts')
        self.assertTrue(app.search({'q': 'geheimserver'})['total'] and app.search({'q': 'geheimlieferant'})['total'])
        keys = lambda v: set(v) | set().union(*map(keys, v.values()), set()) if isinstance(v, dict) else set().union(*map(keys, v), set()) if isinstance(v, list) else set()
        for name, args in self.CALLS:
            found = self.run_tool(name, **args)
            for secret in self.SECRET:
                # Der Suchbegriff selbst steht nirgends in der Antwort.
                self.assertNotIn(secret.casefold(), json.dumps(found, ensure_ascii=False).casefold(), (name, args))
            self.assertEqual(keys(found) & {'watch', 'hosts', 'relevance', 'names', 'named', 'matches', 'mine', 'own', 'task', 'person'}, set(), name)
        self.assertEqual(self.run_tool('darkpulse_search', query='geheimserver')['total_all_kinds'], 0)

    def test_public_answers(self):
        found = self.run_tool('darkpulse_list_vulnerabilities', filter='critical', sort='cvss')
        self.assertEqual([(v['id'], v['cvss'], v['url']) for v in found['vulnerabilities']], [('CVE-2025-1000', 9.8, 'https://nvd.nist.gov/vuln/detail/CVE-2025-1000')])
        self.assertEqual((found['total'], found['page'], found['pages']), (1, 1, 1))
        self.assertEqual(self.run_tool('darkpulse_get_vulnerability', id='cve-2025-1000')['versions'][0]['product'], 'Offen')
        self.assertEqual(self.run_tool('darkpulse_list_news', query='stadtwerke')['news'][0]['source'], 'SANS ISC')
        self.assertEqual(self.run_tool('darkpulse_search', query='overflow')['counts'], dict(cve=1))
        bodies = {r['body'] for r in self.run_tool('darkpulse_get_crypto_recommendations', body='BSI')['recommendations']}
        self.assertEqual(bodies, {'BSI'})
        with self.assertRaisesRegex(mcp_server.Refused, 'last 30 days'):
            self.run_tool('darkpulse_get_vulnerability', id='CVE-2020-1000')

    def test_answers_do_not_mislead(self):
        """Was ein Modell falsch weitersagen würde."""
        one = lambda: (self.run_tool('darkpulse_list_vulnerabilities')['vulnerabilities'][0]['exploited'], self.run_tool('darkpulse_get_vulnerability', id='CVE-2025-1000')['exploited'])
        self.assertEqual(one(), (False, False))
        self.sql("INSERT INTO flags VALUES('CVE-2025-1000','Microsoft','exploited','Microsoft meldet aktive Ausnutzung','https://x.example','')")
        self.assertEqual(one(), (True, True), 'Auch ohne Eintrag bei CISA ausgenutzt')
        self.sql("INSERT INTO catalog VALUES('CVE-2021-44228','2021-12-10','Apache Log4j2','Log4Shell','Update',1)")
        old = self.run_tool('darkpulse_get_vulnerability', id='CVE-2021-44228')
        self.assertEqual((old['exploited'], old['in_cisa_kev_since'], 'cvss' in old), (True, '2021-12-10', False))
        self.sql("INSERT INTO affected SELECT 'CVE-2025-1000','Cisco','Modell '||value,?  FROM json_each(?)", json.dumps(dict(default='unaffected', ranges=[], complete=True)), json.dumps(list(range(70))))
        many = self.run_tool('darkpulse_get_vulnerability', id='CVE-2025-1000')
        self.assertEqual((len(many['versions']), many['shortened']['versions']), (60, dict(shown=60, total=71)))
        found = self.run_tool('darkpulse_search', query='overflow', kind='news')
        self.assertEqual((found['total'], found['pages'], found['results'] == [] or found['results'][0]['hits']), (0, 1, []))
        for name in ('darkpulse_list_ransomware', 'darkpulse_list_tasks'):
            with self.assertRaisesRegex(mcp_server.Refused, 'Latin'):
                self.run_tool(name, query='日立')
        app.task_save(dict(titel='Überfällig', faellig='2025-01-02', verantwortlich='Bob'), self.USER)
        self.assertEqual([self.run_tool('darkpulse_list_tasks', **a)['overdue'] for a in ({}, dict(mine=True), dict(status='behoben'))], [1, 0, 0])
        self.assertEqual(set(self.run_tool('darkpulse_get_overview')) >= {'last_7_days', 'last_30_days'}, True)
        with patch.object(app.suche, 'stamps', lambda path: {'fest': 'x'}), self.assertRaisesRegex(mcp_server.Refused, 'still being built'):
            self.run_tool('darkpulse_search', query='overflow')

    def test_all_own_risks_are_reachable(self):
        own = [dict(r, key='risiko %d' % n, title='Risiko %d' % n) for n in range(35) for r in app.current_risks()['own'][:1]]
        with patch.object(app, 'current_risks', lambda real=app.current_risks(): dict(real, own=own)):
            app.changed()
            pages = [self.run_tool('darkpulse_list_own_risks', page=n) for n in (1, 2)]
        self.assertEqual([(p['total'], p['pages'], len(p['risks'])) for p in pages], [(35, 2, 30), (35, 2, 5)])
        self.assertEqual(len({r['title'] for p in pages for r in p['risks']}), 35)

    def test_unsure_supplier_is_marked(self):
        row = dict(app.own_list({})['rows'][0], open=[dict(status='bestaetigt', first='2025-01-02', last='2025-01-02', sure=False, proofs=[])])
        with patch.object(app, 'own_list', lambda params: dict(rows=[row], stale=[])):
            self.assertFalse(self.run_tool('darkpulse_list_suppliers')['suppliers'][0]['open'][0]['surely_this_supplier'])

    def test_own_answers(self):
        self.assertEqual([p['vendor'] for p in self.run_tool('darkpulse_list_watchlist')['products']], ['Geheimhersteller', 'Geheimprodukt'])
        self.assertEqual([s['name'] for s in self.run_tool('darkpulse_list_suppliers')['suppliers']], ['Geheimlieferant GmbH'])
        self.assertEqual(self.run_tool('darkpulse_list_suppliers', only_affected=True)['total'], 0)
        self.assertEqual([t['title'] for t in self.run_tool('darkpulse_list_tasks')['tasks']], ['Geheimaufgabe'])
        self.assertEqual(self.run_tool('darkpulse_list_tasks', mine=True)['total'], 0)
        self.assertIn('CVE-2025-1000', json.dumps(self.run_tool('darkpulse_list_own_risks')['risks']))

    def test_every_filter_reaches_its_query(self):
        """Jeder Wert, den ein Werkzeug anbietet, muss die Abfrage dahinter kennen."""
        for name, t in TOOLS.items():
            for field, rule in t['schema']['properties'].items():
                for value in rule.get('enum', ()):
                    self.run_tool(name, **dict({f: 'overflow' for f in t['schema']['required'] if f != field}, **{field: value}))


class AccessTest(test_tafeln.BoardWebTest):
    test_life_cycle = test_people_are_separate = test_access = test_old_database = None

    def setUp(self):
        super().setUp()
        app.mcp_calls.clear()
        self.sql('UPDATE people SET seen=?', app.now())

    def setup_mcp(self, an=True, eigene=False):
        self.assertEqual(self.send('/mcp/einrichten', dict(an=an, eigene=eigene))[0], 200)

    def new(self, cookie=None, **change):
        code, answer = self.send('/mcp/anlegen', dict(dict(name='Test', tage=30, eigene=False), **change), cookie)
        self.assertEqual(code, 200, answer)
        return answer['key']

    def ask(self, key, method='tools/list', http='POST', headers=None, **params):
        message = modern(method, **params)
        sent = dict({'Authorization': 'Bearer '+key} if key else {}, Cookie='', **{k.replace('-', '_'): v for k, v in heads(message).items()}, **headers or {})
        code, body, found = self.call(http, '/mcp', json.dumps(message), **sent)
        return code, json.loads(body) if body else None, found

    def names(self, key):
        return {t['name'] for t in self.ask(key)[1]['result']['tools']}

    def test_off_until_switched_on(self):
        self.assertEqual(self.send('/mcp/anlegen', dict(name='x', tage=30, eigene=False))[0], 400)
        self.assertEqual(self.ask('dp_'+'x'*43)[0], 403)
        self.setup_mcp()
        key = self.new()
        self.assertEqual(self.names(key), PUBLIC)
        self.setup_mcp(an=False)
        self.assertEqual(self.ask(key)[0], 403, 'Ausschalten sperrt sofort')

    def test_only_with_a_valid_key(self):
        self.setup_mcp()
        key = self.new()
        for bad in ('', 'dp_'+'x'*43, key[:-1], key+'x', "' OR 1=1"):
            code, _, headers = self.ask(bad)
            self.assertEqual((code, headers['WWW-Authenticate']), (401, 'Bearer realm="DarkPulse"'), bad)
        # Die Sitzung des Browsers zählt hier nicht, und der Schlüssel öffnet nichts anderes.
        self.assertEqual(self.call('POST', '/mcp', '{}', Cookie=self.local)[0], 401)
        self.assertEqual(self.call('GET', '/overview', Cookie='', Authorization='Bearer '+key)[0], 401)
        self.assertEqual(self.call('POST', '/watch', '{}', Cookie='', Authorization='Bearer '+key, Origin='http://'+self.host)[0], 401)
        self.sql('UPDATE tokens SET expires=?', app.now(-1))
        self.assertEqual(self.ask(key)[0], 401, 'Abgelaufen')

    def test_foreign_origin_and_methods(self):
        self.setup_mcp()
        key = self.new()
        self.assertEqual(self.ask(key, headers=dict(Origin='https://boese.example'))[0], 403)
        self.assertEqual(self.ask(key, headers=dict(Host='boese.example'))[0], 403)
        self.assertEqual(self.ask(key, headers=dict(Origin='http://'+self.host))[0], 200)
        for http in ('GET', 'HEAD'):
            code, _, headers = self.ask(key, http=http)
            self.assertEqual((code, headers['Allow']), (405, 'POST'))
        self.assertEqual(self.call('POST', '/mcp', 'x'*70000, Cookie='', Authorization='Bearer '+key)[0], 413)

    def test_own_data_needs_both_approvals(self):
        self.setup_mcp()
        self.assertEqual(self.send('/mcp/anlegen', dict(name='x', tage=30, eigene=True))[0], 400)
        self.setup_mcp(eigene=True)
        full, small = self.new(eigene=True), self.new()
        self.assertEqual((self.names(full), self.names(small)), (set(TOOLS), PUBLIC))
        code, answer, _ = self.ask(small, 'tools/call', name='darkpulse_list_watchlist')
        self.assertIn('Unknown tool', answer['error']['message'])
        self.setup_mcp(eigene=False)
        self.assertEqual(self.names(full), PUBLIC, 'Zurückgenommene Freigabe gilt sofort')

    def test_rights(self):
        self.assertEqual(self.send('/mcp/einrichten', dict(an=True, eigene=True), self.anna)[0], 403)
        self.setup_mcp()
        anna, admin = self.new(self.anna, name='Anna'), self.new()
        rows = lambda cookie: {r['name']: r for r in json.loads(self.call('GET', '/mcp/zugaenge', Cookie=cookie)[1])['rows']}
        self.assertEqual((set(rows(self.anna)), set(rows(self.ben))), ({'Anna'}, {'Anna', 'Test'}))
        self.assertNotIn(anna, json.dumps(rows(self.ben)))
        self.assertNotIn(anna, str(self.sql('SELECT * FROM tokens')), 'Gespeichert ist nur der Hash')
        self.send('/mcp/loeschen', dict(id=rows(self.ben)['Test']['id']), self.anna)
        self.assertEqual(self.ask(admin)[0], 200, 'Fremde Zugänge widerruft nur ein Verwalter')
        self.send('/mcp/loeschen', dict(id=rows(self.ben)['Anna']['id']), self.ben)
        self.assertEqual(self.ask(anna)[0], 401)

    def test_access_ends_with_the_person(self):
        self.setup_mcp()
        anna, admin = self.new(self.anna), self.new()
        self.sql("UPDATE people SET state='wartet' WHERE mail='anna@firma.example'")
        self.assertEqual(self.ask(anna)[0], 401)
        self.sql("UPDATE people SET state='aktiv' WHERE mail='anna@firma.example'")
        self.assertEqual(self.ask(anna)[0], 200)
        self.assertEqual(self.send('/people', dict(mail='anna@firma.example', action='delete'))[0], 200)
        self.assertEqual((self.ask(anna)[0], self.sql('SELECT count(*) FROM tokens')), (401, [(1,)]))
        with app.database() as db:
            app.save_account(db, 'Chefin', 'neu')
        self.assertEqual(self.ask(admin)[0], 401, 'Ein neues Passwort sperrt auch die Zugänge')

    def test_locked_in_entra(self):
        """Eine Sperre in Entra zeigt sich erst bei der nächsten Anmeldung. Ohne sie ruht der Zugang nach sieben Tagen."""
        self.setup_mcp()
        anna = self.new(self.anna)
        for days, code in ((6, 200), (8, 401), (0, 200)):
            self.sql("UPDATE people SET seen=? WHERE mail='anna@firma.example'", app.now(-days*24*60))
            self.assertEqual(self.ask(anna)[0], code, days)
        self.sql("UPDATE people SET seen=NULL")
        self.assertIn('sign in', self.ask(anna)[1]['error']['message'])

    def test_no_key_after_the_session_ended(self):
        self.setup_mcp()
        user = dict(owner=app.LOCAL, role=app.ADMIN, session=app.hashed(self.local.split('=')[1]))
        with app.database() as db:
            app.save_account(db, 'Chefin', 'neu')
        with self.assertRaises(app.konto.Denied):
            app.token_create(dict(name='x', tage=30, eigene=False), user)

    def test_one_switch_leaves_the_other_alone(self):
        """Eine veraltete Seite schaltete den Zugang sonst wieder ein."""
        self.setup_mcp(eigene=True)
        self.send('/mcp/einrichten', dict(an=False))
        self.send('/mcp/einrichten', dict(eigene=False))
        self.assertEqual(app.mcp_settings(), dict(an=False, eigene=False))

    def test_numbers_are_never_reused(self):
        """Sonst widerriefe ein Verwalter mit einer alten Liste den Zugang einer anderen Person."""
        self.setup_mcp()
        self.new(self.anna)
        old = self.sql('SELECT id FROM tokens')[0][0]
        self.send('/mcp/loeschen', dict(id=old))
        key = self.new()
        self.send('/mcp/loeschen', dict(id=old))
        self.assertEqual(self.ask(key)[0], 200)

    def test_unreadable_requests(self):
        self.setup_mcp()
        key = self.new()
        for auth, code in (('', 401), ('Bearer '+key, 400)):
            with patch('builtins.print') as log:
                self.assertEqual(self.call('POST', '/mcp', None, Cookie='', Authorization=auth, Content_Length='abc')[0], code)
            log.assert_not_called()
        body = '{"jsonrpc":"2.0","id":"\\ud800","method":"ping"}'
        self.assertEqual(self.call('POST', '/mcp', body, Cookie='', Authorization='Bearer '+key)[0], 200)

    def test_invalid_requests(self):
        self.setup_mcp()
        for bad in (dict(name=''), dict(name='x'*61), dict(name='a\x00'), dict(tage=31), dict(tage='30'), dict(tage=True), dict(eigene=1)):
            self.assertEqual(self.send('/mcp/anlegen', dict(dict(name='x', tage=30, eigene=False), **bad))[0], 400, bad)
        for bad in ({}, dict(an=1), dict(an=True, eigene=True, mehr=1)):
            self.assertEqual(self.send('/mcp/einrichten', bad)[0], 400, bad)
        with patch.object(app, 'MCP_TOKENS', 1):
            self.new()
            self.assertEqual(self.send('/mcp/anlegen', dict(name='x', tage=30, eigene=False))[0], 400)

    def test_rate_limit(self):
        self.setup_mcp()
        key, other = self.new(), self.new()
        with patch.object(app, 'MCP_RATE', 2):
            self.assertEqual([self.ask(key)[0] for _ in range(3)], [200, 200, 429])
            self.assertEqual(self.ask(other)[0], 200)

    def test_internal_errors_stay_inside(self):
        self.setup_mcp()
        key = self.new()
        with patch.dict(app.MCP_TOOLS, darkpulse_get_overview=lambda args, user: 1/0), patch('builtins.print') as log:
            code, answer, _ = self.ask(key, 'tools/call', name='darkpulse_get_overview')
        self.assertEqual((code, answer['error']['code']), (500, mcp_server.INTERNAL))
        self.assertNotIn('division', json.dumps(answer))
        self.assertIn('ZeroDivision', str(log.call_args))

    def test_call_over_http(self):
        self.setup_mcp()
        code, answer, headers = self.ask(self.new(), 'tools/call', name='darkpulse_get_crypto_recommendations', arguments=dict(body='NIST'))
        self.assertEqual((code, headers['Content-Type'].split(';')[0], answer['result']['isError']), (200, 'application/json', False))
        self.assertIsNotNone(self.sql('SELECT used FROM tokens')[0][0])


class SettingsPageTest(unittest.TestCase):
    ROWS = [dict(id=1, person='Anna', mine=True, name='Laptop', own=True, created='2027-01-01T00:00:00Z', expires='2027-04-01T00:00:00Z', used=None, expired=False)]

    def page(self, script, **more):
        return browser("location.hash='#einstellungen/mcp';page='einstellungen';E.part='mcp';MC.data=" + json.dumps(dict(dict(an=True, eigene=True, rows=self.ROWS), **more.pop('data', {}))) + ';const box=()=>h("div",null,mcpDraw());' + script, **more)

    def test_switches_only_for_admins(self):
        script = "const b=box();show([b.querySelectorAll('button').filter(x=>x.getAttribute('role')==='switch').length,b.textContent.includes('Neuer Zugang'),b.textContent.includes('Laptop')])"
        self.assertEqual(self.page(script), [2, True, True])
        self.assertEqual(self.page(script, facts=dict(verwalter=False)), [0, True, True])
        self.assertEqual(self.page(script, data=dict(an=False), facts=dict(verwalter=False))[1], False)

    def test_only_the_changed_switch_is_sent_once(self):
        sent = self.page('''const sent=[];answer=(path,o)=>{if(o?.body)sent.push([path,JSON.parse(o.body)]);return new Promise(()=>{})};
         const switches=()=>box().querySelectorAll('button').filter(x=>x.getAttribute('role')==='switch');switches()[1].onclick();switches()[0].onclick();show([sent,switches().map(b=>b.getAttribute('disabled')!=null)])''')
        self.assertEqual(sent, [[['/mcp/einrichten', dict(eigene=False)]], [True, True]])

    def test_double_click_creates_one(self):
        sent = self.page('''let sent=0;answer=(path,o)=>{if(o?.body)sent++;return new Promise(()=>{})};mcpNew();const form=$('info').querySelectorAll('form')[0],e={preventDefault(){}};form.onsubmit(e);form.onsubmit(e);show(sent)''')
        self.assertEqual(sent, 1)

    def test_withdrawn_approval_is_shown(self):
        self.assertIn('eigene Daten sind nicht freigegeben', self.page('show(box().textContent)', data=dict(eigene=False)))

    def test_key_is_shown_with_ready_commands(self):
        text = self.page("location.origin='http://127.0.0.1:64411';mcpShow('dp_abc');show($('info').textContent)")
        self.assertIn('claude mcp add --transport http --scope user darkpulse http://127.0.0.1:64411/mcp --header "Authorization: Bearer dp_abc"', text)
        self.assertEqual(json.loads(re.search(r'\{.*\}', text, re.S)[0])['mcpServers']['darkpulse']['headers'], dict(Authorization='Bearer dp_abc'))


if __name__ == '__main__':
    unittest.main()
