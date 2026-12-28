"""Tests für Version 2.0: Parser, Watchlist, Vergleichsstand, Bedrohungsstufe, Bündelung, Webserver und PDF."""
import base64
import datetime as dt
import gzip
import http.client
import io
import json
import re
import tempfile
import threading
import unittest
import zipfile
import zlib
from pathlib import Path
from unittest.mock import patch

import analysis
import app
import entra
import ki
import pdf
import sources
import tenable


class Base(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        for name, value in (('DB', Path(directory.name) / 'test.db'), ('window', lambda: ('2025-01-01', '2025-01-30')),
                            ('status', {'job': '', 'errors': {}, 'notes': {}})):
            patcher = patch.object(app, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        app.init()
        app.changed()

    def advisory(self, key, updated='2025-01-20', ids=('CVE-2025-1000',), **extra):
        return dict(sources.advisory(key, 'Fortinet', 'Titel', 'https://fortinet.example/' + key, updated + 'T00:00:00Z', updated + 'T00:00:00Z', 'hoch',
                                     list(ids)), **extra)

    def sql(self, statement, *args):
        with app.database() as db:
            return db.execute(statement, args).fetchall()

    def nvd(self, *cves):
        items = [dict(cve=dict(dict(published='2025-01-10', lastModified='2025-01-10', descriptions=[dict(lang='en', value='Text')],
                                    vulnStatus='Analyzed'), **c)) for c in cves]
        app.ingest('modified', gzip.compress(json.dumps(dict(vulnerabilities=items, timestamp='2025-01-10', totalResults=len(items))).encode()))
        app.changed()

    @staticmethod
    def product(vendor, name, *versions, default='unaffected'):
        return [dict(affectedData=[dict(vendor=vendor, product=name, defaultStatus=default, versions=list(versions))])]

    @staticmethod
    def score(value):
        return dict(cvssMetricV31=[dict(type='Primary', cvssData=dict(baseScore=value))])


def span(start, end):
    return dict(version=start, lessThan=end, status='affected', versionType='custom')


class VersionTest(unittest.TestCase):
    def check(self, value, *ranges, default='unaffected', complete=True):
        return analysis.check_version(json.dumps(dict(default=default, ranges=list(ranges), complete=complete)), value)[0]

    def test_bounds(self):
        row = ['7.4.0', '7.4.5', '', 'affected']
        for value, expected in (('7.4.0', 'bestaetigt'), ('7.4.4', 'bestaetigt'), ('7.4.5', 'nicht'), ('7.4.10', 'nicht'), ('7.3.9', 'nicht'),
                                ('v7.4.3', 'bestaetigt'), ('', 'moeglich'), ('aktuell', 'moeglich')):
            self.assertEqual(self.check(value, row), expected, value)
        self.assertEqual(self.check('7.4.5', ['7.4.0', '', '7.4.5', 'affected']), 'bestaetigt')
        self.assertEqual(self.check('7.4.99', ['7.4.0', '', '7.4.*', 'affected']), 'bestaetigt')

    def test_never_excludes_without_proof(self):
        self.assertEqual(self.check('1.0'), 'moeglich')
        self.assertEqual(self.check('9.0', ['1.0', '2.0', '', 'affected'], complete=False), 'moeglich')
        self.assertEqual(self.check('9.0', ['1.0', 'build-x', '', 'affected']), 'moeglich')
        self.assertEqual(self.check('7.4.3', ['7.4', '', '', 'affected']), 'moeglich')

    def test_default_and_expressions(self):
        self.assertEqual(self.check('3.0', ['5.0', '', '*', 'unaffected'], default='affected'), 'bestaetigt')
        self.assertEqual(self.check('5.1', ['5.0', '', '*', 'unaffected'], default='affected'), 'nicht')
        self.assertEqual(self.check('1.5', ['>= 1.0, < 2.0', '', '', 'affected']), 'bestaetigt')
        self.assertEqual(self.check('2.0', ['>= 1.0, < 2.0', '', '', 'affected']), 'nicht')

    def test_cisco_notation(self):
        self.assertEqual(analysis.version('9.16(4)14'), (9, 16, 4, 14))
        self.assertEqual(analysis.version('7.4.0'), (7, 4, 0), 'Die Genauigkeit der Angabe bleibt erhalten')


class RealRecordTest(unittest.TestCase):
    """Schreibweisen aus echten CVE-Datensätzen. „nicht“ darf nur mit Beleg erscheinen."""

    def check(self, value, *ranges, default='unknown'):
        return analysis.check_version(json.dumps(dict(default=default, ranges=list(ranges), complete=True)), value)[0]

    def test_chrome(self):
        row = ['159.0.8154.112', '159.0.8154.112', '', 'affected']
        self.assertEqual(self.check('140.0.7339.80', row), 'bestaetigt')
        self.assertEqual(self.check('159.0.8154.112', row), 'nicht')
        self.assertEqual(analysis.describe([row]), 'vor 159.0.8154.112')

    def test_fortios_train(self):
        rows = [['7.4.0', '7.4.*', '', 'affected'], ['7.2.0', '7.2.*', '', 'affected']]
        for value, expected in (('7.4.8', 'bestaetigt'), ('7.2.0', 'bestaetigt'), ('7.6.0', 'nicht')):
            self.assertEqual(self.check(value, *rows, default='unaffected'), expected, value)

    def test_firefox_lists_only_fixes(self):
        row = ['153.9', '', '*', 'unaffected']
        self.assertEqual(self.check('130.0', row), 'moeglich')
        self.assertEqual(self.check('154.0', row), 'nicht')

    def test_apple_branches(self):
        rows = [['0', v, '', 'affected'] for v in ('15.8.4', '26.7.4', '27.2')]
        for value, expected in (('15.8.4', 'nicht'), ('15.8.3', 'bestaetigt'), ('26.7.4', 'nicht'), ('27.1', 'bestaetigt'), ('14.0', 'bestaetigt'), ('27.2', 'nicht')):
            self.assertEqual(self.check(value, *rows), expected, value)
        self.assertEqual(self.check('2.0', ['0', '2.0', '', 'affected'], ['0', '2.5', '', 'affected']), 'moeglich')

    def test_version_schemes(self):
        row = ['10.0.20348.0', '10.0.20348.5870', '', 'affected']
        self.assertEqual(self.check('10.0.20348', row), 'moeglich', 'ohne Patchstand')
        self.assertEqual(self.check('2022', row), 'moeglich')
        self.assertEqual(self.check('20348.4000', row), 'moeglich')
        self.assertEqual(self.check('10.0.20348.5870', row, default='unaffected'), 'nicht')

    def test_default_affected(self):
        self.assertEqual(self.check('99.1.0', ['0', '10.12.5', '', 'affected'], default='affected'), 'moeglich')

    def test_single_fixed_version(self):
        rows = [['0', '10.12.5', '', 'affected'], ['10.12.5', '10.12.5', '', 'unaffected']]
        for value, expected in (('10.0', 'bestaetigt'), ('10.12.5', 'nicht'), ('99.1', 'moeglich')):
            self.assertEqual(self.check(value, *rows, default='affected'), expected, value)

    def test_kernel_prerelease(self):
        rows = [['6.0', '', '', 'affected'], ['0', '6.0', '', 'unaffected'], ['6.6.163', '', '6.6.*', 'unaffected'], ['7.4-rc1', '', '*', 'unaffected']]
        for value, expected in (('6.6.3', 'bestaetigt'), ('6.6.163', 'nicht'), ('5.10', 'nicht'), ('7.4', 'nicht'), ('7.3.1', 'bestaetigt')):
            self.assertEqual(self.check(value, *rows, default='affected'), expected, value)

    def test_specific_range_beats_open_end(self):
        rows = [['2.0.0', '2.9.2', '', 'affected'], ['1.5.1', '*', '', 'unaffected']]
        for value, expected in (('2.1.0', 'bestaetigt'), ('2.9.2', 'nicht'), ('1.6.0', 'nicht')):
            self.assertEqual(self.check(value, *rows), expected, value)
        self.assertEqual(self.check('26.8.16330.12', ['0', '26.12', '', 'affected'], ['26.8.16330.11', '', '26.8.16330.*', 'unaffected']), 'nicht')

    def test_gap_between_branches(self):
        rows = [['6.4.0', '6.4.20', '', 'affected'], ['5.8.0', '5.8.29', '', 'affected'], ['0', '5.7.27', '', 'affected']]
        for value, expected in (('6.3.4', 'moeglich'), ('5.8.30', 'nicht'), ('7.0', 'nicht'), ('5.8.3', 'bestaetigt')):
            self.assertEqual(self.check(value, *rows), expected, value)

    def test_newer_minor_branch_is_not_fixed(self):
        rows = [['0', '6.18.65', '', 'affected'], ['0', '7.3.6', '', 'affected']]
        self.assertEqual(self.check('6.19.5', *rows, default='unaffected'), 'moeglich')
        self.assertEqual(self.check('5.3', ['0', '5.2.1', '', 'affected'], ['0', '6.1.1', '', 'affected'], ['5.0', '5.9', '', 'affected'], default='unaffected'), 'bestaetigt')

    def test_prerelease_only(self):
        self.assertEqual(self.check('5.0.0', ['5.0.0-rc1', '', '', 'affected'], default='unaffected'), 'nicht')
        self.assertEqual(self.check('1.3.10', ['1.3.10rc1', '', '1.3.10rc6', 'affected'], default='unaffected'), 'nicht')

    def test_windows_builds_and_vendor_forms(self):
        def find(vendor, version, *releases):
            found = [analysis.match_product(dict(vendor=vendor, product='Windows 11', version=version), 'Microsoft', name, json.dumps(
                dict(default='unknown', ranges=[[build + '.0', build + '.8000', '', 'affected']], complete=True))) for name, build in releases]
            return (analysis.combine([f for f in found if f]) or [None])[0]
        releases = ('Windows 11 Version 24H2', '10.0.26100'), ('Windows 11 Version 25H2', '10.0.26200')
        self.assertEqual(find('Microsoft Corporation', '10.0.26100.100', *releases), 'bestaetigt')
        self.assertEqual(find('Microsoft', '26100.99999', *releases), 'nicht')

    def test_zero_in_wildcard(self):
        self.assertEqual(self.check('7.4.1', ['7.0.0', '', '7.0.*', 'affected'], default='unaffected'), 'nicht')
        rows = [['7.0.13', '', '7.0.*', 'unaffected'], ['7.1.5', '', '7.1.*', 'unaffected']]
        self.assertEqual(self.check('7.1.2', *rows, default='affected'), 'bestaetigt')

    def test_changes_split_ranges(self):
        entry = dict(vendor='HashiCorp', product='Consul', defaultStatus='unaffected', versions=[dict(
            version='1.13.0', lessThan='2.1.1', status='affected', changes=[dict(at='1.21.20', status='unaffected'), dict(at='1.22.0', status='affected')])])
        data = sources.affected([entry])[0][2]
        for value, expected in (('1.21.19', 'bestaetigt'), ('1.21.21', 'nicht'), ('1.22.0', 'bestaetigt'), ('2.1.1', 'nicht')):
            self.assertEqual(analysis.check_version(data, value)[0], expected, value)

    def test_cpe_excluding_start(self):
        match = dict(vulnerable=True, criteria='cpe:2.3:a:x:y:*:*:*:*:*:*:*:*', versionStartExcluding='1.0', versionEndExcluding='2.0')
        data = sources.cpe([dict(nodes=[dict(cpeMatch=[match])])])[0][2]
        self.assertEqual(analysis.check_version(data, '1.0')[0], 'moeglich')
        self.assertEqual(analysis.check_version(data, '1.5')[0], 'bestaetigt')

    def test_product_names(self):
        data = json.dumps(dict(default='unaffected', ranges=[['1.0', '2.0', '', 'affected']], complete=True))
        find = lambda vendor, product, version, other, name: (analysis.match_product(dict(vendor=vendor, product=product, version=version), other, name, data) or [None])[0]
        self.assertEqual(find('Linux', 'Kernel', '1.5', 'Linux', 'Linux'), 'bestaetigt')
        self.assertEqual(find('VMware', 'ESXi', '8.0 U3', 'Broadcom', 'VMware ESX'), 'moeglich')
        self.assertEqual(find('Microsoft', 'Windows 11 24H2', '', 'Microsoft', 'Windows 11 Version 24H2'), 'moeglich')
        self.assertIsNone(find('Microsoft', 'Windows Server', '2022', 'Microsoft', 'Windows Server 2019'))
        self.assertEqual(find('Microsoft', 'Windows Server', '2022', 'Microsoft', 'Windows Server 2022'), 'moeglich')

    def test_kernel_commit_rows_are_dropped(self):
        git = dict(vendor='Linux', product='Linux', versions=[dict(version='abc', versionType='git', status='affected')])
        plain = dict(vendor='Linux', product='Linux', versions=[dict(version='6.1', status='affected')])
        self.assertEqual(len(sources.affected([git, plain])), 1)
        self.assertEqual(len(sources.affected([git])), 1)


class MatchTest(unittest.TestCase):
    DATA = json.dumps(dict(default='unaffected', ranges=[['1.0', '2.0', '', 'affected']], complete=True))

    def match(self, vendor, product, version, other, name):
        found = analysis.match_product(dict(vendor=vendor, product=product, version=version), other, name, self.DATA)
        return found and found[0]

    def test_products(self):
        self.assertEqual(self.match('Fortinet', 'FortiOS', '1.5', 'Fortinet', 'FortiOS'), 'bestaetigt')
        self.assertIsNone(self.match('Microsoft', '365', '', 'Microsoft', 'Microsoft Dynamics 365'))
        self.assertEqual(self.match('Microsoft', '365', '', 'Microsoft', 'Microsoft 365 Apps for Enterprise'), 'moeglich')
        self.assertEqual(self.match('Microsoft', 'Windows Server', '1.5', 'Microsoft', 'Windows Server 2022'), 'bestaetigt')
        self.assertIsNone(self.match('Microsoft', 'Windows Server', '1.5', 'Microsoft', 'Windows 11'))
        self.assertIsNone(self.match('Cisco', 'ASA', '1.5', 'Other', 'ASA'))
        self.assertEqual(self.match('Cisco', 'ASA', '1.5', 'Cisco', 'Cisco Adaptive Security Appliance (ASA) Software'), 'bestaetigt')
        self.assertEqual(self.match('VMware', '', '', 'Broadcom', 'ESXi'), 'moeglich')

    def test_similar_product_is_only_possible(self):
        self.assertEqual(self.match('Fortinet', 'FortiClient', '1.5', 'Fortinet', 'FortiClient EMS Cloud'), 'moeglich')

    def test_text(self):
        watch = dict(vendor='Fortinet', product='FortiOS', version='')
        self.assertTrue(analysis.match_text(watch, 'Hackers exploit FortiOS flaw'))
        self.assertFalse(analysis.match_text(dict(vendor='Cisco', product='ASA', version=''), 'NASA and ASA report'))


class SourceTest(unittest.TestCase):
    def test_text_and_links(self):
        self.assertEqual(sources.text('<p>a &amp;lt;b&gt;</p><script>x</script>'), 'a')
        self.assertEqual(sources.text('CVSS < 9 und > 3'), 'CVSS < 9 und > 3')
        for url in ('http://example.org', 'javascript:alert(1)', 'https://abc.onion/x', 'https://[bad', None):
            self.assertEqual(sources.https(url), '')

    def test_dates(self):
        for value in ('Mon, 21 Dec 2026 16:48:57 CET', '2026-12-21 15:48:57.0', '2026-12-21T15:48:57.123456+00:00', '2026-12-21T15:48:57Z',
                      '2026-12-21T15:48:57.1234567'):
            self.assertEqual(sources.iso(value), '2026-12-21T15:48:57Z')

    def test_hostile_input(self):
        for url in ('https://abc.onion./x', 'https://abcdef.onion.ws/x', 'https://example.com:99999/x', 'https://exa<b>.com/'):
            self.assertEqual(sources.https(url), '', url)
        self.assertEqual(sources.domain('abc.onion.ly'), '')
        with self.assertRaises(ValueError):
            sources.rss(b'<!DOCTYPE r [<!ENTITY a "x">]><rss><channel><item><title>&a;</title></item></channel></rss>')
        with patch.object(sources, 'MAX_UNPACKED', 10), self.assertRaises(ValueError):
            sources.gunzip(gzip.compress(b'x' * 100))

    def test_epss(self):
        rows = ''.join('CVE-2020-{},0.0006,9e-05\n'.format(n) for n in range(10000, 11001))
        raw = gzip.compress(('#model_version:v1,score_date:2026-12-28T12:00:19Z\ncve,epss,percentile\n' + rows).encode())
        self.assertEqual(sources.epss(raw, {'CVE-2020-10000'}), ('2026-12-28', 'v1', [('CVE-2020-10000', .0006, .00009)]))
        with self.assertRaises(ValueError):
            sources.epss(gzip.compress(b'#model_version:v1,score_date:2026-12-28T12\ncve,epss,percentile\nCVE-2020-1,1,1\n'), set())

    def test_leak_links_are_never_kept(self):
        live = json.dumps([dict(victim='Firma', group='x', discovered='2026-12-28T12:00:00+00:00', country='DE', activity='Healthcare', domain='',
                                url='https://www.ransomware.live/id/1', claim_url='http://geheim.onion/x', screenshot='https://images.example/x',
                                press=dict(source='http://geheim.onion'))])
        look = json.dumps([dict(post_title='Firma', group_name='x', discovered='2026-12-28 12:00:00', link='http://geheim.onion/x',
                                magnet='magnet:?xt=1', description='Website: https://www.firma.de/x')])
        rows = sources.ransomware_live(live) + sources.ransomlook(look)
        self.assertNotRegex(json.dumps(rows), r'onion|magnet|images')
        self.assertEqual((rows[0]['country'], rows[0]['sector'], rows[1]['domain']), ('DEU', 'Gesundheitswesen', 'firma.de'))

    def test_bsi_unpatched(self):
        raw = """<rss><channel><item><title>[NEU] [UNGEPATCHT] [kritisch] Cacti: Schwachstelle</title><category>kritisch</category>
            <link>https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-5550</link><description>Text</description>
            <pubDate>Mon, 28 Dec 2026 12:25:47 GMT</pubDate></item></channel></rss>"""
        entry = sources.bsi(raw)[0]
        self.assertEqual((entry['title'], entry['severity'], entry['unpatched']), ('Cacti: Schwachstelle', 'kritisch', True))
        self.assertTrue(sources.bsi_csaf_url(entry['id']).endswith('/2026/wid-sec-w-2026-5550.json'))

    def test_no_fix_is_not_an_update(self):
        record = lambda value: sources.cna_details('CVE-2026-1000', dict(solutions=[dict(lang='en', value=value)]))[1]
        self.assertEqual(record('Upgrade to 2.0')[0][0], 'update')
        self.assertEqual(record('There is no fix available.')[0][0], 'note')
        self.assertEqual(record('N/A'), [])

    def test_msrc(self):
        note = [dict(Type=8, Value='Microsoft')]
        doc = dict(ProductTree=dict(FullProductName=[dict(ProductID='1', Value='Windows Server 2022')]), Vulnerability=[
            dict(CVE='CVE-2026-1000', Title=dict(Value='Titel'), Notes=note, RevisionHistory=[dict(Date='2026-12-08')],
                 Threats=[dict(Type=1, Description=dict(Value='Publicly Disclosed:No;Exploited:Yes'))],
                 Remediations=[dict(Type=2, Description=dict(Value='500'), URL='', ProductID=['1'], FixedBuild='10.0.1')]),
            dict(CVE='CVE-2026-1001', Notes=[dict(Type=8, Value='Linux')])])
        found, = sources.msrc(json.dumps(doc))
        self.assertEqual(found['actions'][0][1], 'KB500: Windows Server 2022 (Build 10.0.1)')
        self.assertEqual(found['flags'][0][0], 'zeroday')


class CompareTest(Base):
    def states(self, source='modified'):
        return dict(self.sql("SELECT id,state FROM seen WHERE source=?", source))

    def test_new_and_changed(self):
        self.nvd(dict(id='CVE-2025-1000'))
        self.assertEqual(self.states(), {'CVE-2025-1000': ''}, 'Der erste Abruf legt nur den Vergleichsstand an')
        self.nvd(dict(id='CVE-2025-1000', metrics=self.score(9.8), lastModified='2025-01-11'), dict(id='CVE-2025-1001'))
        self.assertEqual(self.states(), {'CVE-2025-1000': 'changed', 'CVE-2025-1001': 'new'})
        self.assertEqual(app.query({'state': 'new'})['total'], 1)
        self.assertEqual(app.query({'state': 'changed'})['rows'][0]['state'], 'changed')
        self.nvd(dict(id='CVE-2025-1000', metrics=self.score(9.8), lastModified='2025-01-12'))
        self.assertEqual(self.states(), {'CVE-2025-1000': 'changed', 'CVE-2025-1001': 'new'}, 'Ein weiterer Abruf ändert nichts')
        self.nvd(dict(id='CVE-2025-1001', metrics=self.score(5), lastModified='2025-01-12'))
        self.assertEqual(self.states()['CVE-2025-1001'], 'new', 'Neu bleibt neu')
        app.prune()
        self.assertEqual(self.states()['CVE-2025-1001'], 'new')
        self.sql("UPDATE seen SET since=?", app.now(-app.NEW_FOR - 1))
        app.prune()
        self.nvd(dict(id='CVE-2025-1000', metrics=self.score(9.8), lastModified='2025-01-13'))
        self.assertEqual(set(self.states().values()), {''}, 'Ein neues Datum ohne inhaltliche Änderung zählt nicht')
        self.nvd(dict(id='CVE-2025-1000', metrics=self.score(5), lastModified='2025-01-14'))
        app.prune()
        self.assertEqual(self.states()['CVE-2025-1000'], 'changed', 'Die Frist beginnt neu')
        self.sql("UPDATE seen SET state='new',since=?", app.now(-app.NEW_FOR - 1))
        self.nvd(dict(id='CVE-2025-1000', metrics=self.score(6), lastModified='2025-01-15'))
        self.assertEqual(self.states()['CVE-2025-1000'], 'changed', 'Ein abgelaufenes Neu verdeckt keine Änderung')

    def test_old_database_is_upgraded(self):
        self.nvd(dict(id='CVE-2025-1000'))
        self.nvd(dict(id='CVE-2025-1001'))
        self.sql('ALTER TABLE seen DROP COLUMN since') if app.sqlite3.sqlite_version_info >= (3, 35) else self.skipTest('SQLite zu alt')
        app.init()
        app.init()
        app.prune()
        self.assertEqual(self.states()['CVE-2025-1001'], 'new')

    def test_schedule(self):
        self.assertIsNone(app.next_sync())
        app.status['interval'] = 15
        self.assertIsNone(app.next_sync())
        with app.database() as db:
            app.set_meta(db, 'sync_started', '2025-01-01T10:50:00Z')
        self.assertEqual(app.next_sync(), '2025-01-01T11:05:00Z')
        for value, expected in (('', 15), ('0', 0), ('30', 30)):
            with patch.dict(app.os.environ, LAGEBILD_INTERVAL=value):
                self.assertEqual(app.interval(), expected)
        for value in ('5', '-1', 'x'):
            with patch.dict(app.os.environ, LAGEBILD_INTERVAL=value), self.assertRaises(SystemExit):
                app.interval()

    def test_automatic_sync_keeps_the_pace(self):
        calls = []
        with patch.object(app, 'SOURCES', ['FIRST EPSS', 'Cisco']), patch.dict(app.HANDLERS, {'FIRST EPSS': lambda: calls.append('epss'), 'Cisco': lambda: calls.append('cisco')}):
            with app.database() as db:
                app.track(db, 'FIRST EPSS', {})
                app.track(db, 'Cisco', {})
                db.execute("UPDATE fetches SET ok=? WHERE source='Cisco'", (app.now(-59),))
            for auto in (True, False):
                self.assertTrue(app.start_sync(auto))
                with app.lock:
                    pass
        self.assertEqual(calls, ['cisco', 'epss', 'cisco'], 'Von Hand werden alle Quellen abgefragt')

    def test_skipped_sources_keep_their_error(self):
        app.status.update(errors={'Cisco': 'HTTP 503', 'Datenbank': 'alt'}, notes={'Cisco': 'offen'})
        with app.database() as db:
            app.track(db, 'Cisco', {})
        for auto, expected in ((True, {'Cisco': 'HTTP 503'}), (False, {})):
            with patch.object(app, 'SOURCES', ['Cisco']), patch.dict(app.HANDLERS, {'Cisco': lambda: None}):
                self.assertTrue(app.start_sync(auto))
                with app.lock:
                    self.assertEqual(app.status['errors'], expected)

    def test_failed_fetch_keeps_state(self):
        self.nvd(dict(id='CVE-2025-1000'))
        self.nvd(dict(id='CVE-2025-1001'))
        before = self.sql('SELECT * FROM seen'), self.sql('SELECT * FROM fetches'), self.sql('SELECT * FROM n')
        broken = gzip.compress(json.dumps(dict(vulnerabilities=[dict(cve=dict(id='CVE-2025-1002'))], totalResults=1, timestamp='x')).encode())
        with self.assertRaises(KeyError):
            app.ingest('modified', broken)
        with patch.object(app, 'track', side_effect=RuntimeError('Abbruch')), self.assertRaises(RuntimeError):
            self.nvd(dict(id='CVE-2025-1003'))
        self.assertEqual(before, (self.sql('SELECT * FROM seen'), self.sql('SELECT * FROM fetches'), self.sql('SELECT * FROM n')))

    def test_same_cve_from_second_source_is_not_new(self):
        with app.database() as db:
            app.track(db, 'CVE List', {})
        self.nvd(dict(id='CVE-2025-1000'))
        self.assertIn('CVE-2025-1000', self.states())
        with app.database() as db:
            app.track(db, 'CVE List', {'CVE-2025-1000': 'x', 'CVE-2025-1001': 'x'}, app.tracked_ids(db)[0])
        self.assertEqual(self.states('CVE List'), {'CVE-2025-1000': '', 'CVE-2025-1001': 'new'})

    def test_sync_records_error(self):
        with patch.object(app, 'SOURCES', ['CISA']), patch.object(app, 'fetch', side_effect=app.FetchError('HTTP 503', 503)):
            self.assertTrue(app.start_sync())
            with app.lock:
                pass
        self.assertEqual(self.sql("SELECT ok,error FROM fetches WHERE source='CISA'"), [(None, 'HTTP 503')])

    def test_provider_limit(self):
        with app.database() as db:
            app.track(db, 'ransomware.live', {})
        self.assertTrue(app.cooling('ransomware.live'))
        self.assertFalse(app.cooling('CISA'))

    def test_day_archives(self):
        def archive(*records):
            out = io.BytesIO()
            with zipfile.ZipFile(out, 'w') as z:
                for key, title in records:
                    z.writestr('deltaCves/' + key + '.json', json.dumps(dict(
                        cveMetadata=dict(cveId=key, state='PUBLISHED', datePublished='2025-01-10T00:00:00Z', dateUpdated='2025-01-10T00:00:00Z'),
                        containers=dict(cna=dict(title=title, descriptions=[dict(lang='en', value='x')])))))
            return out.getvalue()
        calls = []

        def fetch(url, *_):
            calls.append(url)
            if url == app.RELEASE:
                return json.dumps(dict(published_at='2025-01-30T10:00:00Z', assets=[dict(
                    name='2025-01-30_delta_CVEs_at_1000Z.zip', browser_download_url='https://github.com/CVEProject/cvelistV5/releases/download/x.zip')]))
            if 'at_end_of_day' not in url:
                return archive(('CVE-2025-1000', 'Neu'))
            if '2025-01-29' in url:
                raise app.FetchError('HTTP 404', 404)
            return archive(('CVE-2025-1000', 'Alt'), ('CVE-2025-1001', 'Zwei'))
        with patch.object(app, 'fetch', fetch):
            app.delta()
            self.assertEqual(len(calls), 31)
            self.assertEqual(dict(self.sql('SELECT * FROM names')), {'CVE-2025-1000': 'Neu', 'CVE-2025-1001': 'Zwei'})
            self.assertEqual(self.sql("SELECT value FROM meta WHERE key='cvelist_day'"), [('2025-01-28',)])
            calls.clear()
            app.delta()
            self.assertEqual(len(calls), 3, 'Nur der fehlende Tag wird nachgeholt')

    def test_missing_archive_does_not_block(self):
        empty = io.BytesIO()
        zipfile.ZipFile(empty, 'w').close()

        def fetch(url, *_):
            if url == app.RELEASE:
                return json.dumps(dict(published_at='x', assets=[dict(name='a_delta_CVEs_b', browser_download_url='https://github.com/CVEProject/cvelistV5/releases/download/x.zip')]))
            if '2025-01-15' in url:
                raise app.FetchError('HTTP 404', 404)
            return empty.getvalue()
        with patch.object(app, 'fetch', fetch):
            app.delta()
        self.assertEqual(self.sql("SELECT value FROM meta WHERE key='cvelist_day'"), [('2025-01-29',)])
        self.assertIn('15', app.status['notes']['CVE List'])

    def test_old_cves_are_not_stored(self):
        kev = lambda key, day: dict(cveID=key, dateAdded=day, vendorProject='A', product='B', vulnerabilityName='T', shortDescription='S', requiredAction='R',
                                    knownRansomwareCampaignUse='Unknown')
        app.ingest('CISA', json.dumps(dict(vulnerabilities=[kev('CVE-2020-1000', '2020-01-01'), kev('CVE-2021-1000', '2025-01-20')], dateReleased='x', count=2)))
        self.nvd(dict(id='CVE-2020-1000', published='2020-01-01'), dict(id='CVE-2021-1000', published='2021-01-01'), dict(id='CVE-2019-1', published='2019-01-01'))
        self.assertEqual(self.sql('SELECT id FROM n'), [('CVE-2021-1000',)])

    def test_publication_date_is_stable(self):
        self.nvd(dict(id='CVE-2025-1000', published='2025-01-10'))
        self.nvd(dict(id='CVE-2025-1000', published='2024-12-01', lastModified='2025-01-12', metrics=self.score(7)))
        self.assertEqual(self.sql('SELECT pub,score FROM n'), [('2025-01-10', 7.0)])

    def test_advisory_details_survive(self):
        fix = [('CVE-2025-1000', 'update', 'Upgrade', '')]
        app.store_advisories('Fortinet', [self.advisory('FG-1', actions=fix, exploited=True)])
        app.prune()
        self.assertEqual(len(self.sql('SELECT * FROM actions')), 1, 'Die CVE trifft vielleicht erst später ein')
        app.store_advisories('Fortinet', [self.advisory('FG-1', keep=True), self.advisory('FG-2')])
        self.assertEqual(self.sql('SELECT text,ref FROM actions'), [('Upgrade', 'FG-1')], 'Ein zweiter Hinweis löscht nichts')
        app.store_advisories('Fortinet', [self.advisory('FG-1', '2025-01-21', ids=(), detail=0)])
        self.assertEqual(len(self.sql("SELECT * FROM links WHERE ref='FG-1'")), 1, 'Gescheitertes Laden löscht nichts')
        app.store_advisories('Fortinet', [], ['FG-1'])
        self.assertEqual((self.sql('SELECT * FROM actions'), self.sql('SELECT * FROM flags'), self.sql('SELECT id FROM advisories')), ([], [], [('FG-2',)]))

    def test_microsoft_months(self):
        def entry(key):
            return dict(id=key, title='T', actions=[('update', 'KB1', 'https://x.example')], flags=[], revised='')

        def run(*months):
            with patch.object(app, 'fetch', side_effect=lambda url, *_: url), patch.object(sources, 'msrc_index', return_value=[(m, m, k) for m, k, _ in months]), \
                    patch.object(sources, 'msrc', side_effect=lambda url: [entry(c) for _, k, c in months if url.endswith(k)]):
                app.msrc()
            app.prune()
        self.nvd(dict(id='CVE-2025-1000'))
        run(('2025-01-14', '2025-Jan', 'CVE-2025-1001'), ('2024-12-30', '2024-Dec', 'CVE-2025-1000'))
        self.assertEqual({r[0] for r in self.sql('SELECT cve FROM actions')}, {'CVE-2025-1000', 'CVE-2025-1001'})
        run(('2025-01-14', '2025-Jan', 'CVE-2025-1001'))
        self.assertEqual({r[0] for r in self.sql('SELECT cve FROM actions')}, {'CVE-2025-1000', 'CVE-2025-1001'}, 'Sichtbare CVEs behalten ihr Update')

    def test_ransomware_reads_previous_month(self):
        urls = []

        def fetch(url, *_):
            urls.append(url[-7:])
            return json.dumps([dict(victim='A', group='g', discovered='2025-01-02T00:00:00Z', url='https://www.ransomware.live/id/1')])
        with patch.object(app, 'fetch', fetch), patch.object(app.time, 'sleep'):
            app.ransomware_live()
        self.assertEqual(urls, ['2024/12', '2025/01'])

    def test_reading_never_blocks_writing(self):
        self.nvd(dict(id='CVE-2025-1000'))
        done, errors = threading.Event(), []

        def read():
            while not done.is_set():
                try:
                    app.overview({})
                    app.query({'filter': 'news', 'layer': 'incident'})
                except Exception as exc:
                    errors.append(exc)
        thread = threading.Thread(target=read)
        thread.start()
        start = dt.datetime.now()
        for i in range(40):
            app.store_advisories('Fortinet', [self.advisory('FG-' + str(i))])
            app.changed()
        done.set()
        thread.join()
        self.assertEqual(errors, [])
        self.assertLess((dt.datetime.now() - start).total_seconds(), 10)

    def test_cve_list_values_survive_next_feed(self):
        self.nvd(dict(id='CVE-2025-1000'))
        with app.database() as db:
            db.execute('UPDATE n SET score=9.8')
            db.execute("INSERT INTO rejected VALUES('CVE-2025-1001','2025-01-20')")
        self.nvd(dict(id='CVE-2025-1000'), dict(id='CVE-2025-1001'))
        self.assertEqual(self.sql('SELECT id,score FROM n'), [('CVE-2025-1000', 9.8)])

    def test_late_discoveries_stay(self):
        claim = lambda key, period: dict(id=key, source='ransomware.live', victim=key, domain='', grp='g', sector='', country='', discovered='2025-01-10T00:00:00Z',
                                         url='', press='', period=period)
        app.store_claims('ransomware.live', [claim('alt', '2024-10'), claim('weg', '2024-12')], ['2024-10', '2024-11', '2024-12'])
        app.store_claims('ransomware.live', [claim('neu', '2025-01')], ['2024-11', '2024-12', '2025-01'])
        self.assertEqual({r[0] for r in self.sql('SELECT id FROM claims')}, {'alt', 'neu'})

    def test_removed_entries_are_not_new(self):
        self.nvd(dict(id='CVE-2025-1000'))
        self.nvd(dict(id='CVE-2025-1001', published='2025-01-02'))
        with patch.object(app, 'window', lambda: ('2025-01-05', '2025-02-03')):
            app.prune()
            self.assertEqual(app.overview({})['changes']['total'], 0)

    def test_backfill_pages(self):
        page = lambda key: json.dumps(dict(totalResults=2, vulnerabilities=[dict(cve=dict(
            id=key, published='2025-01-10', lastModified='2025-01-10', descriptions=[], vulnStatus='Received'))])).encode()
        with patch.object(app, 'fetch', side_effect=[page('CVE-2025-1000'), page('CVE-2025-1001')]), patch.object(app.time, 'sleep'):
            self.assertEqual([r[0][0] for r in app.backfill()], ['CVE-2025-1000', 'CVE-2025-1001'])


class WatchTest(Base):
    def setUp(self):
        super().setUp()
        self.nvd(dict(id='CVE-2025-1000', metrics=self.score(9.8), affected=self.product('Fortinet', 'FortiOS', span('7.4.0', '7.4.5')),
                      references=[dict(url='https://fortinet.example/fix', tags=['Patch'])]),
                 dict(id='CVE-2025-1001', metrics=self.score(9.1), affected=self.product('Fortinet', 'FortiOS', span('6.0', '6.4'))),
                 dict(id='CVE-2025-1002', metrics=self.score(5), affected=self.product('Andere', 'Software', span('1', '2'))))

    def ids(self, **params):
        return {r['id'] for r in app.query(params)['rows']}

    def test_metrics_and_filters(self):
        app.watch_add(dict(vendor='Fortinet', product='FortiOS', version='7.4.3'))
        metrics = app.overview({})['metrics']
        self.assertEqual(metrics['critical'], dict(total=1, confirmed=1, no_version=0))
        self.assertEqual(metrics['updates']['total'], 1)
        self.assertEqual(self.ids(watch='confirmed'), {'CVE-2025-1000'})
        self.assertEqual(self.ids(watch='excluded'), {'CVE-2025-1001'})
        app.watch_add(dict(vendor='Fortinet', product='FortiOS', version=''))
        self.assertEqual(self.ids(watch='confirmed'), {'CVE-2025-1000'}, 'Der bestätigte Befund geht vor')
        self.assertEqual(self.ids(watch='possible'), {'CVE-2025-1001'})
        self.assertEqual(app.overview({})['metrics']['critical'], dict(total=2, confirmed=1, no_version=1))
        for w in app.overview({})['watch']:
            app.watch_delete(dict(id=w['id']))
        self.assertEqual(self.ids(watch='all'), set())

    def test_detail(self):
        app.watch_add(dict(vendor='Fortinet', product='FortiOS', version='7.4.3'))
        r = app.cve(dict(id='cve-2025-1000'))
        self.assertEqual(r['matches'][0]['status'], 'bestaetigt')
        self.assertEqual(r['versions'][0]['ranges'], 'ab 7.4.0 vor 7.4.5')
        self.assertEqual(r['actions'][0]['url'], 'https://fortinet.example/fix')

    def test_input(self):
        for bad in (dict(vendor=''), dict(vendor='!!'), dict(vendor='a' * 81), dict(vendor=1), dict(vendor='a\x00'), dict(vendor='A', version='1')):
            with self.assertRaises(ValueError, msg=str(bad)):
                app.watch_add(bad)
        app.watch_add(dict(vendor='Cisco', product='', version=''))
        with self.assertRaises(ValueError):
            app.watch_add(dict(vendor='cisco', product='', version=''))

    def test_briefing_has_sources(self):
        with app.database() as db:
            db.execute("INSERT INTO k VALUES('CVE-2025-1000','2025-01-29','Fortinet FortiOS','Titel','Text','Update',1)")
        app.watch_add(dict(vendor='Fortinet', product='FortiOS', version='7.4.3'))
        b = app.overview({})['briefing']
        self.assertEqual(b['updates'][0]['id'], 'CVE-2025-1000')
        self.assertIn('Version 7.4.3', b['updates'][0]['finding'])
        for u in b['updates'] + b['observe']:
            self.assertRegex(u['url'], '^https://')

    def test_epss_filters(self):
        with app.database() as db:
            db.execute("INSERT INTO epss VALUES('CVE-2025-1001',.6,.99,.2,'2025-01-30')")
        self.assertEqual(self.ids(epss='50'), {'CVE-2025-1001'})
        self.assertEqual(self.ids(epss='none'), {'CVE-2025-1000', 'CVE-2025-1002'})
        self.assertEqual(app.query({'sort': 'epss'})['rows'][0]['epss_day'], '2025-01-30')
        self.assertEqual(self.ids(patch='update'), {'CVE-2025-1000'})

    def test_search_finds_vendor_and_title(self):
        with app.database() as db:
            db.execute("INSERT INTO names VALUES('CVE-2025-1002','Besonderer Titel')")
        self.assertEqual(self.ids(q='Fortinet FortiOS'), {'CVE-2025-1000', 'CVE-2025-1001'})
        self.assertEqual(self.ids(q='Besonderer'), {'CVE-2025-1002'})
        self.assertEqual(self.ids(vendor='Fortinet Inc.'), {'CVE-2025-1000', 'CVE-2025-1001'})

    def test_cards_match_their_lists(self):
        with app.database() as db:
            db.executemany("INSERT INTO reports VALUES(?,'2025-01-20','https://x.example','News','Angriff')", [('Fortinet hacked',), ('Other hacked',)])
        app.watch_add(dict(vendor='Fortinet', product='', version=''))
        filters = dict(watch='all', score='9')
        self.assertEqual(app.query(filters)['counts'][4], app.query(dict(filters, filter='news'))['total'])
        self.assertEqual(app.query(dict(filters, filter='news'))['counts'][0], app.query(filters)['total'])

    def test_parallel_changes_leave_no_ghosts(self):
        for name in ('Fortinet', 'Andere'):
            app.watch_add(dict(vendor=name, product='', version=''))
        threads = [threading.Thread(target=app.watch_delete, args=(dict(id=i),)) for i in (1, 2)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(self.sql('SELECT * FROM matches'), [])

    def test_new_day_without_sync(self):
        app.evaluate()
        with patch.object(app, 'window', lambda: ('2025-01-15', '2025-02-13')):
            app.evaluate_new_day()
            self.assertEqual(self.sql('SELECT count(*) FROM n'), [(0,)])

    def test_recommendation_uses_known_fix(self):
        rows = {'CVE-2025-1000': 'Herstellerupdate prüfen und einspielen', 'CVE-2025-1001': 'Auf eine nicht betroffene Version aktualisieren'}
        with app.database() as db:
            db.row_factory = app.sqlite3.Row
            for key, advice in rows.items():
                self.assertEqual(analysis.recommend(app.cve_rows(db, 'c.id=?', (key,))[0])[0], advice)

    def test_time_slider(self):
        self.assertEqual(app.query({'to': '2025-01-09'})['total'], 0)
        self.assertEqual(app.query({'to': '2099-01-01'})['total'], 3)
        with self.assertRaises(ValueError):
            app.query({'to': 'morgen'})


class DayTest(Base):
    def test_single_day(self):
        self.nvd(*(dict(id='CVE-2025-100'+str(i), published='2025-01-'+d) for i, d in enumerate(('10', '29', '30', '30'))))
        app.store_advisories('Fortinet', [self.advisory('FG-1', '2025-01-29')])
        for day, date, total in (('heute', '2025-01-30', 2), ('gestern', '2025-01-29', 1), ('2025-01-10', '2025-01-10', 1), ('2025-01-11', '2025-01-11', 0)):
            data = app.query({'day': day, 'to': '2025-01-02', 'days': '7'})
            self.assertEqual((data['total'], data['day'], data['start'], data['end']), (total, date, '2025-01-01', '2025-01-30'))
            self.assertEqual(sum(data['daily'].values()), 4, 'Der Verlauf zeigt weiterhin alle Tage')
        self.assertEqual(app.query({'filter': 'advisory', 'day': 'gestern'})['total'], 1)
        self.assertEqual(app.query({'filter': 'advisory', 'day': 'heute'})['daily'], {'2025-01-29': 1})
        self.assertIsNone(app.query({})['day'])
        for day in ('2024-12-31', '2025-01-31', 'morgen'):
            with self.assertRaises(ValueError):
                app.query({'day': day})

    def test_single_day_for_reports_and_ransomware(self):
        with app.database() as db:
            db.executemany('INSERT INTO reports VALUES(?,?,?,?,?)', [(t, d, 'https://x.example', 'News', 'Angriff') for t, d in (('Alpha cyberattack', '2025-01-29'), ('Beta cyberattack', '2025-01-30'))])
        app.store_claims('RansomLook', [dict(id=v, source='RansomLook', victim=v, domain='', grp='g', sector='', country='', discovered=d + 'T00:00:00Z', url='https://www.ransomlook.io/', press='', period='')
                                        for v, d in (('Firma Eins', '2025-01-20'), ('Laden Zwei', '2025-01-29'))])
        app.changed()
        news = app.query({'filter': 'news', 'day': 'gestern'})
        self.assertEqual((news['total'], news['rows'][0]['title'], dict(news['daily'])), (1, 'Alpha cyberattack', {'2025-01-29': 1, '2025-01-30': 1}))
        self.assertEqual(sum(news['topics'].values()), 1)
        found = app.ransomware({'day': 'gestern'})
        self.assertEqual((found['total'], found['rows'][0]['victim'], sum(found['daily'].values()), found['day']), (1, 'Laden Zwei', 2, '2025-01-29'))

    def test_drill_down_keeps_other_countries(self):
        app.store_claims('RansomLook', [dict(id=v, source='RansomLook', victim=v, domain='', grp=g, sector='', country=c, discovered=d + 'T00:00:00Z', url='https://www.ransomlook.io/', press='', period='')
                                        for v, g, c, d in (('Firma Eins', 'g', 'DEU', '2025-01-20'), ('Laden Zwei', 'g', 'FRA', '2025-01-29'), ('Werk Drei', 'h', 'DEU', '2025-01-29'))])
        with app.database() as db:
            db.executemany('INSERT INTO reports VALUES(?,?,?,?,?)', [(t, '2025-01-29', 'https://x.example', 'News', topic) for t, topic in (('Germany cyberattack', 'Angriff'), ('France breach', 'Datenabfluss'))])
        app.changed()
        found = app.ransomware({'country': 'DEU'})
        self.assertEqual((found['total'], dict(found['around']), dict(found['locations']), sum(found['daily'].values()), sum(found['daily_reported'].values())), (2, {'DEU': 2, 'FRA': 1}, {'DEU': 2}, 2, 0))
        found = app.ransomware({'country': 'DEU', 'day': '2025-01-29', 'group': 'g'})
        self.assertEqual((found['total'], dict(found['around']), dict(found['daily'])), (0, {'FRA': 1}, {'2025-01-20': 1}))
        news = app.query({'filter': 'news', 'country': 'DEU'})
        self.assertEqual((news['total'], dict(news['around']), dict(news['locations'])), (1, {'DEU': 1, 'FRA': 1}, {'DEU': 1}))
        self.assertEqual(dict(app.query({'filter': 'news', 'country': 'DEU', 'topic': 'Datenabfluss'})['around']), {'FRA': 1})
        self.sql("INSERT INTO reports VALUES('Belgium IoT tips','2025-01-29','https://x.example','SANS ISC','Analyse')")
        app.changed()
        self.assertEqual([app.query({'filter': 'news', 'topic': t})['total'] for t in ('', '!Analyse', 'Analyse')], [3, 2, 1])


class NewSourceTest(Base):
    def feed(self, *items):
        return '<rss><channel>' + ''.join('<item><title>{}</title><link>{}</link><pubDate>{}</pubDate><description>{}</description></item>'.format(*i) for i in items) + '</channel></rss>'

    def test_cert_at(self):
        link = 'https://www.cert.at/de/warnungen/2025/1/kritische-lucke'
        raw = self.feed(('Kritische Lücke in X', link, 'Thu, 09 Jan 2025 22:01:17 GMT', '&lt;p&gt;CVE-2025-1000&lt;/p&gt;'), ('Fremd', 'https://example.org/', 'Thu, 09 Jan 2025 22:01:17 GMT', ''))
        daily = self.feed(('Tageszusammenfassung', 'https://www.cert.at/de/tagesberichte/x', 'Tue, 28 Jan 2025 18:00:00 GMT', '&lt;h3&gt;Erste &amp;amp; Zweite&lt;/h3&gt;'))
        with patch.object(app, 'fetch', side_effect=lambda url, *_: daily if 'daily' in url else raw):
            app.cert_at()
            app.cert_at()
        (key, severity, cves), = self.sql("SELECT id,severity,(SELECT group_concat(cve) FROM links WHERE ref=advisories.id) FROM advisories")
        self.assertRegex(key, r'^CERT\.at 2025-01-[0-9a-f]{6}$')
        self.assertEqual((severity, cves), ('kritisch', 'CVE-2025-1000'))
        app.save_briefing()
        self.assertTrue(any(p['source'] == 'CERT.at' and 'Erste & Zweite' in p['text'] for p in app.overview({})['briefing']['points']))

    def test_breaches(self):
        def entry(name, added, **extra):
            return dict(dict(Name=name, Title=name, Domain='x.example', BreachDate='2020-05-01', AddedDate=added, PwnCount=1234, Description='<b>Text</b>',
                             DataClasses=['Passwords'], IsVerified=True), **extra)
        catalog = [entry('Alt' + str(i), '2019-01-01T00:00:00Z') for i in range(120)]
        with patch.object(app, 'fetch', side_effect=lambda *_: json.dumps(catalog)):
            app.breaches()
            catalog += [entry('Neu', '2025-01-29T10:00:00Z', IsVerified=False), entry('../x', '2025-01-29T10:00:00Z')]
            app.breaches()
        app.prune()
        data = app.overview({})
        found, = data['breaches']
        self.assertEqual((found['id'], found['happened'], found['accounts'], found['status'], found['state'], found['summary']), ('Neu', '2020-05-01', 1234, 'nicht bestätigt', 'new', 'Text'))
        self.assertEqual([i['kind'] for i in data['changes']['items']], ['breach'])
        with patch.object(app, 'fetch', return_value='[]'), self.assertRaises(ValueError):
            app.breaches()

    def test_analyses(self):
        app.reports('SANS ISC', self.feed(('Scans for X, (Sun, Jan 26th)', 'https://isc.sans.edu/diary/1', 'Sun, 26 Jan 2025 09:00:00 GMT', ''),
                                          ('ISC Stormcast For Monday', 'https://isc.sans.edu/2', 'Sun, 26 Jan 2025 09:00:00 GMT', '')))
        app.reports('CERT-EU Analysen', *[self.feed((t, '\n https://cert.europa.eu/' + t + ' ', 'Mon, 27 Jan 2025 15:10:00 CET', '')) for t in ('Brief', 'Leitfaden')])
        self.assertEqual(self.sql('SELECT title,topic FROM reports ORDER BY title'), [('Brief', 'Analyse'), ('Leitfaden', 'Analyse'), ('Scans for X', 'Analyse')])
        self.assertEqual(self.sql("SELECT published FROM report_meta WHERE title='Brief'"), [('2025-01-27T14:10:00Z',)])

    def test_analyses_are_no_proof_of_an_incident(self):
        app.store_claims('RansomLook', [dict(id='1', source='RansomLook', victim='Oracle', domain='', grp='g', sector='', country='', discovered='2025-01-07T00:00:00Z',
                                             url='https://www.ransomlook.io/', press='', period='')])
        app.reports('SANS ISC', self.feed(('Scanning for Oracle WebLogic&amp;#x3f; (Sun, Jan 26th)', 'https://isc.sans.edu/diary/1', 'Sun, 26 Jan 2025 09:00:00 GMT', '')))
        app.changed()
        self.assertEqual([(i['status'], i['day']) for i in app.incidents()], [('behauptet', '2025-01-07')])
        self.assertEqual(self.sql('SELECT title FROM reports'), [('Scanning for Oracle WebLogic?',)])


class AiTest(Base):
    GOOD = dict(url='https://ai.example/v1', model='m', key='geheim-123', enabled=True, watch=False)

    def test_settings(self):
        saved = ki.update(ki.DEFAULTS, self.GOOD)
        self.assertEqual(ki.update(saved, dict(self.GOOD, key='', url='https://ai.example/v2'))['key'], 'geheim-123')
        self.assertEqual(ki.update(saved, dict(forget=True)), dict(saved, key=''), 'Löschen speichert nichts anderes mit')
        for change in (dict(url='https://andere.example/v1', key=''), dict(url='https://ai.example:8443/v1', key=''), dict(url='http://ai.example/v1'), dict(url='file:///etc/passwd'),
                       dict(url='https://user:pw@ai.example/v1'), dict(url='https://ai.example/v1?x=1'), dict(url='https://ai.example/\nheader = "x"'), dict(url='http://169.254.169.254/v1'),
                       dict(url=''), dict(model=''), dict(key='a b'), dict(key='a\nb'), dict(enabled='ja'), dict(url=5)):
            with self.subTest(change), self.assertRaises(ValueError):
                ki.update(saved, dict(self.GOOD, **change))
        for url in ('http://localhost:11434/v1', 'http://host.docker.internal:1234/v1', 'http://192.168.1.5/v1', 'http://ollama:11434/v1', 'http://[::1]:80/v1'):
            self.assertEqual(ki.check_url(url + '/'), url)

    def test_file(self):
        folder = app.DB.parent
        self.assertEqual(ki.load(folder), ki.DEFAULTS)
        ki.save(folder, ki.update(ki.DEFAULTS, self.GOOD))
        self.assertEqual((folder / ki.FILE).stat().st_mode & 0o777, 0o600)
        self.assertEqual(ki.load(folder)['key'], 'geheim-123')
        (folder / ki.FILE).write_text('{"enabled": 1, "url"')
        self.assertEqual(ki.load(folder), ki.DEFAULTS)

    def test_answer(self):
        self.assertEqual(ki.answer(b'{"choices":[{"message":{"content":[{"type":"text","text":"Hallo"}]}}]}', 200), 'Hallo')
        for raw, code, message in ((b'', 302, 'leitet weiter'), (b'<html>', 200, 'Format'), (b'[]', 200, 'Format'), (b'{"choices":[]}', 200, 'Format'), (b'x', 500, 'HTTP 500'),
                                   (b'{"error":{"message":"geheim-123 kaputt"}}', 400, '… kaputt'), (b'{"error":"voll"}', 200, 'voll'),
                                   (json.dumps(dict(error='x' * 195 + 'geheim-123')).encode(), 400, 'x…'),
                                   (b'{"choices":[{"finish_reason":"length","message":{"content":"halb"}}]}', 200, 'abgeschnitten')):
            with self.subTest(raw), self.assertRaisesRegex(ki.AiError, message) as caught:
                ki.answer(raw, code, 'geheim-123')
            self.assertNotIn('geheim', str(caught.exception))

    def test_only_endpoint_errors_stop_everything(self):
        empty = lambda reason: json.dumps(dict(choices=[dict(finish_reason=reason, message=dict(content=None))])).encode()
        for raw, code in ((b'{"error":{"message":"context length"}}', 400), (b'', 413), (empty('length'), 200), (empty('content_filter'), 200), (empty('stop'), 200)):
            with self.subTest(raw), self.assertRaises(ki.AnswerError):
                ki.answer(raw, code)
        for code in (401, 403, 404, 429, 500, 503):
            with self.assertRaises(ki.AiError) as caught:
                ki.answer(b'', code)
            self.assertNotIsInstance(caught.exception, ki.AnswerError)

    def test_clean(self):
        self.assertEqual(ki.clean('<think>CVE-1999-0001</think>\n# **Lage**\n\n- [Text](https://x.example) zu `cve-2025-1000`\u202e.', 'CVE-2025-1000'), 'Lage\nText zu cve-2025-1000 .')
        for value in ('', '<think>nur gedacht</think>', '<think>halb', 'Siehe CVE-2025-9999.', 'Siehe CVE\u20112025\u20119999.', 'CVE\u20112099\u2011**1234**', '__CVE\u20112099\u20111234__'):
            with self.assertRaises(ki.AiError):
                ki.clean(value, 'CVE-2025-1000')
        self.assertLessEqual(len(ki.clean('Ein Satz. ' * 500, '')), ki.MAX_TEXT)
        start = dt.datetime.now()
        for value in ('[' * 2000000, '</think>' + '![x](' * 400000, 'CVE-' * 500000, 'x' + '**' * 1000000):
            ki.clean(value, '')
        with self.assertRaises(ki.AiError):
            ki.answer(json.dumps(dict(error='<style ' * 280000)).encode(), 500)
        self.assertLess((dt.datetime.now() - start).total_seconds(), 3, 'Lange Antworten dürfen den Server nicht anhalten')

    def test_one_bad_answer_does_not_stop_the_others(self):
        settings = ki.update(ki.DEFAULTS, self.GOOD)
        ki.save(app.DB.parent, settings)
        with patch.object(ki, 'ask', side_effect=['CVE-1999-9999', 'Text.', ki.AnswerError('HTTP 400'), 'Text.']):
            app.summarize(settings, False)
        state = app.ai_state()
        self.assertEqual((sorted(state['texts']), sorted(state['errors']), state['error']), (['auswertung', 'meldungen'], ['ransomware', 'uebersicht'], ''))
        with patch.object(ki, 'ask', side_effect=ki.AiError('HTTP 500')) as ask, self.assertRaises(ki.AiError):
            app.summarize(settings, True)
        self.assertEqual(ask.call_count, 1, 'Ist der Endpunkt gestört, wird nicht weiter gefragt')

    def test_request_hides_key(self):
        class Process:
            returncode = 0
            stdin, stdout = io.BytesIO(), io.BytesIO(b'{"choices":[{"message":{"content":"ok"}}]}\n200')
            __enter__ = lambda self: self
            __exit__ = lambda *_: None
        Process.stdin.close = lambda: None
        with patch.object(ki.subprocess, 'Popen', return_value=Process()) as start:
            self.assertEqual(ki.ask(dict(self.GOOD, model='a"b\\'), 'Zeile\n"Zitat" ß'), 'ok')
        self.assertNotIn('geheim', str(start.call_args))
        self.assertNotIn('-L', start.call_args[0][0])
        self.assertNotIn('--noproxy', start.call_args[0][0])
        sent = Process.stdin.getvalue().decode()
        self.assertEqual(len(sent.splitlines()), 4, 'Eingaben dürfen keine eigenen curl-Optionen erzeugen')
        body = json.loads(json.loads(sent.splitlines()[2].split(' = ', 1)[1]))
        self.assertEqual((body['model'], body['messages'][1]['content']), ('a"b\\', 'Zeile\n"Zitat" ß'))

    def test_watchlist_stays_here(self):
        self.nvd(dict(id='CVE-2025-1000', metrics=self.score(9.8)))
        app.watch_add(dict(vendor='Geheimfirma', product='Spezialprodukt', version='7.7.7'))
        self.assertNotRegex(json.dumps(app.ai_facts(False)), 'Geheimfirma|Spezialprodukt|7\\.7\\.7|Watchlist|bedrohungsstufe')
        self.assertIn('Spezialprodukt', json.dumps(app.ai_facts(True)['watchlist']))
        app.store_claims('RansomLook', [dict(id='1', source='RansomLook', victim='Angebliches Opfer', domain='', grp='g', sector='', country='', discovered='2025-01-29T00:00:00Z', url='https://www.ransomlook.io/', press='', period='')])
        app.changed()
        self.assertNotIn('Angebliches', json.dumps(app.ai_facts(True), ensure_ascii=False))

    def test_only_changed_parts_are_requested(self):
        settings = ki.update(ki.DEFAULTS, self.GOOD)
        ki.save(app.DB.parent, settings)
        with patch.object(ki, 'ask', return_value='Text.') as ask:
            app.summarize(settings, False)
            self.assertEqual(ask.call_count, 4)
            app.summarize(settings, False)
            self.assertEqual(ask.call_count, 4)
            app.summarize(settings, True)
            self.assertEqual(ask.call_count, 8)
            ki.save(app.DB.parent, dict(settings, enabled=False))
            app.summarize(settings, True)
            self.assertEqual(ask.call_count, 8, 'Nach dem Abschalten geht nichts mehr hinaus')
        self.assertEqual(app.ai_state()['texts'], {})


class TenableTest(Base):
    GOOD = dict(url='https://sc.intern.example', access='a' * 32, secret='b' * 32, days=30, enabled=True)
    PIN = 'ab' * 32

    def row(self, cve, ip='10.0.0.1', name='srv1', **extra):
        return dict(dict(pluginID=str(zlib.crc32(cve.encode()) % 100000 + 1), severity=dict(id='4'), ip=ip, dnsName=name, netbiosName='', operatingSystem='Linux', port='443', pluginName='Prüfung', cve=cve,
                         cvssV3Vector='AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', cvssV3BaseScore='9.8', solution='Update', firstSeen='1700000000', lastSeen='1735000000',
                         acrScore='8.0', repository=dict(id='1', name='RZ')), **extra)

    def server(self, rows):
        """Ersetzt die Netzwerkabfrage durch einen Bestand. Der CVE-Filter sucht wie das Original unscharf."""
        def request(settings, path, body=None, timeout=0):
            if path == 'currentUser':
                return dict(organization=dict(id='2'))
            query = body['query']
            filters = {f['filterName']: f['value'] for f in query['filters']}
            chosen = [r for r in rows if any(k in r['cve'] for k in filters.get('cveID', '').split(',')) and
                      ('pluginID' not in filters or r['pluginID'] in filters['pluginID'].split(','))]
            if query['tool'] == 'sumid':
                chosen = [dict(pluginID=p, severity=dict(id='4')) for p in dict.fromkeys(r['pluginID'] for r in chosen)]
            if query['tool'] == 'sumcve':
                found = {}
                for r in rows:
                    for cve in r['cve'].split(','):
                        found.setdefault(cve, set()).add(r['ip'])
                chosen = [dict(cveID=c, severity=dict(id='4'), total=str(len(v)), hostTotal=str(len(v))) for c, v in found.items()]
            return dict(totalRecords=str(len(chosen)), results=chosen[query['startOffset']:query['endOffset']])
        return patch.object(tenable, 'request', side_effect=request)

    def connect(self, *rows, **settings):
        tenable.save(app.DB.parent, dict(tenable.DEFAULTS, **dict(self.GOOD, **settings)))
        with app.database() as db:
            db.executemany('INSERT OR REPLACE INTO catalog VALUES(?,?,?,?,?,?)', [('CVE-2021-44228', '2021-12-10', 'Apache Log4j2', 'Log4j', 'Update', 1), ('CVE-2025-1000', '2025-01-20', 'X', 'Neu', 'Update', 0)])
        with self.server(rows):
            app.scan_fetch()
        app.changed()

    def test_settings(self):
        saved = tenable.update(dict(tenable.DEFAULTS), dict(self.GOOD, pin=self.PIN))
        self.assertEqual(tenable.update(saved, dict(self.GOOD, access='', secret='', url='https://sc.intern.example/rest')), dict(saved))
        self.assertEqual(tenable.update(saved, dict(self.GOOD, url='https://neu.intern.example'))['pin'], '', 'Ein anderer Server braucht eine neue Bestätigung')
        for change in (dict(url='https://neu.intern.example', secret=''), dict(url='https://neu.intern.example', access=''), dict(url='http://sc.intern.example'), dict(url=''), dict(days=31), dict(days='30'),
                       dict(access='a; secretkey=x'), dict(secret='a\r\nx: y'), dict(pin='zz'), dict(enabled=1)):
            with self.subTest(change), self.assertRaises(ValueError):
                tenable.update(saved, dict(self.GOOD, **change))

        partial = tenable.update(dict(tenable.DEFAULTS), dict(self.GOOD, access='', enabled=False))
        with self.assertRaises(ValueError):
            tenable.update(partial, dict(self.GOOD, url='https://neu.intern.example', secret=''))

    def test_answer(self):
        good = json.dumps(dict(response=dict(x=1), error_code=0, error_msg='')).encode()
        self.assertEqual(tenable.answer(200, good), dict(x=1))
        for code, raw, message in ((302, b'', 'leitet weiter'), (200, b'<html>', 'kein Tenable'), (404, b'{}', 'kein Tenable'), (200, json.dumps(dict(error_code=5, error_msg='kaputt')).encode(), 'kaputt'),
                                   (403, json.dumps(dict(error_code=74, error_msg='x' * 190 + 'geheim-123')).encode(), 'Anfrage abgelehnt')):
            with self.subTest(code), self.assertRaisesRegex(tenable.TenableError, message) as caught:
                tenable.answer(code, raw, ('geheim-123', ''))
            self.assertNotIn('geheim', str(caught.exception))

    def test_who_is_affected(self):
        self.nvd(dict(id='CVE-2025-1000', metrics=self.score(9.8)), dict(id='CVE-2025-1001', metrics=self.score(7.5)), dict(id='CVE-2025-1002', metrics=self.score(4)))
        with app.database() as db:
            db.execute("INSERT INTO k VALUES('CVE-2025-1000','2025-01-20','X','Neu','','',0)")
        self.connect(self.row('CVE-2025-1001', '10.0.0.3', 'srv3'), self.row('CVE-2025-1000,CVE-2025-1001', '10.0.0.2', 'srv2', acrScore=''), self.row('CVE-2021-44228'), self.row('CVE-2021-442289', '10.0.0.4', 'srv4'),
                     self.row('CVE-2025-1002', '10.0.0.5', 'srv5'), self.row('CVE-2021-44228', pluginID='999', severity=dict(id='2'), cvssV3BaseScore='5.0', pluginName='Zweite Prüfung'))
        found = app.scan_systems({})
        self.assertEqual([(s['name'], s['level'], s['exploited'], s['ransom'], s['total']) for s in found['rows']], [('srv1', 3, 1, 1, 1), ('srv2', 3, 1, 0, 2), ('srv3', 1, 0, 0, 1)])
        worst = found['rows'][0]['worst']
        self.assertEqual((worst['cve'], worst['title'], worst['how'], worst['open'], worst['plugin_name'], worst['first'], worst['score']),
                         ('CVE-2021-44228', 'Log4j', 'aus dem Netz, ohne Anmeldung', True, 'Prüfung', 1700000000, 9.8))
        self.assertEqual(worst['effect'], 'Daten auslesen, Daten oder System verändern, System lahmlegen')
        for params, names in ((dict(q='SRV2'), ['srv2']), (dict(q='10.0.0.3'), ['srv3']), (dict(q='log4j'), ['srv1']), (dict(level='1'), ['srv3']), (dict(cve='CVE-2025-1001'), ['srv2', 'srv3']), (dict(page='1'), [])):
            self.assertEqual([s['name'] for s in app.scan_systems(params)['rows']], names, params)
        self.assertEqual(app.query({'scan': 'found'})['total'], 3)
        self.assertEqual(app.query({'q': 'CVE-2025-1001'})['rows'][0]['hosts'], 2)
        self.assertEqual(len(app.scan_system({'id': found['rows'][1]['id']})['hits']), 2)
        with self.assertRaises(LookupError):
            app.scan_system({'id': 'x'})
        app.save_briefing()
        data = app.overview({})
        self.assertEqual((data['scan']['levels'], data['scan']['exploited_total']), ([1, 0, 2], 2))
        first = data['briefing']['updates'][0]
        self.assertEqual((first['id'], first['hosts'], first['advice']), ('CVE-2021-44228', 1, 'CISA-Vorgabe umsetzen'), 'Ältere ausgenutzte Lücken auf eigenen Systemen stehen oben')
        self.assertIn('srv1', self.pdf_text('technik'))
        self.assertNotIn('srv1', self.pdf_text('leitung'))

    def pdf_text(self, kind):
        return app.report_pdf({'kind': kind}).decode('cp1252', 'replace')

    def test_nothing_reaches_the_ai(self):
        self.nvd(dict(id='CVE-2025-1003'))
        self.connect(self.row('CVE-2021-44228', '10.9.8.7', 'geheimserver'))
        app.watch_add(dict(vendor='Apache'))
        app.save_briefing()
        self.assertNotRegex(json.dumps(app.ai_facts(True), ensure_ascii=False), 'geheimserver|10\\.9\\.8|Tenable|eigenen? System|bedrohungsstufe')

    def test_scan_does_not_influence_ai_selection(self):
        self.nvd(*(dict(id='CVE-2025-20%02d' % i, metrics=self.score(9.8), affected=self.product('Eigen' if i < 2 else 'Fremd', 'Produkt', dict(version='1', status='affected'))) for i in range(14)))
        app.watch_add(dict(vendor='Eigen', product='Produkt', version='1'))
        app.save_briefing()
        before = json.dumps(app.ai_facts(True)['watchlist'])
        self.connect(*(self.row('CVE-2025-20%02d' % i) for i in range(1, 14)))
        app.save_briefing()
        self.assertEqual(json.dumps(app.ai_facts(True)['watchlist']), before)

    def test_search_uses_exact_cve(self):
        with app.database() as db:
            db.executemany('INSERT INTO catalog VALUES(?,?,?,?,?,?)', [(c, '2025-01-01', 'P', 'T', '', 0) for c in ('CVE-2025-1234', 'CVE-2025-12345')])
        self.connect(self.row('CVE-2025-1234'), self.row('CVE-2025-12345', '10.0.0.2', 'srv2'), self.row('CVE-2016-2183', '10.0.0.3', 'srv3'))
        self.assertEqual([s['name'] for s in app.scan_systems({'q': 'cve-2025-1234'})['rows']], ['srv1'])
        self.assertEqual({s['name'] for s in app.scan_systems({'q': 'cve-2025-123'})['rows']}, {'srv1', 'srv2'})
        found = app.scan_systems({'q': 'CVE-2016-2183'})
        self.assertEqual((found['total'], found['reported']), (0, 1), 'Gemeldet, aber nicht einzeln eingelesen')

    def test_missing_score_uses_tenable(self):
        self.nvd(dict(id='CVE-2025-3000'), dict(id='CVE-2025-3001', metrics=self.score(5)))
        self.connect(self.row('CVE-2025-3000'), self.row('CVE-2025-3001', '10.0.0.2', 'srv2'))
        self.assertEqual([(s['name'], s['level']) for s in app.scan_systems({})['rows']], [('srv1', 2)])

    def test_unknown_is_never_all_clear(self):
        self.nvd(dict(id='CVE-2025-1003'))

        def texts():
            app.changed()
            app.save_briefing()
            point, = [p['text'] for p in app.overview({})['briefing']['points'] if 'Tenable' in p['text']]
            return point, self.pdf_text('leitung')
        self.connect()
        for text in texts():
            self.assertIn('keine CVEs', text)
            self.assertNotIn('0 mit bestätigt', text)
        self.connect(self.row('CVE-2021-44228'))
        self.sql('DELETE FROM catalog')
        for text in texts():
            self.assertIn('CISA-Katalog fehlt', text)
        with patch.object(tenable, 'MAX_DETAIL_PAGES', 1), patch.object(tenable, 'BATCH', 1):
            self.connect(self.row('CVE-2025-1000'), self.row('CVE-2021-44228', '10.0.0.2', 'srv2'))
        self.assertEqual([s['name'] for s in app.scan_systems({})['rows']], ['srv2'], 'Bei Kürzung bleibt das Dringendste')
        for text in texts():
            self.assertIn('Unvollständig', text)
        with patch.object(tenable, 'request', side_effect=tenable.TenableError('Keine Verbindung')):
            app.scan_fetch()
        for text in texts():
            self.assertIn('gescheitert', text)

    def test_missing_catalog_is_fetched(self):
        with patch.object(app, 'fetch', side_effect=app.FetchError('offline')) as fetch:
            tenable.save(app.DB.parent, dict(tenable.DEFAULTS, **self.GOOD))
            with self.server([self.row('CVE-2021-44228')]):
                app.scan_fetch()
        self.assertEqual(fetch.call_args[0][0], app.KEV)
        self.assertFalse(app.overview({})['scan']['catalog'])

    def test_changes_during_a_run(self):
        self.connect(self.row('CVE-2021-44228'))
        calls = []

        def request(*args, **_):
            calls.append(1)
            tenable.save(app.DB.parent, dict(tenable.DEFAULTS))
            raise tenable.TenableError('Zeitüberschreitung') if len(calls) == 2 else AssertionError('Anfrage nach dem Löschen')
        with patch.object(tenable, 'request', side_effect=[dict(results=[dict(cveID='CVE-2021-44228')] * tenable.PAGE)]) as sent, \
                patch.object(tenable, 'number', side_effect=lambda v: tenable.save(app.DB.parent, dict(tenable.DEFAULTS)) or 0):
            app.scan_fetch()
        self.assertEqual((sent.call_count, app.status['errors']), (1, {}), 'Nach dem Löschen geht nichts mehr hinaus')
        tenable.save(app.DB.parent, dict(tenable.DEFAULTS, **self.GOOD))
        with patch.object(tenable, 'request', side_effect=lambda *a, **k: request()):
            calls.append(1)
            app.scan_fetch()
        self.assertEqual(app.status['errors'], {}, 'Der Fehler einer gelöschten Verbindung zählt nicht')

    def test_delete_wins_over_pending_save(self):
        self.connect(self.row('CVE-2021-44228'))
        with patch.object(app, 'start_scan'):
            with patch.object(tenable, 'check', side_effect=lambda _: app.scan_save(dict(forget=True))), self.assertRaisesRegex(ValueError, 'inzwischen geändert'):
                app.scan_save(dict(self.GOOD, access='', secret='', days=90))
        self.assertEqual(tenable.load(app.DB.parent), tenable.DEFAULTS)

    def test_large_inventory(self):
        with app.database() as db:
            db.executemany('INSERT OR REPLACE INTO catalog VALUES(?,?,?,?,?,?)', [('CVE-2025-%d' % (10000 + i), '2025-01-01', 'P', 'Titel', '', 0) for i in range(1400)])
            db.executemany('INSERT INTO systems VALUES(?,?,?,?,?,?,?)', [(str(i), 'srv%d' % i, '', '', '', None, 0) for i in range(3000)])
            db.executemany('INSERT INTO plugins VALUES(?,?,?,?,?)', [(1, 'Windows-Update', '', '', 9.8), (2, 'Browser', '', '', 8.8)])
            db.executemany('INSERT INTO plugin_cves VALUES(?,?)', [(1 + i % 2, 'CVE-2025-%d' % (10000 + i)) for i in range(1400)])
            db.executemany('INSERT INTO hits VALUES(?,?,?,?,?,?)', [(str(i), p, 4, 0, 0, 0) for i in range(3000) for p in (1, 2)])
        app.changed()
        start = dt.datetime.now()
        self.assertEqual((app.scan_systems({})['total'], app.scan_systems({'q': 'CVE-2025-10001'})['rows'][0]['total']), (3000, 1400))
        self.assertLess((dt.datetime.now() - start).total_seconds(), 5)

    def test_new_urgent_cve_triggers_update(self):
        self.connect(self.row('CVE-2025-1005'))
        self.assertFalse(app.scan_outdated())
        self.assertEqual(app.scan_systems({})['total'], 0)
        with app.database() as db:
            db.execute("INSERT INTO catalog VALUES('CVE-2025-1005','2025-01-30','Y','Y','',0)")
        self.assertTrue(app.scan_outdated())

    def test_error_keeps_last_result(self):
        self.connect(self.row('CVE-2021-44228'))
        with patch.object(tenable, 'request', side_effect=tenable.TenableError('Keine Verbindung')):
            app.scan_fetch()
        app.save_briefing()
        data = app.overview({})
        self.assertEqual((data['scan']['systems'], data['scan']['error'], app.status['errors']), (1, 'Keine Verbindung', {'Tenable': 'Keine Verbindung'}))
        self.assertIsNotNone(data['scan']['ok'])

    def test_save_needs_confirmed_certificate(self):
        unknown = tenable.UnknownCertificate(self.PIN)
        with patch.object(tenable, 'check', side_effect=unknown), patch.object(app, 'start_scan') as start:
            self.assertEqual(app.scan_save(self.GOOD), dict(ok=False, fingerprint=self.PIN, changed=False))
            start.assert_not_called()
        self.assertEqual(tenable.load(app.DB.parent), tenable.DEFAULTS, 'Vor der Bestätigung wird nichts gespeichert')
        self.connect(self.row('CVE-2021-44228'))
        with patch.object(app, 'start_scan'):
            app.scan_save(dict(forget=True))
        self.assertEqual([self.sql('SELECT count(*) FROM ' + t)[0][0] for t in ('scan', 'systems', 'hits')], [0, 0, 0])
        self.assertFalse(tenable.load(app.DB.parent)['access'])

    def test_impact(self):
        self.assertEqual(analysis.impact('AV:L/AC:L/PR:H/UI:R/S:U/C:N/I:L/A:H'), dict(how='nur lokal, mit Administratorrechten, nur mit Zutun eines Nutzers', effect='System lahmlegen', open=False))
        self.assertEqual(analysis.impact('AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N')['effect'], 'begrenzte Auswirkung')
        for value in ('', None, 'AV:N/AC:L/Au:N/C:C/I:C/A:C', 'quatsch'):
            self.assertEqual(analysis.impact(value)['how'], '')


class ThreatTest(unittest.TestCase):
    """Beispiele, an denen die Regeln geprüft sind."""

    def level(self, stale=(), **changes):
        facts = dict(kev7=2, epss10=10, critical=(100, 330), news=(10, 33), ransom=(100, 330),
                     fresh={k: k not in stale for k in ('kev', 'epss', 'critical', 'news', 'ransom')},
                     watch=dict(entries=0, kev_confirmed=0, kev_possible=0, critical_confirmed=0, critical_possible=0))
        watch = changes.pop('watch', {})
        facts.update(changes)
        facts['watch'].update(watch)
        return analysis.threat(facts)

    def test_examples(self):
        self.assertEqual(self.level()['level'], 'Niedrig', 'ruhige Woche')
        self.assertEqual(self.level(kev7=10, epss10=40)['level'], 'Erhöht', 'mehr ausgenutzte Lücken')
        self.assertEqual(self.level(kev7=18, epss10=60, news=(20, 33), ransom=(180, 330))['level'], 'Hoch', 'mehrere Faktoren steigen')
        self.assertEqual(self.level(kev7=25, epss10=100, critical=(250, 330), news=(25, 33), ransom=(250, 330))['level'], 'Kritisch')

    def test_unknown(self):
        self.assertEqual(self.level(stale=('kev',))['level'], 'Unbekannt')
        self.assertEqual(self.level(stale=('epss', 'ransom'))['level'], 'Unbekannt')
        partial = self.level(stale=('news',))
        self.assertEqual((partial['level'], partial['coverage']), ('Niedrig', 85))
        self.assertIsNone(self.level(stale=('kev',))['score'])

    def test_own_environment(self):
        found = self.level(watch=dict(entries=1, kev_confirmed=1))
        self.assertEqual(found['level'], 'Hoch')
        self.assertIn('Mindeststufe', found['reason'])
        self.assertEqual(self.level(watch=dict(entries=1))['level'], 'Niedrig')
        scanned = self.level(scan_kev=1)
        self.assertEqual((scanned['level'], 'Tenable' in scanned['reason'], self.level(scan_kev=0)['level']), ('Hoch', True, 'Niedrig'))

    def test_shares_add_up(self):
        found = self.level(kev7=10)
        self.assertAlmostEqual(sum(f['share'] for f in found['factors']), found['score'], delta=1)


class RansomTest(unittest.TestCase):
    def claim(self, victim, day='2025-01-10', source='ransomware.live', group='alpha', **extra):
        return dict(dict(id=source + victim + group, source=source, victim=victim, domain='', grp=group, sector='Unbekannt', country='',
                         discovered=day + 'T00:00:00Z', url='https://example.org', press=''), **extra)

    def report(self, title, day='2025-01-10', topic='Ransomware'):
        return dict(title=title, url='https://example.org', source='News', day=day, codes=app.mentions(title), origins=app.origins(title),
                    sector='Unbekannt', topic=topic)

    def test_bundling(self):
        found = analysis.bundle([self.claim('Muster GmbH', country='DEU'), self.claim('MUSTER', source='RansomLook', group='al pha'),
                                 self.claim('Muster', day='2025-02-20'), self.claim('Andere AG')], [])
        self.assertEqual(sorted(len(i['sources']) for i in found), [1, 1, 2])
        merged = next(i for i in found if len(i['sources']) == 2)
        self.assertEqual((merged['country'], merged['status']), ('DEU', 'behauptet'))

    def test_domain(self):
        found = analysis.bundle([self.claim('Firma Eins', domain='firma.de'), self.claim('firma.de', source='RansomLook', domain='firma.de')], [])
        self.assertEqual(len(found), 1)

    def test_reports(self):
        found = analysis.bundle([self.claim('Acme Widgets')], [self.report('Acme Widgets hit by hackers', topic='Angriff'),
                                                               self.report('Acme Widgets confirms cyberattack', topic='Angriff')])
        self.assertEqual((len(found), found[0]['status'], len(found[0]['reports'])), (1, 'bestaetigt', 2))

    def test_short_names_do_not_swallow_headlines(self):
        found = analysis.bundle([self.claim('AG Insurance'), self.claim('Target')], [self.report('Erie Insurance target of data breach', topic='Datenabfluss')])
        self.assertTrue(all(not i['reports'] for i in found))

    def test_short_and_decorated_names(self):
        for victim, title in (('USPS — Sample Pack (10 datasets)', "USPS confirms cyberattack after 'The Cabal' claims data theft"),
                              ('Nestle', 'Nestlé confirms data breach after two hacking groups claim to have stolen records')):
            found = analysis.bundle([self.claim(victim, domain='nestle.com' if victim == 'Nestle' else '')], [self.report(title, topic='Datenabfluss')])
            self.assertEqual(found[0]['status'], 'bestaetigt', victim)
        self.assertEqual(analysis.victim_key('UChicago Medicine LEAK DATE: 2026-12-04'), analysis.victim_key('UChicago Medicine'))
        self.assertEqual(analysis.victim_key('Leakproof Pipes'), 'leakproof pipes')

    def test_wrong_domain_does_not_merge(self):
        found = analysis.bundle([self.claim('Softlogic Life', domain='intercity-agency.com'), self.claim('InterCity Agency', domain='intercity-agency.com')], [])
        self.assertEqual(len(found), 2)

    def test_attacker_country_is_not_the_location(self):
        found, = analysis.bundle([], [self.report('Ransomware attack hits French hospital, Russian gang suspected')])
        self.assertEqual((found['country'], found['country_origin']), ('FRA', 'Nennung in der Überschrift'))
        found, = analysis.bundle([], [self.report('Russian hackers claim ransomware attack on hospital')])
        self.assertEqual(found['country'], '')

    def test_new_claims_are_marked(self):
        found, = analysis.bundle([self.claim('Muster', state=''), self.claim('Muster', source='RansomLook', state='new')], [])
        self.assertEqual(found['state'], 'new')

    def test_headline_cluster(self):
        found = analysis.bundle([], [self.report('City of Omaha confirms ransomware attack as states declare emergencies'),
                                     self.report('Report sources Omaha ransomware attack to dark web site', '2025-01-11'),
                                     self.report('Officials say a ransomware attack hit Springfield schools')])
        self.assertEqual(sorted(len(i['reports']) for i in found), [1, 2])

    def test_origin(self):
        for title, expected in (('Russian hackers target banks', ['RUS']), ('North Korea-linked hackers steal crypto', ['PRK']),
                                ('China-nexus espionage group hits telcos', ['CHN']), ('German hospital hit by ransomware', []),
                                ('Iranian state-sponsored APT42 returns', ['IRN'])):
            self.assertEqual(app.origins(title), expected, title)

    def test_sector(self):
        self.assertEqual(analysis.sector('Hospital network offline'), 'Gesundheitswesen')
        self.assertEqual(analysis.sector('Something happened'), 'Unbekannt')
        self.assertEqual(analysis.sector('Unemployment insurance websites down in several states'), 'Behörden')


class Web(Base):
    def setUp(self):
        super().setUp()
        self.server = app.ThreadingHTTPServer(('127.0.0.1', 0), app.Handler)
        self.host = '127.0.0.1:' + str(self.server.server_port)
        self.server.allowed_hosts = {self.host}
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        quiet = patch.object(app.Handler, 'log_message')
        quiet.start()
        self.addCleanup(quiet.stop)

    def call(self, method, path, body=None, **headers):
        connection = http.client.HTTPConnection('127.0.0.1', self.server.server_port, timeout=10)
        connection.request(method, path, body, {k.replace('_', '-'): v for k, v in dict(dict(Host=self.host), **headers).items()})
        response = connection.getresponse()
        data = response.read()
        connection.close()
        return response.status, data, response.headers


class ServerTest(Web):
    def test_pages(self):
        self.nvd(dict(id='CVE-2025-1000'))
        for path in ('/tenable/systems', '/', '/app.js', '/style.css', '/darkpulse.svg', '/theme.js', *('/icons/' + p.name for p in (app.ROOT / 'icons').glob('*.svg')), '/world.json', '/data', '/overview', '/ransomware', '/cve?id=CVE-2025-1000', '/health'):
            code, _, headers = self.call('GET', path)
            self.assertEqual(code, 200, path)
            self.assertIn("default-src 'none'", headers['Content-Security-Policy'])
        for path, code in (('/app.py', 404), ('/aktuell.sqlite', 404), ('/../app.py', 404), ('/data?days=x', 400), ('/data?filter=x', 400), ('/data?score=1', 400),
                           ('/data?watch=x', 400), ('/cve', 400), ("/cve?id='", 400), ('/cve?id=CVE-2025-9999', 404), ('/tenable/system?id=x', 404), ('/tenable/system', 400), ('/tenable/systems?level=7', 400), ('/tenable.json', 404), ('/briefing.pdf?kind=x', 400),
                           ('/briefing.pdf', 404)):
            self.assertEqual(self.call('GET', path)[0], code, path)

    def test_ai_never_returns_the_key(self):
        form = dict(AiTest.GOOD, enabled=False)
        send = lambda path, data: self.call('POST', path, json.dumps(data), Origin='http://' + self.host)
        self.assertEqual(self.call('POST', '/ai', json.dumps(form), Origin='http://evil.example')[0], 403)
        self.assertEqual(send('/ai', form)[0], 200)
        self.assertEqual(send('/ai/run', {})[0], 400, 'Ausgeschaltet')
        self.assertEqual(send('/ai', dict(form, key='', url='https://andere.example/v1'))[0], 400)
        self.assertEqual(ki.load(app.DB.parent)['key'], 'geheim-123')
        with patch.object(ki, 'ask', side_effect=ki.AiError('kaputt')):
            self.assertEqual(send('/ai', dict(form, key='', enabled=True))[0], 200)
            for _ in range(200):
                if not app.ai_work['running']:
                    break
                threading.Event().wait(.02)
        state = json.loads(self.call('GET', '/overview')[1])['ai']
        self.assertEqual((state['key'], state['active'], state['error']), (True, True, 'kaputt'))
        for path in ('/overview', '/data'):
            self.assertNotIn(b'geheim', self.call('GET', path)[1])
        self.assertEqual(self.call('GET', '/ki.json')[0], 404)

    def test_foreign_requests(self):
        self.assertEqual(self.call('GET', '/overview', Host='evil.example')[0], 403)
        self.assertEqual(self.call('GET', '/health', Host='evil.example')[0], 200)
        entry = json.dumps(dict(vendor='Cisco'))
        self.assertEqual(self.call('POST', '/watch', entry)[0], 403)
        self.assertEqual(self.call('POST', '/watch', entry, Origin='http://evil.example')[0], 403)
        self.assertEqual(self.call('POST', '/watch', entry, Origin='http://' + self.host)[0], 200)
        self.assertEqual(self.sql('SELECT vendor FROM watch'), [('Cisco',)])
        self.assertEqual(self.call('POST', '/watch', '[]', Origin='http://' + self.host)[0], 400)
        self.assertEqual(self.call('POST', '/watch', 'x' * 5000, Origin='http://' + self.host)[0], 413)

    def test_database_failure(self):
        with patch.dict(app.API, {'/data': lambda params: (_ for _ in ()).throw(app.sqlite3.OperationalError('disk full'))}), patch('builtins.print'):
            code, body, _ = self.call('GET', '/data')
        self.assertEqual(code, 503)
        self.assertIn('disk full', json.loads(body)['error'])
        with patch.object(app, 'DB', Path('/nicht/vorhanden.db')):
            self.assertEqual(self.call('GET', '/health')[0], 503)

    def test_default_port(self):
        with patch.dict(app.os.environ, {'LAGEBILD_ALLOWED_HOSTS': '127.0.0.1:80,localhost:8080'}):
            self.assertEqual(app.allowed_hosts(1), {'127.0.0.1:80', '127.0.0.1', 'localhost:8080'})

    def test_pdf(self):
        self.nvd(dict(id='CVE-2025-1000', metrics=self.score(9.8), descriptions=[dict(lang='en', value='Klammer (x) \\ Zeichen 漢字')]))
        app.save_briefing()
        for kind in ('leitung', 'technik'):
            code, data, headers = self.call('GET', '/briefing.pdf?kind=' + kind)
            self.assertEqual((code, headers['Content-Type']), (200, 'application/pdf'))
            start = int(re.search(rb'startxref\n(\d+)', data)[1])
            self.assertEqual(data[start:start + 4], b'xref')
            for i, offset in enumerate(re.findall(rb'(\d{10}) 00000 n', data), 1):
                self.assertTrue(data[int(offset):].startswith(b'%d 0 obj' % i))


class LoginTest(Web):
    TENANT, CLIENT = '11111111-2222-3333-4444-555555555555', 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'
    ADA, BEN, GAST = ('%08d-0000-0000-0000-000000000000' % n for n in (1, 2, 3))

    def setUp(self):
        super().setUp()
        self.host = 'localhost:' + str(self.server.server_port)
        self.server.allowed_hosts = {self.host, self.host.replace('localhost', '127.0.0.1'), 'lagebild.firma.example'}
        app.setups.clear()
        app.used.clear()

    def send(self, path, data, cookie='', **headers):
        code, body, found = self.call('POST', path, json.dumps(data), **dict(dict(Origin='http://' + self.host, Cookie=cookie), **headers))
        return code, json.loads(body), found

    def token(self, nonce, oid, mail, changes=None, **extra):
        data = dict(dict(iss='https://login.microsoftonline.com/' + self.TENANT + '/v2.0', tid=self.TENANT, aud=self.CLIENT, nonce=nonce, oid=oid, name='Name ' + mail, preferred_username=mail,
                         exp=int(dt.datetime.now().timestamp()) + 600), **dict(extra, **(changes or {})))
        return 'x.' + base64.urlsafe_b64encode(json.dumps(data).encode()).decode().rstrip('=') + '.y'

    def answer(self, url, cookie, oid, mail, code='c', **extra):
        """Spielt Microsoft: Es kommt mit Code zurück, der Tausch liefert das passende Token."""
        query = app.parse_qs(app.urlparse(url).query)
        redeem = lambda settings, redirect, code, verifier, nonce: entra.claims(settings, self.token(nonce, oid, mail, **extra), nonce)
        with patch.object(entra, 'redeem', side_effect=redeem):
            return self.call('GET', '/login/antwort?code={}&state={}'.format(code, query['state'][0]), Cookie=cookie)

    @staticmethod
    def cookies(headers):
        return '; '.join(v.split(';')[0] for v in headers.get_all('Set-Cookie') or [] if not v.split(';')[0].endswith('='))

    def setup_login(self, mail='ada@firma.example', oid=None, **extra):
        code, data, headers = self.send('/login/setup', dict(tenant=self.TENANT, client=self.CLIENT, secret='wert~123', mail='Ada@Firma.example'))
        self.assertEqual(code, 200, data)
        return self.answer(data['url'], self.cookies(headers), oid or self.ADA, mail, **extra)

    def sign_in(self, oid, mail, **extra):
        code, _, headers = self.call('GET', '/login')
        self.assertEqual(code, 303)
        return self.answer(headers['Location'], self.cookies(headers), oid, mail, **extra)

    def admin(self):
        code, _, headers = self.setup_login()
        self.assertEqual(code, 303)
        return self.cookies(headers)

    def test_setup_locks_nobody_out(self):
        for extra in (dict(mail='fremd@firma.example'), dict(tid='99999999-2222-3333-4444-555555555555'), dict(aud=self.ADA), dict(exp=1)):
            code, body, _ = self.setup_login(**extra)
            self.assertEqual((code, 'Zurück zur Einrichtung' in body.decode()), (403, True))
            self.assertFalse(entra.load(app.DB.parent)['enabled'])
            self.assertEqual(self.call('GET', '/overview')[0], 200)
        session = self.admin()
        self.assertEqual(self.call('GET', '/overview')[0], 401)
        me = json.loads(self.call('GET', '/overview', Cookie=session)[1])['me']
        self.assertEqual((me['mail'], me['role'], me['login'], me['admin']), ('ada@firma.example', 'verwalter', True, True))
        self.assertEqual(self.send('/login/setup', dict(tenant=self.TENANT, client=self.CLIENT, secret='x', mail='fremd@firma.example'))[0], 401)

    def test_everything_needs_a_session(self):
        session = self.admin()
        public = {'/style.css', '/theme.js', '/login', '/login/antwort', '/health'}
        for path in (*app.STATIC, *app.API, '/people', '/briefing.pdf', '/login.json', '/unbekannt'):
            code, body, _ = self.call('GET', path)
            if path in public or path.startswith('/icons/'):
                continue
            self.assertEqual(code, 200 if path == '/' else 401, path)
            self.assertNotIn(b'app.js', body)
        for path in (*app.POSTS, *app.ACCESS, '/login/setup', '/login/ende'):
            self.assertEqual(self.send(path, {})[0], 401, path)
            self.assertEqual(self.send(path, {}, 'lagebild_session=falsch')[0], 401, path)
            self.assertEqual(self.send(path, {}, session, Origin='http://evil.example')[0], 403, path)
        self.assertIn(b'app.js', self.call('GET', '/', Cookie=session)[1])
        self.assertIn(b'/login"', self.call('GET', '/')[1])

    def test_invitation(self):
        session = self.admin()
        code, body, _ = self.sign_in(self.BEN, 'ben@firma.example')
        self.assertEqual((code, 'keine Einladung' in body.decode()), (403, True))
        self.assertEqual(self.send('/people', dict(action='invite', mail=' Ben@Firma.example ', role='mitglied'), session)[0], 200)
        self.assertEqual(self.send('/people', dict(action='invite', mail='ben@firma.example', role='mitglied'), session)[0], 400)
        code, _, headers = self.sign_in(self.BEN, 'ben@firma.example')
        ben = self.cookies(headers)
        self.assertEqual((code, self.call('GET', '/overview', Cookie=ben)[0]), (303, 200))
        for path in app.ADMIN_ONLY - {'/people'}:
            self.assertEqual(self.send(path, {}, ben)[0], 403, path)
        self.assertEqual((self.send('/people', dict(action='role', mail='ben@firma.example', role='verwalter'), ben)[0], self.call('GET', '/people', Cookie=ben)[0]), (403, 403))
        self.assertEqual(self.send('/watch', dict(vendor='Cisco'), ben)[0], 200)
        # Die Adresse wechselt zu einem anderen Konto: Der Zugang bleibt beim ursprünglichen.
        self.assertEqual(self.sign_in('%08d-0000-0000-0000-000000000000' % 9, 'ben@firma.example')[0], 403)
        self.assertEqual(self.sign_in(self.BEN, 'neuer.name@firma.example')[0], 303)
        self.assertEqual(self.send('/people', dict(action='delete', mail='ben@firma.example'), session)[0], 200)
        self.assertEqual(self.call('GET', '/overview', Cookie=ben)[0], 401, 'Entfernte Personen verlieren sofort den Zugang')
        self.assertEqual(self.sign_in(self.BEN, 'ben@firma.example')[0], 403)

    def test_guest_needs_confirmation(self):
        session = self.admin()
        self.send('/people', dict(action='invite', mail='gast@partner.example', role='mitglied'), session)
        guest = dict(idp='https://sts.windows.net/99999999-2222-3333-4444-555555555555/')
        code, body, headers = self.sign_in(self.GAST, 'gast@partner.example', **guest)
        self.assertEqual((code, 'bestätigen' in body.decode(), self.cookies(headers)), (403, True, ''))
        self.assertEqual(json.loads(self.call('GET', '/people', Cookie=session)[1])['people'][0]['state'], 'wartet')
        self.assertEqual(self.send('/people', dict(action='confirm', mail='gast@partner.example'), session)[0], 200)
        self.assertEqual(self.sign_in(self.GAST, 'gast@partner.example', **guest)[0], 303)
        self.assertFalse(entra.claims(dict(tenant=self.TENANT, client=self.CLIENT), self.token('n', self.ADA, 'a@b.example', idp='https://sts.windows.net/' + self.TENANT + '/'), 'n')['guest'])

    def test_one_admin_always_remains(self):
        session = self.admin()
        self.send('/people', dict(action='invite', mail='neu@firma.example', role='verwalter'), session)
        for change in (dict(action='delete'), dict(action='role', role='mitglied')):
            code, data, _ = self.send('/people', dict(change, mail='ada@firma.example'), session)
            self.assertEqual((code, 'Verwalter' in data['error']), (400, True), 'Eine offene Einladung zählt nicht als Verwalter')
        self.assertEqual(self.call('GET', '/overview', Cookie=session)[0], 200)

    def test_answer_belongs_to_one_browser(self):
        self.admin()
        _, _, headers = self.call('GET', '/login')
        url, cookie = headers['Location'], self.cookies(headers)
        self.assertEqual(self.answer(url, '', self.ADA, 'ada@firma.example')[0], 403)
        self.assertEqual(self.answer(url, 'lagebild_login=anderes', self.ADA, 'ada@firma.example')[0], 403)
        self.assertEqual(self.answer(url, cookie, self.ADA, 'ada@firma.example')[0], 303)
        self.assertEqual(self.answer(url, cookie, self.ADA, 'ada@firma.example')[0], 403, 'Jede Antwort gilt nur einmal')
        self.assertEqual(self.call('GET', '/login/antwort?state=x&code=y', Cookie=cookie)[0], 403)
        _, _, headers = self.call('GET', '/login')
        with patch.object(app.time, 'time', return_value=app.time.time() + 660):
            self.assertEqual(self.answer(headers['Location'], self.cookies(headers), self.ADA, 'ada@firma.example')[0], 403)
        cookie = self.cookies(headers)
        value, mark = cookie.split('=', 1)[1].split('.')
        flow = json.loads(base64.urlsafe_b64decode(value + '=='))
        forged = base64.urlsafe_b64encode(json.dumps(dict(flow, nonce='x')).encode()).decode().rstrip('=')
        self.assertEqual(self.answer(headers['Location'], 'lagebild_login=' + forged + '.' + mark, self.ADA, 'ada@firma.example')[0], 403, 'Die Signatur schützt den Vorgang')
        self.assertNotIn('wert', json.dumps(flow))
        for _ in range(600):
            app.login_begin(self.host, entra.load(app.DB.parent))
        self.assertEqual(self.answer(headers['Location'], cookie, self.ADA, 'ada@firma.example')[0], 303, 'Viele fremde Versuche verdrängen niemanden')

    def test_session(self):
        session = self.admin()
        stored = self.sql('SELECT hash FROM sessions')[0][0]
        self.assertNotIn(stored, session)
        self.sql('UPDATE sessions SET expires=?', app.now(-1))
        self.assertEqual(self.call('GET', '/overview', Cookie=session)[0], 401)
        _, _, headers = self.sign_in(self.ADA, 'ada@firma.example')
        flags = [v for v in headers.get_all('Set-Cookie') if v.startswith('lagebild_session')][0]
        self.assertTrue(all(f in flags for f in ('HttpOnly', 'SameSite=Lax', 'Path=/')) and 'Secure' not in flags)
        session = self.cookies(headers)
        self.assertEqual(self.send('/login/ende', {}, session)[0], 200)
        self.assertEqual(self.call('GET', '/overview', Cookie=session)[0], 401)
        # Unter dem öffentlichen Namen gilt https mit gesichertem Cookie.
        _, _, headers = self.call('GET', '/login', Host='lagebild.firma.example')
        self.assertRegex(headers['Set-Cookie'], '^__Host-lagebild_login=.*Secure')
        self.assertIn('redirect_uri=https%3A%2F%2Flagebild.firma.example%2Flogin%2Fantwort', headers['Location'])
        self.assertEqual(self.call('GET', '/login', Host=self.host.replace('localhost', '127.0.0.1'))[2]['Location'], 'http://' + self.host + '/login')

    def test_foreign_cookies_do_no_harm(self):
        session = self.admin()
        for other in ('prefs={"x":1}', 'x=a b', 'a[b]=1', 'path=1', 'flag', 'version=1', 'lagebild_session=', 'lagebild_session="a b"'):
            for cookie in (other + '; ' + session, session + '; ' + other):
                self.assertEqual(self.call('GET', '/overview', Cookie=cookie)[0], 200, cookie)
            _, _, headers = self.call('GET', '/login')
            self.assertEqual(self.answer(headers['Location'], other + '; ' + self.cookies(headers), self.ADA, 'ada@firma.example')[0], 303)

    def test_held_requests_use_current_rights(self):
        session = self.admin()
        self.send('/people', dict(action='invite', mail='ben@firma.example', role='verwalter'), session)
        ben = self.cookies(self.sign_in(self.BEN, 'ben@firma.example')[2])
        held = []
        for path, data in (('/people', dict(action='invite', mail='x@firma.example', role='verwalter')), ('/login/off', {})):
            body = json.dumps(data).encode()
            connection = http.client.HTTPConnection('127.0.0.1', self.server.server_port, timeout=10)
            connection.putrequest('POST', path, skip_host=True)
            for name, value in dict(Host=self.host, Origin='http://' + self.host, Cookie=ben).items():
                connection.putheader(name, value)
            connection.putheader('Content-Length', str(len(body)))
            connection.endheaders()
            connection.send(body[:1])
            held.append((connection, body[1:]))
        threading.Event().wait(.2)
        self.assertEqual(self.send('/people', dict(action='delete', mail='ben@firma.example'), session)[0], 200)
        for connection, rest in held:
            connection.send(rest)
            self.assertEqual(connection.getresponse().status, 401)
            connection.close()
        self.assertTrue(entra.load(app.DB.parent)['enabled'])
        self.assertEqual(self.sql('SELECT mail FROM people'), [('ada@firma.example',)])
        for action in (lambda user: app.people_change(dict(action='invite', mail='x@firma.example', role='verwalter'), user), lambda user: app.login_off({}, user)):
            with self.assertRaisesRegex(ValueError, 'nur Verwalter'):
                action(dict(mail='ben@firma.example'))

    def test_failed_setup_leaves_login_off(self):
        with patch.object(app, 'set_meta', side_effect=app.sqlite3.OperationalError('disk full')):
            self.assertEqual(self.setup_login()[0], 503)
        self.assertEqual((entra.load(app.DB.parent)['enabled'], self.call('GET', '/overview')[0]), (False, 200))
        self.assertFalse(app.running)
        self.sql('DROP TABLE sessions')
        self.sql('CREATE TABLE sessions(hash TEXT PRIMARY KEY, mail TEXT, created TEXT, expires TEXT)')
        app.init()
        self.admin()

    def test_settings_change_during_exchange(self):
        session = self.admin()
        self.send('/people', dict(action='invite', mail='ben@firma.example', role='mitglied'), session)
        _, _, headers = self.call('GET', '/login')
        state = app.parse_qs(app.urlparse(headers['Location']).query)['state'][0]
        seen = []

        def redeem(settings, *_):
            with self.assertRaisesRegex(entra.LoginError, 'läuft bereits'):
                app.login_finish(dict(state=state, code='x'), self.cookies(headers).split('=', 1)[1])
            entra.save(app.DB.parent, dict(settings, secret='anders'))
            seen.append(1)
            return dict(oid=self.BEN, name='', guest=False, mails=['ben@firma.example'])
        with patch.object(entra, 'redeem', side_effect=redeem):
            self.assertEqual(self.call('GET', '/login/antwort?code=c&state=' + state, Cookie=self.cookies(headers))[0], 403)
        self.assertEqual((seen, self.sql("SELECT oid FROM people WHERE mail='ben@firma.example'")), ([1], [(None,)]))

    def test_members_see_no_error_details(self):
        session = self.admin()
        self.send('/people', dict(action='invite', mail='ben@firma.example', role='mitglied'), session)
        ben = self.cookies(self.sign_in(self.BEN, 'ben@firma.example')[2])
        self.sql("INSERT INTO fetches VALUES('Tenable',NULL,NULL,?,'geheimserver kaputt')", app.now())
        app.status['errors'] = {'Tenable': 'geheimserver kaputt', 'Cisco': 'HTTP 503'}
        app.changed()
        for path in ('/overview', '/data'):
            self.assertNotIn(b'geheimserver', self.call('GET', path, Cookie=ben)[1])
            self.assertIn(b'geheimserver', self.call('GET', path, Cookie=session)[1])
        self.assertEqual(app.status['errors']['Tenable'], 'geheimserver kaputt')

    def test_deleted_during_sign_in(self):
        session = self.admin()
        self.send('/people', dict(action='invite', mail='ben@firma.example', role='mitglied'), session)
        old = self.cookies(self.sign_in(self.BEN, 'ben@firma.example')[2])
        self.sql("UPDATE people SET oid=? WHERE mail='ben@firma.example'", self.GAST)
        self.assertEqual(self.call('GET', '/overview', Cookie=old)[0], 401, 'Eine Sitzung gilt nur für das Konto, mit dem sie entstand')

    def test_other_tenant_starts_empty(self):
        session = self.admin()
        self.send('/people', dict(action='invite', mail='hintertuer@firma.example', role='verwalter'), session)
        self.send('/login/off', {}, session)
        self.admin()
        self.assertEqual(self.sql('SELECT count(*) FROM people'), [(2,)], 'Derselbe Mandant behält seine Personen')
        self.send('/login/off', {}, self.cookies(self.sign_in(self.ADA, 'ada@firma.example')[2]))
        other = '99999999-2222-3333-4444-555555555555'
        code, data, headers = self.send('/login/setup', dict(tenant=other, client=self.CLIENT, secret='w', mail='ada@firma.example'))
        self.assertEqual(self.answer(data['url'], self.cookies(headers), self.GAST, 'ada@firma.example', tid=other, iss='https://login.microsoftonline.com/' + other + '/v2.0')[0], 303)
        self.assertEqual(self.sql('SELECT mail,oid FROM people'), [('ada@firma.example', self.GAST)])

    def test_small_things(self):
        self.assertEqual(self.send('/login/setup', dict(tenant=self.TENANT, client=self.CLIENT, secret='w', mail='a@firma.example'), Host='lagebild.firma.example', Origin='http://lagebild.firma.example')[0], 400, 'Dort nur mit https')
        session = self.admin()
        code, body, headers = self.call('GET', '/briefing.pdf?kind=leitung')
        self.assertEqual((code, headers['Content-Type'].split(';')[0], b'/login"' in body), (401, 'text/html', True))
        self.assertEqual(self.send('/people', dict(action='invite', mail="o'brien@firma.example", role='mitglied'), session)[0], 200)
        self.assertEqual(self.sign_in(self.BEN, "O'Brien@firma.example")[0], 303)
        code, data, headers = self.send('/login/setup', dict(tenant=self.TENANT, client=self.CLIENT, secret='falsch'), session)
        with patch.object(entra, 'redeem', side_effect=entra.LoginError('Geheimnis falsch')):
            state = app.parse_qs(app.urlparse(data['url']).query)['state'][0]
            page = self.call('GET', '/login/antwort?code=c&state=' + state, Cookie=self.cookies(headers) + '; ' + session)[1].decode()
        self.assertTrue('nichts geändert' in page and 'Zurück zur Einrichtung' in page)
        for hosts, expected in (('127.0.0.1:1,localhost:1,', ''), ('127.0.0.1:1, lagebild.firma.example', 'https://lagebild.firma.example')):
            with patch.dict(app.os.environ, LAGEBILD_ALLOWED_HOSTS=hosts):
                self.assertEqual(app.public_site(), expected)

    def test_changes_need_the_same_admin(self):
        session = self.admin()
        change = dict(tenant=self.TENANT, client=self.BEN, secret='neu')
        code, data, headers = self.send('/login/setup', change, session)
        self.assertEqual(self.answer(data['url'], self.cookies(headers), self.BEN, 'ada@firma.example', aud=self.BEN)[0], 403)
        self.assertEqual(entra.load(app.DB.parent)['client'], self.CLIENT)
        code, data, headers = self.send('/login/setup', change, session)
        self.assertEqual(self.answer(data['url'], self.cookies(headers), self.ADA, 'ada@firma.example', aud=self.BEN)[0], 303)
        self.assertEqual(entra.load(app.DB.parent)['client'], self.BEN)
        self.assertEqual(self.send('/login/off', {}, session)[0], 200)
        self.assertEqual((self.call('GET', '/overview')[0], self.sql('SELECT count(*) FROM sessions')[0][0], self.sql('SELECT count(*) FROM people')[0][0]), (200, 0, 1))

    def test_broken_file_stays_closed(self):
        self.admin()
        (app.DB.parent / entra.FILE).write_text('{"enabled": fal')
        self.assertEqual((self.call('GET', '/overview')[0], self.call('GET', '/login')[0], self.send('/login/setup', {})[0]), (401, 503, 401))

    def test_secrets_stay_inside(self):
        session = self.admin()
        for path in ('/overview', '/data', '/people'):
            self.assertNotIn(b'wert~123', self.call('GET', path, Cookie=session)[1])
        self.assertEqual((app.DB.parent / entra.FILE).stat().st_mode & 0o777, 0o600)
        self.send('/people', dict(action='invite', mail='ben@firma.example', role='mitglied'), session)
        ben = self.cookies(self.sign_in(self.BEN, 'ben@firma.example')[2])
        me = json.loads(self.call('GET', '/overview', Cookie=ben)[1])
        self.assertEqual((me['me']['tenant'], me['me']['admin'], me['ai']['url'], me['tenable']['url']), ('', False, '', ''))
        lines = []
        with patch.object(app.Handler, 'log_message', side_effect=lambda form, *args: lines.append(form % args)):
            self.call('GET', '/login/antwort?code=GEHEIM&state=AUCH')
            self.call('GET', '/login?konto=andere')
        self.assertNotRegex(' '.join(lines), 'GEHEIM|AUCH')
        self.assertIn('/login/antwort', ' '.join(lines))

    def test_message_is_escaped(self):
        self.admin()
        body = self.sign_in(self.BEN, 'ben@firma.example', preferred_username='a&b@firma.example')[1].decode()
        self.assertIn('a&amp;b@firma.example', body)
        with patch.object(entra, 'explain', return_value='<script>'):
            _, _, headers = self.call('GET', '/login')
            state = app.parse_qs(app.urlparse(headers['Location']).query)['state'][0]
            body = self.call('GET', '/login/antwort?error=x&state=' + state, Cookie=self.cookies(headers))[1]
        self.assertIn(b'&lt;script&gt;', body)

    def test_claims_and_settings(self):
        settings = dict(tenant=self.TENANT, client=self.CLIENT)
        self.assertEqual(entra.claims(settings, self.token('n', self.ADA, 'Ada@Firma.example', email='a@firma.example'), 'n')['mails'], ['ada@firma.example', 'a@firma.example'])
        for change in (dict(iss='https://sts.windows.net/x/'), dict(tid=self.ADA), dict(aud=[self.CLIENT]), dict(nonce='m'), dict(nonce=None), dict(oid=''), dict(oid=None), dict(exp=0), dict(exp='x'), dict(nbf=9999999999)):
            with self.subTest(change), self.assertRaises(entra.LoginError):
                entra.claims(settings, self.token('n', self.ADA, 'ada@firma.example', change), 'n')
        for token in ('', 'a', 'a.b.c', None, 'x.' + base64.urlsafe_b64encode(b'[]').decode() + '.y'):
            with self.assertRaises(entra.LoginError):
                entra.claims(settings, token, 'n')
        good = dict(tenant=self.TENANT.upper(), client=self.CLIENT, secret='wert~1')
        saved = entra.update(entra.DEFAULTS, good)
        self.assertEqual(entra.update(saved, dict(good, secret=''))['secret'], 'wert~1')
        for change in (dict(tenant='common'), dict(client=''), dict(secret=self.ADA), dict(secret='a b'), dict(secret='', client=self.ADA), dict(tenant='../x')):
            with self.subTest(change), self.assertRaises(ValueError):
                entra.update(saved, dict(good, **change))
        for value in ('', 'ada', 'a@b', 'a b@c.de', 'a@c.de\n', 'a@c.de,b@c.de', '<a@c.de>', None, 5):
            self.assertEqual(entra.mail(value) if value != 'a@c.de\n' else entra.mail('a@c.de\nx'), '')


class PdfTest(unittest.TestCase):
    def test_wrap(self):
        doc = pdf.Document('x', 'y')
        lines = doc.wrap('https://example.org/' + 'a' * 400 + ' Ende ü €', 10, False, 200)
        self.assertTrue(all(pdf.width(line, 10) <= 200 for line in lines))
        self.assertEqual(b''.join(lines).count(b'a'), 401)

    def test_breaks_pages(self):
        doc = pdf.Document('x', 'y')
        for _ in range(100):
            doc.text('Zeile')
        self.assertGreater(len(doc.pages), 1)


if __name__ == '__main__':
    unittest.main()
