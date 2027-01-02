import json
import re
import unittest
from datetime import date
from unittest.mock import patch

import app
import empfehlungen
import sources
from test_lagebild import Base, browser

TODAY = '2025-01-30'
P256 = [dict(status='deprecated', until='2027-12-31'), dict(status='disallowed', **{'from': '2028-01-01'})]
RSA = [dict(status='acceptable', until='2028-12-31'), dict(status='deprecated', until='2032-12-31', **{'from': '2029-01-01'}), dict(status='disallowed', **{'from': '2033-01-01'})]


def record(name, use, timeline, quantum=True, **parameters):
    return dict(id=name.lower(), name=name, quantum_vulnerable=quantum, status=[dict(uses=[use], parameters=parameters, timeline=timeline)])


def catalog(*records):
    return json.dumps(dict(records=list(records)))


def nist(*entries):
    return ''.join('<div class="news-list-item" id="result-{0}"><strong><a href="/News/2025/{1}" id="short-title-{0}">{2}</a></strong><strong id="news-date-{0}">{3}</strong></div>'.format(n, *e) for n, e in enumerate(entries, 1))


def bsi(*entries):
    return '<table><tr><th>Datum</th><th>Titel</th></tr>'+''.join('<tr>\n<td class="odd">{}</td>\n<td><a href="https://www.bsi.bund.de/{}" title="Artikel">{}</a></td></tr>'.format(*e) for e in entries)+'</table>'


class EntryTest(unittest.TestCase):
    def test_entries_are_complete(self):
        """Jede Empfehlung nennt Datum, Geltung, Einschränkung und eine Quelle bei der Stelle selbst."""
        self.assertEqual(len({e['id'] for e in empfehlungen.ENTRIES}), len(empfehlungen.ENTRIES))
        for e in empfehlungen.ENTRIES:
            self.assertEqual(set(e)-{'nist', 'faellig'}, {'id', 'stelle', 'datum', 'frist', 'fristart', 'titel', 'kurz', 'tun', 'grenzen', 'fuer', 'quellen'}, e['id'])
            self.assertTrue(all(e[k] for k in ('titel', 'kurz', 'tun', 'grenzen', 'fuer', 'quellen')), e['id'])
            self.assertLessEqual(date.fromisoformat(e['datum']), date.fromisoformat(empfehlungen.CHECKED), e['id'])
            self.assertEqual(bool(e['frist']), bool(e['fristart']), e['id'])
            if e['frist']:
                self.assertGreater(e['frist'], e['datum'], e['id'])
            self.assertTrue(all(sources.https(q['url']) == q['url'] for q in e['quellen']), e['id'])
            home = {'NIST': r'https://csrc\.nist\.gov/', 'BSI': r'https://www\.bsi\.bund\.de/'}[e['stelle']]
            self.assertRegex(e['quellen'][0]['url'], home, e['id'])

    def test_order(self):
        """Nahe Fristen, dann Empfehlungen ohne Datum, dann ferne Fristen, zuletzt Abgelaufenes."""
        days = [e['tage'] for e in empfehlungen.overview([], '2027-01-02')['eintraege']]
        self.assertEqual(days[:4], [52, 363, None, None])
        self.assertEqual(days[4:], sorted(days[4:]))
        late = empfehlungen.overview([], '2027-03-01')['eintraege'][-1]
        self.assertEqual((late['id'], late['tage']), ('bsi-p256-zertifikate', -6))

    def test_last_day_still_counts(self):
        of = lambda today: next(e['tage'] for e in empfehlungen.overview([], today)['eintraege'] if e['id'] == 'nist-kurven-2027')
        self.assertEqual([of(d) for d in ('2027-12-30', '2027-12-31', '2028-01-01')], [1, 0, -1])


class CatalogueTest(unittest.TestCase):
    def table(self, *records, today=TODAY):
        return {(', '.join(r['verfahren']), r['umfang'], ', '.join(r['einsatz'])): r for r in empfehlungen.overview(empfehlungen.catalogue(catalog(*records)), today)['plan']}

    def test_groups_same_timeline(self):
        found = self.table(record('ECDH', 'ke-initiate', P256, curve=['P-224', 'P-256']), record('ECMQV', 'ke-initiate', P256, curve=['P-224', 'P-256']), record('ECDSA', 'sign', P256, curve=['P-224', 'P-256']),
                           record('EdDSA', 'sign', P256, curve=['edwards25519']), record('RSASSA-PSS', 'sign', RSA, modulus_bits=dict(gte=2048)))
        self.assertEqual(set(found), {('ECDH, ECMQV', 'P-224, P-256', 'Schlüsselaustausch'), ('ECDSA', 'P-224, P-256', 'Signieren'), ('EdDSA', 'Ed25519', 'Signieren'), ('RSASSA-PSS', 'RSA ab 2048 Bit', 'Signieren')})

    def test_uses_are_never_mixed(self):
        """SHA-1 darf nach NIST schon heute nicht mehr signieren. Mit SHA-224 in einer Zeile sähe es nach 2030 aus."""
        sha1, sha224 = record('SHA-1', 'apply', P256, quantum=False), record('SHA-224', 'apply', P256, quantum=False)
        sha1['status'].append(dict(uses=['sign'], timeline=[dict(status='disallowed')]))
        sha224['status'][0]['uses'].append('sign')
        self.assertEqual(set(self.table(sha1, sha224)), {('SHA-1', '', 'Hashen'), ('SHA-224', '', 'Hashen, Signieren')})
        gone = empfehlungen.overview(empfehlungen.catalogue(catalog(sha1, sha224)), TODAY)['verboten']
        self.assertEqual([(r['verfahren'], r['einsatz'], r['status']) for r in gone], [(['SHA-1'], ['Signieren'], 'disallowed')])

    def test_old_data_is_left_out(self):
        """Das Prüfen alter Signaturen bleibt erlaubt. Stünde es in der Liste, sähe es nach einer zweiten Frist aus."""
        legacy = [P256[0], dict(status='legacy-use', **{'from': '2028-01-01'})]
        self.assertEqual(set(self.table(record('ECDSA', 'sign', P256, curve=['P-256']), record('ECDSA', 'verify', legacy, curve=['P-256']), record('ML-DSA', 'sign', [dict(status='acceptable')], quantum=False))), {('ECDSA', 'P-256', 'Signieren')})

    def test_status_by_day(self):
        plan = empfehlungen.steps(RSA)
        self.assertEqual([empfehlungen.now_and_next(plan, d)['status'] for d in ('2028-12-31', '2029-01-01', '2032-12-31', '2033-01-01')], ['acceptable', 'deprecated', 'deprecated', 'disallowed'])
        self.assertEqual(empfehlungen.end_of(plan), '2032-12-31')
        self.assertIsNone(empfehlungen.now_and_next(plan, '2040-01-01')['danach'])

    def test_unknown_format_is_an_error(self):
        """Ein geänderter Aufbau darf keine falsche Frist zeigen, der alte Stand bleibt dann stehen."""
        gap = [P256[0], dict(status='disallowed', **{'from': '2029-01-01'})]
        twice = record('X', 'sign', P256)
        twice['status'].append(dict(uses=['sign'], timeline=RSA))
        for bad in ('{}', '[]', '{"records":[]}', catalog(record('ML-KEM', 'sign', [dict(status='acceptable')])), catalog(record('X', 'sign', gap)), catalog(record('X', 'sign', [dict(P256[0], status='neu'), P256[1]])),
                    catalog(record('X', 'sign', [dict(P256[0], until='Ende 2027'), P256[1]])), catalog(record('X', 'sign', P256, farbe=['rot'])), catalog(record('X', 'sign', P256, modulus_bits=dict(gt=2048))), catalog(record('X', 'sign', P256, curve='P-256')),
                    catalog(record('X', 'sign', [P256[0], dict(P256[1], until='2029-12-31')])), catalog(twice)):
            with self.assertRaises((ValueError, KeyError, TypeError), msg=bad[:120]):
                empfehlungen.catalogue(bad)

    def test_change_belongs_to_one_algorithm(self):
        """Verschiebt NIST nur ECDSA und nimmt es später zurück, hat sich ECDH nie geändert."""
        late = [dict(P256[0], until='2028-06-30'), dict(P256[1], **{'from': '2028-07-01'})]
        state = []
        for day, plan in (('2025-01-01', P256), ('2025-02-01', late), ('2025-03-01', P256), ('2025-04-01', P256)):
            state = empfehlungen.compare(empfehlungen.catalogue(catalog(record('ECDH', 'ke-initiate', P256, curve=['P-256']), record('ECDSA', 'sign', plan, curve=['P-256']))), state, day)
        self.assertEqual({r['verfahren'][0]: (r['ende'], r['vorher_ende'], r['geaendert']) for r in empfehlungen.overview(state, TODAY)['plan']}, {'ECDH': ('2027-12-31', None, None), 'ECDSA': ('2027-12-31', '2028-06-30', '2025-03-01')})

    def test_change_survives_regrouping(self):
        """NIST kann Kurven beim Verschieben neu aufteilen."""
        early = [dict(P256[0], until='2027-06-30'), dict(P256[1], **{'from': '2027-07-01'})]
        before = empfehlungen.catalogue(catalog(record('ECDSA', 'sign', P256, curve=['P-224', 'P-256'])))
        after = empfehlungen.compare(empfehlungen.catalogue(catalog(record('ECDSA', 'sign', P256, curve=['P-224']), record('ECDSA', 'sign', early, curve=['P-256']))), before, TODAY)
        self.assertEqual({r['umfang']: (r['ende'], r['vorher_ende']) for r in empfehlungen.overview(after, TODAY)['plan']}, {'P-224': ('2027-12-31', None), 'P-256': ('2027-06-30', '2027-12-31')})


class CheckTest(unittest.TestCase):
    """Die geprüften Texte gegen den Katalog. Ändert NIST etwas, darf kein überholtes Datum ohne Hinweis stehen bleiben."""

    def facts(self, change=None):
        """Katalog, zu dem alle Einträge passen. change(Verfahren, Kurve) liefert einen anderen Zeitplan oder False für eine fehlende Angabe."""
        found = []
        for e in empfehlungen.ENTRIES:
            for name, value, use in e.get('nist', dict(angaben=()))['angaben']:
                plan = [['deprecated', None, e['frist']], ['disallowed', '2031-01-01' if e['frist'] == '2030-12-31' else '2028-01-01', None]] if e['nist']['bis'] == 'ende' else empfehlungen.steps(RSA)
                new = change(name, value) if change else None
                if new is not False:
                    found.append(dict(verfahren=name, einsatz=use, wert='' if 'Bit' in value else value, rest=value if 'Bit' in value else '', stufen=new or plan, quanten=True))
        return found

    def entry(self, key, change=None):
        e = next(e for e in empfehlungen.overview(self.facts(change), '2027-01-02')['eintraege'] if e['id'] == key)
        return e['katalog'], e['frist']

    def test_unchanged(self):
        for key, until in (('nist-kurven-2027', '2027-12-31'), ('nist-rsa-2028', '2028-12-31'), ('nist-hash-2030', '2030-12-31')):
            self.assertEqual(self.entry(key), (None, until))

    def test_every_named_algorithm_counts(self):
        early = [['deprecated', None, '2026-12-31'], ['disallowed', '2027-01-01', None]]
        for moved in (('EdDSA', 'Ed25519'), ('ECDH', 'P-256'), ('ECDSA', 'P-224')):
            self.assertEqual(self.entry('nist-kurven-2027', lambda *a: early if a == moved else None), ('datum', '2026-12-31'), moved)

    def test_immediate_ban(self):
        self.assertEqual(self.entry('nist-kurven-2027', lambda n, v: [['disallowed', None, None]] if v == 'P-256' else None), ('verboten', None))

    def test_deprecated_early_is_no_all_clear(self):
        self.assertEqual(self.entry('nist-rsa-2028', lambda n, v: [['deprecated', None, '2032-12-31'], ['disallowed', '2033-01-01', None]] if n == 'RSASSA-PSS' else None), ('veraltet', '2028-12-31'))

    def test_dropped(self):
        self.assertEqual(self.entry('nist-kurven-2027', lambda n, v: False if v == 'Ed25519' else None), ('fehlt', '2027-12-31'))
        self.assertEqual(self.entry('nist-kurven-2027', lambda n, v: [['deprecated', None, None]] if v in ('P-224', 'P-256', 'Ed25519') else None), ('keine', None))


class ListingTest(unittest.TestCase):
    def test_reads(self):
        self.assertEqual(list(sources.nist_news(nist(('a-b', 'Post-Quantum &amp; TLS', 'January 9, 2025')))), [dict(url='https://csrc.nist.gov/News/2025/a-b', title='Post-Quantum & TLS', day='2025-01-09')])
        self.assertEqual(list(sources.bsi_news(bsi(('18.01.2025', 'DE/x_250115.html', 'Update: &#034;Kryptografie&#034;')).encode())), [dict(url='https://www.bsi.bund.de/DE/x_250115.html', title='Update: "Kryptografie"', day='2025-01-18')])

    def test_changed_page_is_an_error(self):
        for read, page in ((sources.nist_news, '<html>Wartung</html>'), (sources.bsi_news, '<table><tr><th>Datum</th></tr></table>'), (sources.nist_news, nist(('a', 'T', '2025-01-09'))), (sources.bsi_news, bsi(('18.01.2025', 'x', 'T')).replace('www.bsi.bund.de', 'boese.example')),
                           (sources.bsi_news, bsi(('31.02.2025', 'x', 'T')))):
            with self.assertRaises(ValueError):
                read(page)

    def test_topic(self):
        for title, wanted in (('Update: Auswirkungen fortschrittlicher KI-Modelle auf Kryptografie', True), ('Cryptographic Algorithm Transition Timelines', True), ('NIST Releases SP 800-38Ar1 ipd for Comments', True), ('TLS | NIST Will Revise SP 800-52 Rev. 2', True),
                              ('Small Business Primer for SP 800-171Ar3', False), ('BSI warnt vor Betrug mit Kryptowährungen', False), ('NIST SP 800-100r1 ipd Released for Comments', False), ('BSI übergibt IT-Sicherheitszertifikate', False)):
            self.assertEqual(bool(empfehlungen.CRYPTO.search(title)), wanted, title)


class GuidanceTest(Base):
    def fetch(self, name, page):
        with patch.object(app, 'document', lambda url, until=None: page):
            app.HANDLERS[name]()

    def test_empty(self):
        found = app.guidance({})
        self.assertEqual((len(found['eintraege']), found['plan'], found['meldungen']), (len(empfehlungen.ENTRIES), [], []))
        self.assertEqual([(q['ok'], q['error']) for q in found['quellen']], [(None, False)]*3)

    def test_updates_count_as_changed(self):
        """Den Rat zu 384 Bit trug das BSI unter der alten Adresse nach. Nur Datum und Überschrift zeigten es an."""
        self.fetch('BSI Meldungen', bsi(('15.01.2025', 'DE/krypto.html', 'Auswirkungen auf Kryptografie')))
        self.assertEqual([m['state'] for m in app.guidance({})['meldungen']], [''], 'Der erste Abruf legt nur den Vergleichsstand an')
        self.fetch('BSI Meldungen', bsi(('20.01.2025', 'DE/neu.html', 'IT-Grundschutz'), ('18.01.2025', 'DE/krypto.html', 'Update: Auswirkungen auf Kryptografie')))
        app.prune()
        self.assertEqual([(m['day'], m['state'], m['krypto']) for m in app.guidance({})['meldungen']], [('2025-01-20', 'new', False), ('2025-01-18', 'changed', True)])

    def test_kept_for_a_year(self):
        """Empfehlungen gelten länger als das Fenster von 30 Tagen."""
        self.fetch('NIST CSRC', nist(('a', 'Alt', 'January 29, 2024'), ('b', 'Noch da', 'February 2, 2024')))
        app.prune()
        self.assertEqual([m['title'] for m in app.guidance({})['meldungen']], ['Noch da'])

    def test_failed_fetch_keeps_the_last_state(self):
        good = catalog(record('ECDSA', 'sign', P256, curve=['P-256']))
        self.fetch(app.TIMELINES, good)
        with self.assertRaises(ValueError):
            self.fetch(app.TIMELINES, '{"records":[]}')
        self.assertEqual([r['ende'] for r in app.guidance({})['plan']], ['2027-12-31'])

    def test_does_not_count_as_attack_news(self):
        """Empfehlungen sind keine Vorfälle und dürfen weder Stufe noch Meldungen verändern."""
        before = (app.query({'filter': 'news'})['total'], app.overview({})['threat']['score'], app.overview({})['changes']['total'])
        self.fetch('BSI Meldungen', bsi(('15.01.2025', 'DE/a.html', 'Ransomware-Angriffe')))
        self.fetch('BSI Meldungen', bsi(('16.01.2025', 'DE/b.html', 'Cyberangriff auf Behörden')))
        app.changed()
        self.assertEqual((app.query({'filter': 'news'})['total'], app.overview({})['threat']['score'], app.overview({})['changes']['total']), before)


class PageTest(unittest.TestCase):
    DATA = None

    @classmethod
    def setUpClass(cls):
        rows = empfehlungen.catalogue(catalog(record('ECDSA', 'sign', P256, curve=['P-256']), record('SHA-1', 'apply', P256, quantum=False)))
        news = [dict(url='https://csrc.nist.gov/News/2026/a', source='NIST CSRC', title='Post-Quantum', day='2026-12-30', state='new', krypto=True), dict(url='https://www.bsi.bund.de/b', source='BSI Meldungen', title='Messe', day='2026-12-29', state='', krypto=False)]
        cls.DATA = dict(empfehlungen.overview(rows, '2027-01-02'), geprueft='2027-01-02', meldungen=news, quellen=[dict(name='NIST CSRC', ok=None, error=True)])

    def run_page(self, script, **more):
        return browser('EM.data=' + json.dumps(self.DATA) + ';page="empfehlungen";' + script, **more)

    def test_next_day(self):
        self.assertEqual(self.run_page("show(['2027-12-31','2028-02-28'].map(nextDay))"), ['2028-01-01', '2028-02-29'])

    def test_task_takes_the_deadline(self):
        found = self.run_page("show(EM.data.eintraege.map(guideTask))")
        by = {t['bezug'][0]['ref'].split()[1]: t for t in found}
        self.assertEqual([(by[k]['faellig'], by[k]['prioritaet']) for k in ('nist-kurven-2027', 'bsi-384-bit', 'nist-rsa-2028')], [('2027-12-31', 'hoch'), ('', 'mittel'), ('2028-12-31', 'mittel')])
        for t in found:
            self.assertLessEqual(len(t['titel']), 200)
            self.assertLessEqual(len(t['empfehlung']), 2000)
            self.assertLessEqual(len(t['beschreibung']), 4000)

    def test_expired_deadline_sets_no_due_date(self):
        self.assertEqual(self.run_page("show(guideTask({...EM.data.eintraege[0],tage:-3}).faellig)"), '')

    def test_cut_off_day_is_too_late(self):
        """Am 23.02.2027 entzieht Microsoft das Vertrauen. Fertig sein muss man am Tag davor."""
        self.assertEqual(self.run_page("const e=EM.data.eintraege.find(e=>e.id==='bsi-p256-zertifikate');show([e.frist,guideTask(e).faellig,dueTag({tage:0}).textContent])"), ['2027-02-23', '2027-02-22', 'Heute'])

    def test_task_says_what_changed(self):
        self.assertIn('NIST nennt für mindestens eines', self.run_page("show(guideTask({...EM.data.eintraege[1],katalog:'datum'}).beschreibung)"))

    def test_long_list_can_be_opened(self):
        found = self.run_page("""EM.alle=true;EM.data.meldungen=Array.from({length:45},(_,i)=>({...EM.data.meldungen[0],url:'https://csrc.nist.gov/News/2026/'+i}));
         const rows=()=>$('emNews').querySelectorAll('li').length;guideDraw();const before=rows();$('emNews').querySelectorAll('button')[0].onclick();show([before,rows()])""")
        self.assertEqual(found, [20, 45])


if __name__ == '__main__':
    unittest.main()
