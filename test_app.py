import gzip
import json
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import app


class FeedTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        db = patch.object(app, 'DB', Path(directory.name) / 'test.db')
        db.start()
        self.addCleanup(db.stop)
        key = patch.object(app.datenbank, 'KEY', Path(directory.name) / 'schluessel' / 'test.key')
        key.start()
        self.addCleanup(key.stop)
        dates = patch.object(app, 'window', return_value=('2025-01-01','2025-01-30'))
        dates.start()
        self.addCleanup(dates.stop)
        app.init()
        app.changed()

    def feed(self, modified, state='Published'):
        cve = dict(id='CVE-2025-1234', published='2025-01-01', lastModified=modified,
                   descriptions=[], vulnStatus=state)
        data = dict(vulnerabilities=[dict(cve=cve)], timestamp=modified, totalResults=1)
        app.ingest('recent', gzip.compress(json.dumps(data).encode()))

    def test_rejection(self):
        self.feed('2025-01-01')
        self.assertIsNone(app.query({})['rows'][0]['score'])
        self.feed('2025-01-02', 'Rejected')
        self.assertEqual(app.query({})['total'], 0)

    def test_kev_merge(self):
        record = dict(cveID='CVE-2025-1234', dateAdded='2025-01-02', vendorProject='Test',
                      product='Product', vulnerabilityName='Title', shortDescription='Text',
                      requiredAction='Update', knownRansomwareCampaignUse='Known')
        data = dict(vulnerabilities=[record], dateReleased='2025-01-02', count=1)
        app.ingest('CISA', json.dumps(data))
        self.assertEqual(app.query({})['counts'], [1,1,0,1,0])
        self.feed('2025-01-01')
        self.assertEqual(app.query({'q':'Product'})['counts'], [1,1,0,1,0])
        self.assertEqual(app.query({'filter':'critical'})['total'], 0)
        self.assertEqual(app.query({'filter':'ransom'})['total'], 1)

    def test_window(self):
        with app.datenbank.connect(app.DB) as db:
            for day in ['2024-12-31','2025-01-01','2025-01-30','2025-01-31']:
                db.execute('INSERT INTO n VALUES(?,?,?,?,?)',(day,day,day,9,'test'))
        self.assertEqual(app.query({'days':'90'})['total'],2)
        app.prune()
        self.assertEqual(app.query({})['total'],2)
        with app.datenbank.connect(app.DB) as db:
            self.assertEqual([r[0] for r in db.execute('SELECT id FROM n ORDER BY id')],['2025-01-01','2025-01-30','2025-01-31'])

    def test_reports(self):
        raw = b"""<rss><channel><item><title>Reported cyberattack</title>
        <link>https://www.bleepingcomputer.com/news/</link>
        <pubDate>Wed, 01 Jan 2025 09:00:00 GMT</pubDate></item></channel></rss>"""
        for data in [raw,raw,raw.replace(b'2025',b'2020').replace(b'Reported',b'Old'),
                     raw.replace(b'https:',b'javascript:').replace(b'Reported',b'Bad')]:
            app.reports('BleepingComputer',data)
        self.assertEqual(app.query({'filter':'news'})['total'],1)
        self.assertEqual(app.query({})['total'],0)

    def test_graph(self):
        self.feed('2025-01-02')
        data = app.query({})
        self.assertEqual(data['daily'],{'2025-01-01':1})
        self.assertEqual(app.query({'filter':'critical'})['daily'],{})

    def test_partial_refresh(self):
        others = {name: Mock() for name in app.HANDLERS if name != 'modified'}
        with patch.object(app,'status',{}), patch.object(app,'fetch',return_value=b''), \
             patch.object(app,'ingest',side_effect=[ValueError('offline'),None]) as ingest, \
             patch.object(app,'needs_backfill',return_value=False), patch.dict(app.HANDLERS,others), \
             patch.object(app,'delta') as delta, patch.object(app,'reports') as reports:
            self.assertTrue(app.start_sync())
            # Der Abruf gibt die Sperre frei, bevor er ganz fertig ist. Sonst liefe er in den nächsten Test hinein.
            for thread in [t for t in threading.enumerate() if t.name == 'Abruf']:
                thread.join(30)
            with app.lock:
                self.assertEqual(app.status['job'],'')
                self.assertEqual(app.status['errors'],{'CISA':'offline'})
                self.assertEqual(ingest.call_count,2)
                delta.assert_called_once()
                self.assertEqual(reports.call_count,len(app.RSS))
                for handler in others.values():
                    handler.assert_called_once()

    def test_map_filter(self):
        with app.datenbank.connect(app.DB) as db:
            db.executemany('INSERT INTO reports VALUES(?,?,?,?,?)',[
                ('Japan and China cyberattack','2025-01-30','https://example.org','News','Angriff'),
                ('Another cyberattack','2025-01-02','https://example.org','News','Angriff')])
        data=app.query({'filter':'news','days':'7','country':'JPN','topic':'Angriff','source':'News'})
        self.assertEqual(data['locations'],{'CHN':1,'JPN':1})
        self.assertEqual(data['located'],1)
        self.assertEqual(app.query({'filter':'news','country':'none'})['total'],1)
        self.assertEqual(app.query({'filter':'news','days':'7','country':'none'})['total'],0)

    def test_score_filter(self):
        self.feed('2025-01-01')
        self.assertEqual(app.query({'score':'none','kev':'no'})['total'],1)
        self.assertEqual(app.query({'score':'7'})['total'],0)
        self.assertEqual(app.query({'score':'none','days':'14'})['total'],0)
