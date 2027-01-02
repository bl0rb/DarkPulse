"""Tests für Parser, Watchlist, Vergleichsstand, Bedrohungsstufe, Bündelung, Webserver und PDF."""
import base64
import datetime as dt
import gzip
import html
import http.client
import io
import json
import os
import re
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import zipfile
import zlib
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

import analysis
import app
import datenbank
import deutsch
import eigene
import empfehlungen
import funktionen
import entra
import hersteller
import ketten
import lieferanten
import ki
import konto
import pdf
import profil
import regeln
import sources
import sprache
import suche
import tafeln
import tenable
import wichtig


class Base(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        for name, value in (('DB', Path(directory.name) / 'test.db'), ('window', lambda: ('2025-01-01', '2025-01-30')),
                            ('status', {'job': '', 'errors': {}, 'notes': {}}),
                            # Ein Indexlauf im Hintergrund träfe sonst die Datenbank des nächsten Tests. Wer den Index prüft, ruft index_run() auf.
                            ('index_soon', app.index_wanted.set)):
            patcher = patch.object(app, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        # Eine Runde genügt im Test, sonst dauerte jede Anmeldung eine halbe Sekunde.
        for module, name, value in ((datenbank, 'KEY', Path(directory.name) / 'schluessel' / 'test.key'), (konto, 'ROUNDS', 1), (app, 'brakes', {})):
            patcher = patch.object(module, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        local = patch.dict(os.environ, {k: '' for k in ('LAGEBILD_ALLOWED_HOSTS', 'LAGEBILD_NUR_LOKAL')}, LAGEBILD_HOST='127.0.0.1')
        local.start()
        self.addCleanup(local.stop)
        app.init()
        app.changed()
        # Nach der Freigabe arbeitet der Abruf noch kurz weiter. Erst danach darf der Ordner verschwinden.
        self.addCleanup(lambda: [t.join(10) for t in threading.enumerate() if t.name == 'Abruf'])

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


# So viel Browser, wie die Skripte der Seite brauchen. $(id) legt fehlende Elemente an, Zeitgeber sammelt „timers“, ohne sie auszulösen,
# und jede Anfrage beantwortet „answer(pfad, optionen)“ mit {status, data}. Ohne Antwort bleibt sie offen.
BROWSER = r"""
const parts=/^[a-z][a-z0-9]*|\.([\w-]+)|\[([\w-]+)(?:="?([^"\]]*)"?)?\]|:not\(([^)]*)\)/gi,camel=k=>k.slice(5).replace(/-(.)/g,(_,c)=>c.toUpperCase())
class Element{
 constructor(tag){Object.assign(this,{tagName:tag.toUpperCase(),childNodes:[],attrs:{},dataset:{},parentNode:null,hidden:false,clientWidth:900,options:[],style:{setProperty(){}}})
  const names=()=>(this.attrs.class||'').split(' ').filter(Boolean),set=list=>{this.attrs.class=list.join(' ')}
  this.classList={contains:n=>names().includes(n),add:n=>set([...new Set([...names(),n])]),remove:n=>set(names().filter(x=>x!==n)),toggle:(n,on=!names().includes(n))=>this.classList[on?'add':'remove'](n)}}
 get children(){return this.childNodes.filter(n=>n instanceof Element)}
 get childElementCount(){return this.children.length}
 get firstElementChild(){return this.children[0]||null}
 get isConnected(){return this===document.body||!!this.fixed||!!this.parentNode?.isConnected}
 get textContent(){return this.childNodes.map(n=>n instanceof Element?n.textContent:n.data).join('')}
 set textContent(v){this.replaceChildren(String(v))}
 get defaultValue(){return this.attrs.value??''}
 get value(){return this.typed??this.defaultValue}
 set value(v){this.typed=String(v)}
 append(...list){for(const n of list)this.insertBefore(n,null)}
 prepend(n){this.insertBefore(n,this.childNodes[0]||null)}
 insertBefore(n,next){if(n instanceof Element)n.remove();else if(typeof n!=='object')n={data:String(n)};this.childNodes.splice(next?this.childNodes.indexOf(next):this.childNodes.length,0,n);n.parentNode=this}
 replaceChildren(...list){for(const n of this.childNodes)n.parentNode=null;this.childNodes=[];this.append(...list)}
 remove(){const p=this.parentNode;if(p){p.childNodes=p.childNodes.filter(n=>n!==this);this.parentNode=null}}
 contains(n){for(;n;n=n.parentNode)if(n===this)return true;return false}
 setAttribute(k,v){this.attrs[k]=String(v)}
 getAttribute(k){return this.attrs[k]??null}
 removeAttribute(k){delete this.attrs[k]}
 toggleAttribute(k,on){on?this.setAttribute(k,''):this.removeAttribute(k)}
 matches(all){return all.split(',').some(one=>{const found=[...one.trim().matchAll(parts)]
  return found.map(f=>f[0]).join('')===one.trim()&&found.every(([text,name,key,want,not])=>name?this.classList.contains(name):key?(v=>v!=null&&(want===undefined||v===want))(key.startsWith('data-')?this.dataset[camel(key)]:this.attrs[key]):not?!this.matches(not):this.tagName===text.toUpperCase())})}
 closest(s){for(let n=this;n;n=n.parentNode)if(n.matches(s))return n;return null}
 querySelectorAll(s){return this.children.flatMap(c=>[...(c.matches(s)?[c]:[]),...c.querySelectorAll(s)])}
 querySelector(s){return this.querySelectorAll(s)[0]||null}
 focus(){document.activeElement=this;this.onfocus?.()}
 addEventListener(){}
 setPointerCapture(){}
 getBoundingClientRect(){return {left:0,top:0,right:0,bottom:0,width:0,height:0}}
 showModal(){this.open=true}
 show(){this.open=true}
 scrollIntoView(){}
 select(){}
 close(){this.open=false;dSeq++}
}
const ids={},stock={},timers=new Map(),define=(name,value)=>Object.defineProperty(globalThis,name,{value,configurable:true,writable:true})
let timerCount=0,answer=()=>new Promise(()=>{})
define('document',{body:new Element('body'),documentElement:new Element('html'),activeElement:null,createElement:t=>new Element(t),createElementNS:(_,t)=>new Element(t),createTextNode:t=>({data:String(t)}),addEventListener(){},querySelector:()=>new Element('div'),querySelectorAll:()=>[],
 getElementById:id=>ids[id]??=Object.assign(new Element('div'),{fixed:true,id})})
define('localStorage',{getItem:k=>stock[k]??null,setItem:(k,v)=>{stock[k]=String(v)},removeItem:k=>{delete stock[k]}});define('sessionStorage',localStorage);stock.sprache='de'
define('location',{hash:'',reload(){},replace(){}});define('CSS',{escape:t=>t});define('HTMLDialogElement',class{closedBy=''})
define('Option',class extends Element{constructor(text,value){super('option');this.append(text);this.value=value}})
define('matchMedia',()=>({matches:true}));define('IntersectionObserver',class{observe(){}});define('getComputedStyle',()=>({fontSize:'14px',columnGap:'10px',gridAutoRows:'20px'}))
define('addEventListener',()=>{});define('removeEventListener',()=>{});define('innerWidth',1200);define('innerHeight',800);define('scrollY',0);define('requestAnimationFrame',()=>0);define('cancelAnimationFrame',()=>{})
define('setTimeout',(run,ms)=>{timers.set(++timerCount,{run,ms});return timerCount});define('clearTimeout',id=>timers.delete(id));define('setInterval',()=>0);define('clearInterval',()=>{})
define('fetch',async(path,options)=>{const {status=200,data={}}=await answer(path,options);return {ok:status<400,status,json:async()=>data}})
define('Intl',Object.assign(Object.create(Intl),{DisplayNames:Intl.DisplayNames,RelativeTimeFormat:Intl.RelativeTimeFormat}))
const rest=()=>new Promise(done=>setImmediate(done)) // Bis alles erledigt ist, was schon beantwortet wurde
"""


def browser(script, settings=None, facts=None, **env):
    """Führt script mit den echten Skripten der Seite aus und liefert, was es an show() übergibt. Ohne node wird der Test übersprungen."""
    if not shutil.which('node'):
        raise unittest.SkipTest('node fehlt')
    files = [(app.ROOT / name).read_text(encoding='utf-8') for name in re.findall(r'src="/(\w+\.js)"', (app.ROOT / 'index.html').read_text(encoding='utf-8')) if name != 'englisch.js']
    # Der eigene Block hält Namen im Test und in den Skripten auseinander.
    # Ohne Angabe ist alles an, was es gibt. facts sagt, was eingerichtet und erlaubt ist.
    start = dict(register=funktionen.REGISTER, data=funktionen.full(settings or funktionen.clean({})), verfuegbar=dict(dict(tenable=True, ki=True, ki_persoenlich=True, verwalter=True), **facts or {}), person=dict(id='0' * 16, name='Test', mail='', admin=(facts or {}).get('verwalter', True), lokal=True), stand='')
    code = '\n'.join(['(async()=>{', BROWSER, "document.getElementById('start').textContent=" + json.dumps(json.dumps(start)), *files, 'const show=v=>{require("fs").writeSync(1,JSON.stringify(v));process.exit()}', '{', script, '}})()'])
    done = subprocess.run(['node', '-'], input=code, capture_output=True, encoding='utf-8', env=dict(os.environ, **env))
    if done.returncode or not done.stdout:
        raise AssertionError(done.stderr[-3000:] or 'show() wurde nicht erreicht')
    return json.loads(done.stdout)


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

    def test_inclusive_end_may_mean_the_whole_branch(self):
        """„Bis 7.6“ meint oft die ganze Reihe 7.6.x. 7.6.3 gilt deshalb nicht als ausgeschlossen."""
        row = ['7.4', '', '7.6', 'affected']
        for default in ('unaffected', 'unknown', 'affected'):
            for value, expected in (('7.6.3', 'moeglich'), ('7.6.0.1', 'moeglich'), ('7.6', 'bestaetigt'), ('7.6.0', 'bestaetigt'), ('7.5.9', 'bestaetigt')):
                self.assertEqual(self.check(value, row, default=default), expected, (default, value))
        for value in ('7.7', '7.60', '8.0.1'):
            self.assertEqual([self.check(value, row, default=d) for d in ('unaffected', 'unknown')], ['nicht'] * 2, value)
        self.assertEqual([self.check(v, ['0', '', '12', 'affected']) for v in ('12.1.3', '12.0.0', '13')], ['moeglich', 'bestaetigt', 'nicht'])
        for expression, value, expected in (('<= 12', '12.1.3', 'moeglich'), ('<= 12', '12.0', 'bestaetigt'), ('<= 12', '13.1', 'nicht'), ('> 1.0, <= 5.4', '5.4.2', 'moeglich'), ('> 1.0, <= 5.4', '5.5', 'nicht'),
                                            ('< 7.6', '7.6.3', 'nicht'), ('>= 7.4, < 7.6', '7.6.3', 'nicht')):
            self.assertEqual(self.check(value, [expression, '', '', 'affected']), expected, (expression, value))
        self.assertEqual(self.check('7.6.3', ['7.4', '7.6', '', 'affected']), 'nicht', 'Eine ausschließende Grenze bleibt genau')
        self.assertEqual(self.check('7.6.3', ['7.4', '', '7.6.0', 'affected']), 'nicht', 'Genauso genau angegeben')

    def test_inclusive_end_with_other_rows(self):
        """Nennt der Datensatz eine Korrektur im selben Zweig, war mit „bis 7.6“ nur 7.6 selbst gemeint."""
        row = ['7.4', '', '7.6', 'affected']
        for more, expected in ((['7.6.1', '', '*', 'unaffected'], 'nicht'), (['7.6.1', '', '', 'unaffected'], 'nicht'), (['7.0', '7.6.2', '', 'affected'], 'nicht'), (['7.6.5', '', '*', 'unaffected'], 'moeglich'),
                               (['7.7', '', '*', 'unaffected'], 'moeglich'), (['7.0', '7.5.2', '', 'affected'], 'moeglich'), (['7.6.0', '', '7.6.0', 'unaffected'], 'moeglich')):
            for default in ('unaffected', 'unknown'):
                self.assertEqual(self.check('7.6.3', row, more, default=default), expected, (more, default))
        self.assertEqual(self.check('7.6.3', row, ['5.0', '', '*', 'unaffected']), 'moeglich', 'Der später beginnende Bereich gilt')
        # Eine Korrektur schließt nur den eigenen Zweig. 12.4.1 ist älter als 12.4.3, auch wenn 12.0.5 kleiner ist.
        for one, two in ((['12.0.5', '', '', 'unaffected'], ['12.4.3', '', '', 'unaffected']), (['12.0.5', '12.1', '', 'unaffected'], ['12.4.3', '12.5', '', 'unaffected'])):
            for default in ('unaffected', 'unknown'):
                self.assertEqual([self.check(v, ['0', '', '12', 'affected'], one, two, default=default) for v in ('12.4.1', '12.0.6', '12.4.4')], ['moeglich', 'nicht', 'nicht'], default)
        self.assertEqual(self.check('7.6.3', row, ['5.0', '', '*', 'unaffected'], ['1.0', '9.0', '', 'affected']), 'moeglich')
        self.assertEqual(self.check('7.6.3', row, ['0', '7.5', '', 'affected'], ['0', '8.1', '', 'affected']), 'moeglich', 'Auch nicht über die Korrektur eines anderen Zweigs')
        self.assertEqual(self.check('7.6.3', row, ['7.7', '', '*', 'unaffected'], default='affected'), 'moeglich', 'Auch nicht bestätigt')
        # „Nicht betroffen bis 7.6“ lässt nur dort etwas offen, wo sonst alles als betroffen gilt.
        rows = [['7.0', '7.5', '', 'affected'], ['7.5', '', '7.6', 'unaffected']]
        self.assertEqual([self.check('7.6.3', *rows, default=d) for d in ('unaffected', 'unknown', 'affected')], ['nicht', 'nicht', 'moeglich'])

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

    def test_several_windows_builds_in_one_record(self):
        data = json.dumps(dict(default='unaffected', ranges=[['10.0.22621.0', '10.0.22621.5000', '', 'affected'], ['10.0.22631.0', '10.0.22631.5000', '', 'affected']], complete=True))
        find = lambda version: analysis.match_product(dict(vendor='Microsoft', product='Windows 11', version=version), 'Microsoft', 'Windows 11', data)
        self.assertEqual([find(v)[0] for v in ('10.0.22621.4000', '10.0.22631.4000', '10.0.22631.5000')], ['bestaetigt', 'bestaetigt', 'nicht'])
        self.assertEqual(find('10.0.26100.100'), ('nicht', 'Betrifft eine andere Windows-Ausgabe (Build 10.0.22621, 10.0.22631)'))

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

    def test_cpe_update_is_not_the_release(self):
        """„16.0:beta1“ betrifft nur die Beta, nicht die fertige 16.0."""
        def ranges(criteria):
            return sources.cpe([dict(nodes=[dict(cpeMatch=[dict(vulnerable=True, criteria='cpe:2.3:a:x:y:' + criteria + ':*:*:*:*:*:*')])])])[0][2]
        for criteria, value, expected, shown in (('16.0:beta1', '16.0', 'moeglich', '16.0 beta1'), ('22.4:r1', '22.4', 'moeglich', '22.4 r1'), ('2019:cumulative_update_13', '2019', 'moeglich', '2019 cumulative update 13'),
                                                 ('-:sp1', '6.1', 'moeglich', '* sp1'), ('*:1', '1', 'moeglich', '* 1'), ('16.0:*', '16.0', 'bestaetigt', '16.0'), ('16.0:-', '16.0', 'bestaetigt', '16.0')):
            data = ranges(criteria)
            self.assertEqual((analysis.check_version(data, value)[0], analysis.describe(json.loads(data)['ranges'])), (expected, shown), criteria)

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

    def test_domain_with_umlaut(self):
        for value in ('bäder-süd.de', 'https://www.Bäder-Süd.de/', 'xn--bder-sd-5wa5t.de'):
            self.assertEqual(sources.domain(value), eigene.domain('bäder-süd.de'), value)
        for value in ('Müller GmbH', 'Dr. Müller', 'ü' * 80 + '.de', 'a..b', ''):
            self.assertEqual(sources.domain(value), '', value)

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

    def test_msrc_drops_half_characters(self):
        doc = dict(Vulnerability=[dict(CVE='CVE-2026-1000', Notes=[dict(Type=8, Value='Microsoft')], Remediations=[dict(Type=2, Description=dict(Value='Hinweis \ud83d'), FixedBuild='10.0\ud83d')])])
        self.assertEqual(sources.msrc(json.dumps(doc))[0]['actions'][0][1], 'Hinweis (Build 10.0)')

    def test_half_characters_in_packages_and_cpe(self):
        note = dict(ghsa_id='GHSA-1', cve_id='CVE-2026-1000', summary='x', html_url='https://github.com/advisories/GHSA-1', published_at='2026-01-01T00:00:00Z', updated_at='2026-01-01T00:00:00Z',
                    vulnerabilities=[dict(package=dict(name='paket\ud83d', ecosystem='npm'), first_patched_version='1.2\ud83d')])
        self.assertEqual(sources.github(json.dumps([note]))[0]['actions'][0][2], 'paket (npm): korrigiert ab 1.2')
        self.assertEqual(sources.cpe([dict(nodes=[dict(cpeMatch=[dict(vulnerable=True, criteria='cpe:2.3:a:firma\ud83d:werk\ud83d:1.0:*:*:*:*:*:*:*')])])])[0][:2], ('Firma', 'werk'))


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

    def test_plan_names_what_is_due(self):
        """Der Kreis in der Oberfläche zeigt genau die Quellen, die in diesem Lauf an der Reihe sind."""
        seen = []
        def handler():
            seen.append((app.status['job'], list(app.status['plan'])))
        with patch.object(app, 'SOURCES', ['FIRST EPSS', 'Cisco']), patch.dict(app.HANDLERS, {'FIRST EPSS': handler, 'Cisco': handler}):
            with app.database() as db:
                app.track(db, 'FIRST EPSS', {})
            for auto in (True, False):
                self.assertTrue(app.start_sync(auto))
                with app.lock:
                    pass
        self.assertEqual(seen, [('Cisco', ['Cisco', 'Auswertung']), *((name, ['FIRST EPSS', 'Cisco', 'Auswertung']) for name in ('FIRST EPSS', 'Cisco'))])
        self.assertEqual(app.query({})['plan'], ['FIRST EPSS', 'Cisco', 'Auswertung'])

    def test_every_source_has_a_ring(self):
        stages = re.search(r'const STAGES=.*?\n(?=const)', (app.ROOT / 'app.js').read_text(encoding='utf-8'), re.S).group()
        self.assertEqual([name for name in (*app.SOURCES, app.SCAN, app.REVIEW) if name not in app.RSS and repr(name) not in stages], [])

    def test_rings_show_every_source(self):
        """Der Kreis im Seitenkopf zeigt je Quelle ein Stück: fertig, gerade dran oder gescheitert, und in der Mitte die Zahl."""
        self.assertIn('id="rings"', (app.ROOT / 'index.html').read_text(encoding='utf-8'))
        seen = browser("""
         const part=name=>{const set=new Set(['part']);return {dataset:{name},style:{setProperty(){}},classList:{contains:c=>set.has(c)},setAttribute:(_,v)=>{set.clear();v.split(' ').forEach(c=>set.add(c))},get cls(){return [...set].slice(1).join(' ')}}}
         let parts=[];const box=$('rings'),texts={'.count':{},'.of':{}}
         drawRings=plan=>{parts=plan.map(part)}
         box.querySelectorAll=s=>s==='.part'?parts:[];box.querySelector=s=>texts[s]
         box.classList.contains=c=>(box.className||'').split(' ').includes(c)
         const look=()=>({box:box.className,parts:parts.map(p=>p.dataset.name+':'+p.cls),text:texts['.count'].textContent+texts['.of'].textContent})
         const sources=['CISA','Cisco','TED'],seen=[]
         state={fetches:[{source:'CISA',error:'alt'}],tenable:{active:true}}
         rings({sources,errors:{},plan:[]},false);seen.push(look())
         rings({sources,errors:{CISA:'Grund'},plan:['CISA','Cisco','Auswertung'],job:'Cisco'},true);seen.push(look())
         rings({sources,errors:{CISA:'Grund'},plan:['CISA','Cisco','Auswertung'],job:''},false);seen.push(look())
         show(seen)""")
        self.assertEqual(seen, [
            dict(box='', parts=['CISA:done bad', 'Cisco:done', 'TED:done', 'Tenable:done', 'Auswertung:done'], text='5/ 5'),
            dict(box='busy', parts=['CISA:done bad', 'Cisco:run', 'Auswertung:'], text='1/ 3'),
            dict(box='over failed', parts=['CISA:done bad', 'Cisco:done', 'Auswertung:done'], text='3/ 3')])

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

    def test_provider_limit_counts_failures(self):
        calls = []

        def broken(name):
            calls.append(name)
            raise app.FetchError('HTTP 429', 429)

        def run(*modes):
            for auto in modes:
                self.assertTrue(app.start_sync(auto))
                with app.lock:
                    pass
        with patch.object(app, 'SOURCES', ['ransomware.live', 'Cisco']), patch.dict(app.HANDLERS, {n: lambda n=n: broken(n) for n in ('ransomware.live', 'Cisco')}), patch('builtins.print'):
            run(True, True)
            self.assertEqual(app.status['errors'], {'ransomware.live': 'HTTP 429', 'Cisco': 'HTTP 429'})
            run(False, False)
            self.assertEqual((calls.count('ransomware.live'), calls.count('Cisco')), (1, 4), 'Nur wer Abrufe begrenzt, bekommt auch nach einem Fehler Ruhe')
            note = app.status['notes']['ransomware.live']
            self.assertEqual(note, 'Letzter Abruf gescheitert, der Anbieter erlaubt höchstens einen Abruf in 30 Minuten')
            self.assertNotEqual(sprache.english(note), note)
            self.assertEqual(self.sql("SELECT ok,error FROM fetches WHERE source='ransomware.live'"), [(None, 'HTTP 429')])
            self.sql("UPDATE fetches SET tried=?", app.now(-31))
            run(True)
            self.assertEqual(calls.count('ransomware.live'), 2, 'Danach wird wieder gefragt')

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

    def test_old_records_count_as_read(self):
        record = lambda key, day: json.dumps(dict(cveMetadata=dict(cveId=key, state='PUBLISHED', datePublished=day), containers=dict(cna=dict(descriptions=[]))))
        out = io.BytesIO()
        with zipfile.ZipFile(out, 'w') as z:
            for n in range(5):
                z.writestr('CVE-2020-100{}.json'.format(n), record('CVE-2020-100{}'.format(n), '2020-01-01'))
            z.writestr('CVE-2025-1000.json', '{}')
        found = app.read_archive(out.getvalue())
        self.assertEqual((found, len(found.bad)), ([], 1), 'Lesbar, nur zu alt')

    def test_broken_record_in_the_day_archive(self):
        def archive(*records):
            out = io.BytesIO()
            with zipfile.ZipFile(out, 'w') as z:
                for key, extra in records:
                    z.writestr(key + '.json', extra if isinstance(extra, str) else json.dumps(dict(
                        cveMetadata=dict(dict(cveId=key, state='PUBLISHED', datePublished='2025-01-10T00:00:00Z'), **extra), containers=dict(cna=dict(descriptions=[dict(lang='en', value='x')])))))
            return out.getvalue()
        release = json.dumps(dict(published_at='x', assets=[dict(name='a_delta_CVEs_b', browser_download_url='https://github.com/CVEProject/cvelistV5/releases/download/x.zip')]))
        good = [('CVE-2025-100' + str(i), {}) for i in range(3)]
        archives = {'2025-01-28': archive(*good, ('CVE-2025-1008', '{"cveMetadata": {}}'), ('CVE-2025-1009', '{kaputt')), '2025-01-29': archive(*good)}

        def fetch(url, *_, **__):
            return release if url == app.RELEASE else next((raw for day, raw in archives.items() if day in url), archive())
        self.nvd(dict(id='CVE-2025-1009'))
        day = "SELECT value FROM meta WHERE key='cvelist_day'"
        with patch.object(app, 'missing_days', return_value=['2025-01-27', '2025-01-28', '2025-01-29']), patch.object(app, 'fetch', fetch), patch('builtins.print'):
            app.delta()
            self.assertEqual(self.sql(day), [('2025-01-29',)], 'Der Tag gilt als gelesen')
            self.assertEqual([r[0][-1] for r in self.sql('SELECT id FROM n ORDER BY id')], ['0', '1', '2', '9'], 'Unlesbares löscht nichts')
            self.assertEqual(app.status['notes'], {'CVE List': '2 Einträge nicht lesbar'})
            self.sql("UPDATE meta SET value='2025-01-27' WHERE key='cvelist_day'")
            for broken in (archive(*good, *((k + '1', '{}') for k, _ in good)), archive(('CVE-2025-1000', '{}')), archive(*good)[:-30]):
                archives['2025-01-29'] = broken
                with self.assertRaises((ValueError, zipfile.BadZipFile)):
                    app.delta()
                self.assertEqual(self.sql(day), [('2025-01-27',)], 'Ein geändertes Format oder beschädigtes Archiv fällt weiter auf')

    def cve_list(self, **cna):
        """Ein Abruf der CVE List mit einem einzigen Datensatz."""
        out = io.BytesIO()
        with zipfile.ZipFile(out, 'w') as z:
            z.writestr('CVE-2025-1000.json', json.dumps(dict(cveMetadata=dict(cveId='CVE-2025-1000', state='PUBLISHED', datePublished='2025-01-10T00:00:00Z', dateUpdated='2025-01-10T12:00:00.000Z'),
                                                             containers=dict(cna=dict(dict(descriptions=[dict(lang='en', value='Text')]), **cna)))))
        release = json.dumps(dict(published_at='x', assets=[dict(name='a_delta_CVEs_b', browser_download_url='https://github.com/CVEProject/cvelistV5/releases/download/x.zip')]))
        with patch.object(app, 'missing_days', return_value=[]), patch.object(app, 'fetch', side_effect=lambda url, *_: release if url == app.RELEASE else out.getvalue()):
            app.delta()

    def test_first_nvd_record_always_counts(self):
        """Die CVE List führt eine eigene Uhr. Ihr Zeitstempel darf den Score der NVD nicht verdrängen."""
        for seen in ('2025-01-10T11:00:00.000', '2025-01-10T12:00:00.000'):
            self.sql('DELETE FROM n')
            self.cve_list()
            self.assertEqual(self.sql('SELECT score FROM n'), [(None,)])
            self.nvd(dict(id='CVE-2025-1000', lastModified=seen, metrics=self.score(9.8), affected=self.product('Muster', 'Produkt', span('1.0', '2.0'))))
            self.cve_list()
            self.assertEqual(self.sql('SELECT score,modified FROM n'), [(9.8, seen)])
            self.nvd(dict(id='CVE-2025-1000', lastModified='2025-01-10T10:00:00.000', metrics=self.score(5)))
            self.assertEqual(self.sql('SELECT score FROM n'), [(9.8,)], 'Ein älterer Stand der NVD zählt weiter nicht')

    def test_cves_from_before_the_update_catch_up(self):
        self.nvd(dict(id='CVE-2025-1001', lastModified='2025-01-10T12:00:00.000'))
        self.sql("INSERT INTO n VALUES('CVE-2025-1000','2025-01-10','2025-01-10T12:00:00.000Z',NULL,'x')")
        self.sql("INSERT OR REPLACE INTO meta VALUES('nvd_complete','x')")
        app.init()
        self.assertEqual(self.sql("SELECT id,modified FROM n ORDER BY id"), [('CVE-2025-1000', ''), ('CVE-2025-1001', '2025-01-10T12:00:00.000')])
        self.assertTrue(app.needs_backfill(), 'Der nächste Abruf holt das ganze Zeitfenster nach')
        self.sql("INSERT OR REPLACE INTO meta VALUES('nvd_complete','x')")
        app.init()
        self.assertEqual(self.sql("SELECT value FROM meta WHERE key='nvd_complete'"), [('x',)], 'Nur einmal')

    def test_half_characters_stop_no_source(self):
        """Ein mitten im Emoji gekürzter Text ist gültiges JSON, ließe sich aber nicht speichern."""
        texts = dict(descriptions=[dict(lang='en', value='abc \ud83d')])
        product = self.product('Muster', 'Produkt', dict(version='1.0\ud83d', lessThan='2.0\ud83d', status='affected', changes=[dict(at='1.5\ud83d', status='unaffected')]))
        stored = 'SELECT description,data FROM n JOIN affected ON cve=id'
        self.cve_list(affected=product[0]['affectedData'], **texts)
        first = self.sql(stored)
        self.assertEqual((first[0][0], json.loads(first[0][1])['ranges']), ('abc ', [['1.0', '1.5', '', 'affected'], ['1.5', '2.0', '', 'unaffected']]))
        self.sql('DELETE FROM n')
        self.sql('DELETE FROM affected')
        self.nvd(dict(id='CVE-2025-1000', affected=product, **texts))
        self.assertEqual(self.sql(stored), first)
        app.ingest('CISA', json.dumps(dict(vulnerabilities=[dict(dict.fromkeys(('vendorProject', 'product', 'vulnerabilityName', 'shortDescription', 'requiredAction', 'knownRansomwareCampaignUse'), 'x\ud83d'),
                                                                 cveID='CVE-2025-1000', dateAdded='2025-01-20')], dateReleased='x', count=1)))
        self.assertEqual(self.sql('SELECT product,title,summary,action FROM k'), [('x x', 'x', 'x', 'x')])
        self.assertEqual(self.sql('SELECT product,title,action FROM catalog'), [('x x', 'x', 'x')])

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

    def test_missing_month_keeps_its_cases(self):
        """Am Monatsanfang darf die Datei fehlen. Schon gespeicherte Fälle dieses Monats ersetzt dann nichts."""
        missing = set()

        def fetch(url, *_):
            month = url[-7:].replace('/', '-')
            if month in missing:
                raise app.FetchError('HTTP 404', 404)
            return json.dumps([dict(victim='Fall ' + month, group='g', discovered='2025-02-01T00:00:00Z', attackdate=month + '-01', url='https://www.ransomware.live/id/' + month)])
        with patch.object(app, 'window', lambda: ('2025-01-04', '2025-02-02')), patch.object(app, 'fetch', fetch), patch.object(app.time, 'sleep'):
            app.ransomware_live()
            missing.add('2025-02')
            app.ransomware_live()
        self.assertEqual({r[0] for r in self.sql('SELECT period FROM claims')}, {'2024-12', '2025-01', '2025-02'})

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

    def test_slow_clock_deletes_nothing_recent(self):
        """Ein Rechner ohne Uhr startet womöglich mit einem alten Datum. Was danach kommt, holt später kein Abruf nach."""
        self.nvd(*(dict(id='CVE-2025-10{:02}'.format(day), published='2025-01-{:02}'.format(day), metrics=self.score(9.8)) for day in range(1, 31)))
        app.store_advisories('Fortinet', [self.advisory('FG-1', '2025-01-28')])
        app.reports('BleepingComputer', NewSourceTest.feed(self, ('Cyberattack on hospital', 'https://www.bleepingcomputer.com/1', 'Tue, 28 Jan 2025 09:00:00 GMT', '')))
        app.store_claims('RansomLook', [dict(id='1', source='RansomLook', victim='Firma', domain='', grp='g', sector='', country='DEU', discovered='2025-01-28T00:00:00Z', url='', press='', period='')])
        self.sql("INSERT INTO k VALUES('CVE-2025-1029','2025-01-29','P','T','S','A',0)")
        self.sql("INSERT INTO breaches(id,title,added,accounts,data) VALUES('B','B','2025-01-28T00:00:00Z',5,'')")
        tables = ('n', 'k', 'advisories', 'reports', 'report_meta', 'claims', 'breaches', 'links')
        before = {t: self.sql('SELECT count(*) FROM ' + t) for t in tables}
        with patch.object(app, 'window', lambda: ('2024-12-17', '2025-01-15')), patch.object(app, 'deliver_soon'):
            app.evaluate()
            for path in ('/overview', '/data', '/ransomware', '/history', '/risiken', '/radar', '/verlauf', '/briefings', '/hinweise', '/akteure'):
                app.API[path]({})
        self.assertEqual({t: self.sql('SELECT count(*) FROM ' + t) for t in tables}, before)
        with patch.object(app, 'window', lambda: ('2025-01-20', '2025-02-18')):
            app.prune()
        self.assertEqual(self.sql('SELECT min(pub),count(*) FROM n'), [('2025-01-20', 11)], 'Altes verschwindet weiterhin')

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

    def test_version_keeps_the_rating(self):
        app.watch_add(dict(vendor='Fortinet', product='FortiOS', version=''))
        app.watch_add(dict(vendor='Cisco', product='ASA', version='9.16'))
        number = self.sql("SELECT id FROM watch WHERE vendor='Fortinet'")[0][0]
        app.watch_rate(dict(id=number, weight=100, category='Netzwerkkomponente'))
        app.watch_add(dict(id=number, vendor='Fortinet', product='FortiOS', version='7.4.3'))
        self.assertEqual(self.sql("SELECT id,product,version,weight,category FROM watch WHERE vendor='Fortinet'"), [(number, 'FortiOS', '7.4.3', 100, 'Netzwerkkomponente')])
        self.assertEqual(self.ids(watch='confirmed'), {'CVE-2025-1000'}, 'Der Abgleich gilt sofort für die neue Version')
        for bad in (dict(id=number, vendor='Cisco', product='ASA', version='9.16'), dict(id=99, vendor='A'), dict(id=True, vendor='A'), dict(id='1', vendor='A')):
            with self.assertRaises(ValueError, msg=str(bad)):
                app.watch_add(bad)
        self.assertEqual(self.sql('SELECT count(*) FROM watch'), [(2,)])

    def test_suggestions(self):
        block = (app.ROOT / 'app.js').read_text(encoding='utf-8').split('const SUGGEST={')[1].split('}\n')[0]
        groups = [g.split(',') for g in re.findall(r":'([^']*)'", block)]
        self.assertEqual(len(groups), 8)
        self.assertGreaterEqual(len({e for g in groups for e in g}), 90)
        for group in groups:
            self.assertEqual(len(group), len(set(group)))
            for entry in group:
                vendor, product = entry.split('|')
                self.assertTrue(analysis.norm(vendor) and vendor == vendor.strip() and product == product.strip(), entry)

    def catalogue(self, *vendors):
        entries = [app.vendor_entry(*v) for v in vendors]
        patcher = patch.object(app, 'catalogue', lambda: ('2026-12-28', entries))
        patcher.start()
        self.addCleanup(patcher.stop)
        self.sql('DELETE FROM affected')
        app.changed()

    def found(self, q, **more):
        return [(v['name'], [p for p, _ in v['products']]) for v in app.vendors(dict(more, q=q))['vendors']]

    def test_vendor_search(self):
        self.catalogue(('Microsoft', 900, 2026, {'Windows Server 2022': 500, 'Exchange Server': 90, 'Office': 80}), ('Cisco', 700, 2026, {'IOS': 90, 'IOS XE': 80, 'ASA': 30}, ('cisco systems',)),
                       ('D-Link', 300, 2026, {'DIR-816': 9}), ('Exchange Project', 3, 2008, {'Exchange': 3}), ('Francisco Burzi', 99, 2008, {'PHP-Nuke': 9}))
        self.assertEqual([v[0] for v in self.found('')], ['Microsoft', 'Cisco', 'D-Link', 'Francisco Burzi', 'Exchange Project'])
        self.assertEqual(self.found('cisco asa'), [('Cisco', ['ASA'])])
        self.assertEqual(self.found('exch')[0], ('Microsoft', ['Exchange Server']))
        self.assertEqual([v[0] for v in self.found('cisco')], ['Cisco', 'Francisco Burzi'])
        self.assertEqual(self.found('dlink'), self.found('D-Link'))
        self.assertEqual(self.found('ios')[0], ('Cisco', ['IOS', 'IOS XE']))
        self.assertEqual((self.found('gibt es nicht'), self.found('???')), ([], []))
        self.assertEqual([v[0] for v in self.found('', offset='3')], ['Francisco Burzi', 'Exchange Project'])
        self.assertEqual(len(self.found('', offset='-1')), 5)

    def test_vendor_products_limited(self):
        self.catalogue(('Viel', 99, 2026, {'Produkt {}'.format(i): i+1 for i in range(30)}))
        first = app.vendors({'q': 'viel'})['vendors'][0]
        self.assertEqual((len(first['products']), first['more'], first['products'][0]), (8, 22, ('Produkt 29', 30)))
        self.assertEqual(len(app.vendors({'q': 'viel', 'all': 'Viel'})['vendors'][0]['products']), 30)

    def test_vendor_list_grows(self):
        """Neue Hersteller und Produkte aus den laufenden Abrufen ergänzen die mitgelieferte Liste ohne Doppel."""
        self.catalogue(('Fortinet', 1200, 2025, {'FortiOS': 500}), ('D-Link', 300, 2024, {'DIR-816': 9}))
        for cve, vendor, product in (('1', 'Fortinet, Inc.', 'FortiOS'), ('2', 'Fortinet', 'Fortinet FortiOS'), ('3', 'Fortinet', 'FortiNeu Software'), ('4', 'Neue Firma', 'Ding'), ('5', '', 'Y'),
                                     ('6', 'dlink', 'dir-816_firmware'), ('7', '!!!', 'Z'), ('8', 'Lang', 'x' * 90)):
            self.sql("INSERT INTO affected VALUES(?,?,?,'{}')", cve, vendor, product)
        self.sql("INSERT INTO n VALUES('6','2025-01-10','',5,'')")
        app.changed()
        data = {v['name']: v for v in app.vendors({})['vendors']}
        self.assertEqual({n: [p for p, _ in v['products']] for n, v in data.items()}, {'Fortinet': ['FortiOS', 'FortiNeu'], 'D-Link': ['DIR-816'], 'Neue Firma': ['Ding'], 'Lang': []})
        self.assertEqual((data['Fortinet']['count'], data['D-Link']['last'], data['Neue Firma']['count']), (1200, 2025, 1), 'Das Jahr ist das der Veröffentlichung')

    def test_form_help(self):
        self.catalogue(('Synology', 90, 2026, {'DiskStation Manager': 5}, (), {'DiskStation Manager': 'dsm'}), ('Fortinet', 9, 2026, {'FortiOS': 5, 'FortiManager': 2}), ('Not Fortinet', 4, 2026, {'X': 1}), ('Andere', 50, 2026, {'Forti-Plugin': 3}))
        self.assertEqual(app.products({'q': 'forti'}), {'names': ['Fortinet', 'Not Fortinet']})
        self.assertEqual(app.products({'vendor': 'fortinet, Inc.'}), {'names': ['FortiOS', 'FortiManager']})
        self.assertEqual(app.products({'vendor': 'Fortinet', 'q': 'mana'}), {'names': ['FortiManager']})
        self.assertEqual(app.products({'vendor': 'Unbekannt'}), {'names': []})
        self.assertEqual((app.products({'vendor': 'Synology', 'q': 'DSM'}), self.found('synology dsm')), ({'names': ['DiskStation Manager']}, [('Synology', ['DiskStation Manager'])]))

    def test_history(self):
        data = app.history({})
        years = [y for y in data['years'] if y != 'alle']
        self.assertEqual((years[0], years), ('1999', [str(y) for y in range(1999, int(years[-1]) + 1)]))
        for i in range(5):
            self.assertEqual(sum(data['years'][y]['levels'][i] for y in years), data['years']['alle']['levels'][i])
        self.assertGreater(sum(data['years']['alle']['levels']), 400000)
        cisco = app.history({'vendor': 'cisco systems, inc.'})
        self.assertEqual((cisco['vendor'], dict(data['years']['alle']['vendors'])['Cisco']), ('Cisco', sum(cisco['years'].values())))
        self.assertEqual((app.history({'vendor': 'gibt es nicht'}), app.history({'vendor': '???'})), ({'vendor': '', 'years': {}},) * 2)

    def test_shipped_vendor_list(self):
        """Jeder Name der mitgelieferten Liste muss sich eintragen lassen und den eigenen Hersteller treffen."""
        stand, entries = app.catalogue()
        self.assertRegex(stand, r'^\d{4}-\d\d-\d\d$')
        self.assertGreater(len(entries), 20000)
        self.assertEqual(len({v['name'].lower() for v in entries}), len(entries))
        for v in entries:
            for name in (v['name'], *v['products']):
                self.assertTrue(name == ' '.join(name.split()) and len(name) <= 80 and analysis.norm(name) and not re.search(r'[\x00-\x1f\x7f]', name), name)
            for other in v['names']:  # Auch die zusammengeführten Schreibweisen muss der Eintrag treffen, sofern sie eindeutig sind.
                if other in analysis.SPELLINGS:
                    self.assertTrue(analysis.vendor_hit({'vendor': v['name']}, other, ''), (v['name'], other))
        names = set().union(*(v['joined'] for v in entries))
        for vendor in ('Microsoft', 'Cisco', 'Fortinet', 'Sophos', 'D-Link', 'Synology', 'VMware', 'Red Hat', 'SAP', 'QNAP', 'Veeam', 'Zoom', 'Siemens', 'Philips'):
            self.assertIn(analysis.joined(analysis.norm(vendor)), names)

    def test_joined_vendor_spelling(self):
        data = '{"ranges":[],"default":"unknown","complete":false}'
        for mine, theirs in (('D-Link', 'dlink'), ('dlink', 'D-Link'), ('Juniper Networks', 'Juniper'), ('OpenText', 'OpenText™'), ('Notepad++', 'notepad-plus-plus')):
            self.assertIsNotNone(analysis.match_product({'vendor': mine, 'product': '', 'version': ''}, theirs, 'X', data), (mine, theirs))
        app.catalogue()
        for mine, theirs in (('Foxit', 'Foxitsoftware'), ('F5', 'F5 Networks, Inc.'), ('Check Point', 'Check Point Software Technologies, Ltd.')):
            self.assertIsNotNone(analysis.match_product({'vendor': mine, 'product': '', 'version': ''}, theirs, 'X', data), (mine, theirs))
        for mine, theirs, product in (('Sun', 'Sunnet', 'X'), ('LOGITEC', 'Logitech', 'CollabOS'), ('Fox-IT', 'Foxit', 'Foxit PDF Reader'), ('Foxit', 'Fox-IT', 'DataDiode'), ('Digital', 'Western Digital', 'My Cloud'),
                                      ('UI', 'HCL', 'BigFix UI'), ('NVIDIA', 'Red Hat', 'Enterprise Linux for NVIDIA 26'), ('Atlassian', 'sooperset', 'mcp-atlassian')):
            self.assertIsNone(analysis.match_product({'vendor': mine, 'product': '', 'version': ''}, theirs, product, data), (mine, theirs))
        self.assertIsNotNone(analysis.match_product({'vendor': 'Cisco', 'product': '', 'version': ''}, '', 'Cisco ASA', data), 'Ohne Hersteller zählt der Produkttext')

    def test_initials_do_not_weaken_a_hit(self):
        data = json.dumps(dict(default='unaffected', ranges=[['9.0', '9.18.4', '', 'affected']], complete=True))
        find = lambda product: analysis.match_product(dict(vendor='Cisco', product=product, version='9.16.1'), 'Cisco', 'Cisco Adaptive Security Appliance (ASA) Software', data)[0]
        self.assertEqual((find('ASA'), find('Adaptive Security Appliance')), ('bestaetigt', 'bestaetigt'))

    def test_product_core(self):
        for name, core in (('Adaptive Security Appliance (ASA) Software', 'Adaptive Security Appliance'), ('dir-816_firmware', 'dir-816'), ('Windows Server 2025 (Server Core installation)', 'Windows Server 2025'), ('Software', 'Software'), ('Firmware', 'Firmware')):
            self.assertEqual(analysis.product_core(name), core)

    def test_realistic_entries(self):
        data = '{"ranges":[],"default":"unknown","complete":false}'
        app.catalogue()
        hit = lambda mine, theirs, product: analysis.match_product({'vendor': mine, 'product': '', 'version': ''}, theirs, product, data) is not None
        for mine, theirs, product in (('Tomcat', 'Apache Software Foundation', 'Apache Tomcat'), ('SharePoint', 'Microsoft', 'Microsoft SharePoint Server 2019'), ('Keycloak', 'Red Hat', 'Red Hat build of Keycloak 26.4'), ('StellarWP', 'Liquid Web / StellarWP', 'GiveWP'),
                                      ('BD', 'Becton, Dickinson and Company (BD)', 'Pyxis'), ('Palo Alto Networks', 'CyberArk Software, a Palo Alto Networks Company', 'X'), ('TPLink', 'TP-Link Systems Inc.', 'Archer'), ('Epson', 'Seiko Epson', 'X'),
                                      ('VMware', 'Spring by VMware', 'X'), ('WAGO', 'CODESYS', 'Control for WAGO Touch Panels 600 SL'), ('HDF', 'The HDF Group', 'HDF5')):
            self.assertTrue(hit(mine, theirs, product), (mine, theirs))
        self.assertFalse(hit('Hitachi Vantara', 'Hitachi', 'JP1'), 'Eine Sparte steht nicht für den ganzen Konzern')

    def test_learning_spellings(self):
        self.addCleanup(lambda: (app.catalogue.cache_clear(), app.catalogue()))
        analysis.learn([['alpha eins', 'gleich'], ['beta zwei', 'gleich']])
        self.assertFalse(analysis.vendor_hit({'vendor': 'alpha eins'}, 'beta zwei', ''), 'Ein Name in zwei Gruppen verbindet sie nicht')
        analysis.learn([['alpha eins', 'gamma']])
        self.assertTrue(analysis.vendor_hit({'vendor': 'alpha eins'}, 'gamma', ''))
        analysis.learn([])
        self.assertFalse(analysis.vendor_hit({'vendor': 'alpha eins'}, 'gamma', ''))
        self.assertEqual(analysis.norm('Weiß'), 'weiss')

    def test_own_versions_are_not_confirmed(self):
        """„(CP200)“ und „(CP300)“ sind verschiedene Ausführungen mit eigenen Versionen."""
        data = json.dumps(dict(default='unknown', ranges=[['0', '*', '', 'affected']], complete=True))
        self.assertEqual(analysis.match_product(dict(vendor='Siemens', product='SIPROTEC 5 7SA86', version='9.65'), 'Siemens', 'SIPROTEC 5 7SA86 (CP200)', data)[0], 'moeglich')
        self.assertEqual(analysis.product_core('SQL Server 2025 (GDR)'), 'SQL Server 2025')

    def test_building_the_list(self):
        cve = lambda own, nvd, year='2020': (year, [(own, 'X')], True, [nvd], (0, True, ['CWE-79']))
        group = hersteller.same_vendors([cve('Juniper Networks', 'Juniper')] * 4 + [cve('LOGITEC', 'Logitech')] * 9 + [cve('D-Link', 'Dlink')])
        self.assertEqual((group['Juniper Networks'] == group['Juniper'], group['LOGITEC'] == group['Logitech'], group['D-Link'] == group['Dlink']), (True, False, True))
        numbers = hersteller.statistics([cve('A', 'A', '1998'), cve('A', 'A', '1999')], {'A': 'a'}, {'a': 'A'})
        self.assertEqual((numbers['jahre']['alle']['levels'], list(numbers['jahre'])), ([1, 0, 0, 0, 0], ['1999', 'alle']))
        self.assertEqual((hersteller.without_legal('Fortinet, Inc.'), hersteller.readable('DI-7100G\\+V2')), ('Fortinet', 'DI-7100G+V2'))

    def test_every_wire_has_light(self):
        # Auch die Linien zu nicht betroffenen weiteren Lieferanten brauchen das wandernde Licht.
        wire = (app.ROOT / 'app.js').read_text(encoding='utf-8').split('function wire(stage){')[1].split('\n}')[0]
        self.assertRegex(wire, r"line\('base',[^)]*\),line\('pulse',")

    def test_unique_ids(self):
        ids = re.findall(r'\sid="([^"]+)"', (app.ROOT / 'index.html').read_text(encoding='utf-8'))
        self.assertEqual([i for i in set(ids) if ids.count(i) > 1], [])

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

    def test_search_takes_every_character_literally(self):
        with app.database() as db:
            db.executemany('INSERT INTO names VALUES(?,?)', [('CVE-2025-1000', 'log4j_core Fehler'), ('CVE-2025-1001', 'log4j-core Fehler'), ('CVE-2025-1002', 'Überlauf zu 100% möglich')])
        app.store_advisories('Fortinet', [self.advisory('A-1', ids=()), self.advisory('A-2', ids=(), title='Überlauf im Dienst_1'), self.advisory('A-3', ids=(), title='100 Pakete im Dienst-1')])
        for q, cves, notes in (('log4j_core', {'CVE-2025-1000'}, 0), ('100%', {'CVE-2025-1002'}, 0), ('dienst_1', set(), 1), ('überlauf', {'CVE-2025-1002'}, 1), ('ÜBERLAUF', {'CVE-2025-1002'}, 1),
                               ('fortinet fortios', {'CVE-2025-1000', 'CVE-2025-1001'}, 0), ('a\\', set(), 0), ('', {'CVE-2025-1000', 'CVE-2025-1001', 'CVE-2025-1002'}, 3)):
            self.assertEqual((self.ids(q=q), app.query(dict(q=q))['advisory_count']), (cves, notes), q)

    def test_version_that_cannot_be_compared_is_a_gap(self):
        for value, gaps in (('8.0 U3', 1), ('aktuell', 1), ('2022', 1), ('', 1), ('8.0.3', 0)):
            app.watch_add(dict(vendor='Andere', product='Software', version=value))
            app.changed()
            with app.database() as db:
                own = app.own_facts(db)
            self.assertEqual((own['entries'], own['unversioned']), (1, gaps), value)
            self.assertEqual(app.overview({})['watch'][0]['checkable'], not gaps, value)
            self.assertEqual('Bei einigen Produkten fehlt eine prüfbare Version' in app.load_risks()['level']['missing'], bool(gaps), value)
            app.watch_delete(dict(id=self.sql('SELECT id FROM watch')[0][0]))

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


class GermanTest(Base):
    """Deutsche Nachrichtensuche: Filter, Länder, Branchen und Vorfälle. Alle Firmen in erfundenen Überschriften heißen Muster oder Beispiel."""
    def feed(self, *titles, source='Testblatt', day='Wed, 15 Jan 2025 09:00:00 GMT'):
        return ('<rss><channel>' + ''.join('<item><title>{0} - {1}</title><link>https://news.google.com/x{2}</link><pubDate>{3}</pubDate><source url="https://x.example">{1}</source></item>'.format(
            html.escape(t), source, i, day) for i, t in enumerate(titles)) + '</channel></rss>').encode()

    def test_language(self):
        for title in ('Cyberangriff auf Stadtwerke', 'Musterfirma von Hackern angegriffen', 'Datenleck bei Muster', 'Hacker erpressen Muster', 'Muster bestätigt Vorfall', 'Was Kunden für ihre Konten tun können'):
            self.assertTrue(deutsch.german(title), title)
        for title in ('Zurich Insurance hit by cyberattack', 'Zürich Insurance hit by cyberattack', 'Ursula von der Leyen targeted by hackers', 'Türkiye bank breached', 'Nestlé confirms data breach', 'MIT students hacked',
                      'Hackers die hard in Des Moines', 'Datenverarbeitung Inc hacked'):
            self.assertFalse(deutsch.german(title), title)

    def test_topics(self):
        topic = lambda title: next((name for name, pattern in app.TOPICS if re.search(pattern, title, re.I)), None)
        for title, expected in (('Muster und Beispiel von Hackern angegriffen – Folgen für Kunden', 'Angriff'), ('Hacker greifen Muster an', 'Angriff'), ('Hacker erbeuten Daten von Muster-Kunden', 'Datenabfluss'),
                                ('Datenklau bei Muster', 'Datenabfluss'), ('Ransomware-Gruppe droht Muster', 'Ransomware'), ('Hacker nutzen Sicherheitslücke in Muster aus', 'Ausnutzung'),
                                ('Hacker greifen Kontaktdaten ab', 'Datenabfluss'), ('Hacker erbeuten Firmengelder', 'Angriff'), ('Neue Meldungen aus der Schweiz', None), ('Neuer Laden eröffnet', None)):
            self.assertEqual(topic(title), expected, title)

    def test_spellings(self):
        topic = lambda title: next((name for name, pattern in app.TOPICS if re.search(pattern, title, re.I)), None)
        for title, expected in (('Cyber-Angriff auf Musterstadt', 'Angriff'), ('Hacker-Attacke auf Muster', 'Angriff'), ('IT-Angriff legt Muster lahm', 'Angriff'), ('Cyberkriminelle erpressen Muster', 'Angriff'),
                                ('Verschlüsselungstrojaner legt Muster lahm', 'Ransomware'), ('Hacker greifen auf Kundendaten von Muster zu', 'Datenabfluss'), ('Daten-Leck bei Muster', 'Datenabfluss')):
            self.assertEqual(topic(title), expected, title)
        app.reports(app.GERMAN, self.feed('Störung bei Muster: Kein Cyberangriff, sagt der Betreiber', 'Hackerangriff auf Kursplattform: Kurse fallen aus'))
        self.assertEqual(self.sql('SELECT title FROM reports'), [('Hackerangriff auf Kursplattform: Kurse fallen aus',)])

    def test_own_products_do_not_change_the_world(self):
        """Ein Produkt ohne Treffer senkte die Stufe früher von Kritisch auf Hoch."""
        self.nvd(dict(id='CVE-2025-1000', metrics=self.score(9.8), affected=self.product('Muster', 'Produkt', dict(version='1', status='affected'))))
        before = self.facts()
        app.watch_add(dict(vendor='Muster', product='Produkt', version='1'))
        app.watch_add(dict(vendor='Beispiel', product='Anderes', version='2'))
        app.evaluate()
        self.assertEqual(self.facts(), before)
        with app.database() as db:
            own = app.own_facts(db)
        self.assertEqual((own['entries'], own['critical_confirmed'], own['unversioned'], own['scan']), (2, 1, 0, False))

    def test_lost_source_is_left_out_of_both_weeks(self):
        """Fällt Google News aus, fehlen nur neue Artikel. Ohne Ausgleich sähe das wie eine ruhige Woche aus."""
        article = lambda n, day, host: self.feed(*('Cyberangriff auf Beispiel %s %d %d' % (host, day, i) for i in range(n)), day='Wed, %02d Jan 2025 09:00:00 GMT' % day).replace(b'news.google.com', host.encode())
        app.reports('Google News', article(30, 5, 'news.google.com'))
        app.reports('BleepingComputer', article(9, 6, 'www.bleepingcomputer.com').replace(b'/x', b'/a'), article(3, 28, 'www.bleepingcomputer.com').replace(b'/x', b'/b'))
        app.changed()
        self.assertEqual(self.facts()['news'], (3, 39))
        self.sql("UPDATE fetches SET ok='2025-01-01T00:00:00Z' WHERE source='Google News'")
        found = self.facts()
        self.assertEqual((found['news'], found['fresh']['news'], found['missing']['news']), ((3, 9), True, ['Google News']))
        self.sql("DELETE FROM reports WHERE day='2025-01-06'")
        self.assertFalse(self.facts()['fresh']['news'], 'Drei Artikel tragen keinen Vergleich')

    def test_changed_headline_stays_one_article(self):
        app.reports('BleepingComputer', self.feed('Data breach at Muster').replace(b'news.google.com', b'www.bleepingcomputer.com'))
        app.reports('BleepingComputer', self.feed('Data breach at Muster hits 5 million').replace(b'news.google.com', b'www.bleepingcomputer.com'))
        self.assertEqual(self.sql('SELECT title FROM reports'), [('Data breach at Muster hits 5 million',)])
        self.assertEqual(self.sql("SELECT DISTINCT state FROM seen"), [('',)], 'Eine neue Überschrift ist keine neue Meldung')

    def test_source_shows_what_it_delivered(self):
        app.reports('BleepingComputer', self.feed('Neue Funktionen in Muster', 'Data breach at Muster').replace(b'news.google.com', b'www.bleepingcomputer.com'))
        with app.database() as db:
            db.row_factory = app.sqlite3.Row
            row = next(r for r in app.source_status(db) if r['source'] == 'BleepingComputer')
        self.assertEqual((row['read'], row['kept'], row['stamp']), (2, 1, '2025-01-15T09:00:00Z'))

    def test_direct_link_wins(self):
        """Google verlinkt nur weiter. Wer dieselbe Überschrift selbst veröffentlicht, behält Link und Tag."""
        born = self.feed('Cyberangriff auf Beispiel', source='BornCity').replace(b'news.google.com', b'borncity.com')
        late = self.feed('Cyberangriff auf Beispiel', source='Anderes Blatt', day='Wed, 22 Jan 2025 09:00:00 GMT')
        for feeds in ((('BornCity', born), (app.GERMAN, late)), ((app.GERMAN, late), ('BornCity', born))):
            self.sql('DELETE FROM reports')
            for name, raw in feeds:
                app.reports(name, raw)
            self.assertEqual(self.sql('SELECT url,source,day FROM reports'), [('https://borncity.com/x0', 'BornCity', '2025-01-15')])

    def test_hostile_titles_stay_fast(self):
        start = time.perf_counter()
        for title in ('Hackerangriff auf ' + 'den ' * 100, 'Hackerangriff auf ' + 'grossen ' * 60, 'Hacker ' * 60, 'daten ' * 60, 'Aa ' * 100, 'meldet angriff bei ' * 20):
            title = title[:300]
            deutsch.subject(title), app.mentions(title), app.origins(title), analysis.sector(title), ketten.victim(title, 'muster')
            [re.search(pattern, title, re.I) for _, pattern in app.TOPICS]
        self.assertLess(time.perf_counter() - start, 2)

    def test_search_ignores_case(self):
        app.reports(app.GERMAN, self.feed('Hacker greifen Übungshaus an', source='Heute'), self.feed('Hacker greifen Musterhaus an', source='HEUTE').replace(b'/x0', b'/y0'))
        app.changed()
        self.assertEqual([app.query(dict(filter='news', **p))['total'] for p in (dict(q='übungshaus'), dict(q='ÜBUNG'), dict(source='heute'))], [1, 1, 2])
        self.assertEqual(len(app.query(dict(filter='news'))['publishers']), 1)

    def test_countries(self):
        for title, expected in (('Cyberangriff auf Munich Re: Schaden von 50 Millionen US-Dollar', ['DEU']), ('Hackerangriff in den Niederlanden', ['NLD']), ('Cyberangriff in den Vereinigten Staaten', ['USA']),
                                ('Datenleck im Vereinigten Königreich', ['GBR']), ('Allianz gegen Cyberangriffe gegründet', []), ('Hackers target SAP NetWeaver servers in attacks', []), ('Datenleck bei SAP', ['DEU']),
                                ('Cyberangriff auf Telekom Austria', ['AUT']), ('Hackerangriff auf St.Galler Spital', ['CHE']), ('Cyberangriff auf Freiburger Kantonsspital', ['CHE'])):
            self.assertEqual(app.mentions(title), expected, title)
        for title, expected in (('Hackerangriff auf Münchner Arztpraxen', ['DEU']), ('Cyberangriff auf britische Behörde', ['GBR']), ('Cyberangriff trifft Zyperns größte Bank', ['CYP']),
                                ('Hacker greifen Schweizer Bierbrauer an', ['CHE']), ('Hackerangriff in Kärnten', ['AUT']), ('Datenleck bei US-Anbieter', ['USA']), ('Cyberangriff auf Munich Re', ['DEU']),
                                ('Hacker greifen Bäckerei an: Das Essen bleibt', []), ('Hackerangriff in Essen', ['DEU']), ('Schaden von US$80 Millionen nach Hackerangriff', []),
                                ('Vodafone bestätigt Datenleck in Großbritannien', ['GBR'])):
            self.assertEqual(app.mentions(title), expected, title)
        # Der Firmensitz zählt auch in englischen Überschriften, aber nie bei einer Lücke im Produkt.
        self.assertEqual(app.mentions('Munich Re slowly recovers from cyberattack that disrupted global systems'), ['DEU'])
        self.assertEqual(app.mentions('Siemens patches vulnerability exploited in attacks'), [])
        self.assertEqual(app.mentions('Hackers hit company on remote island'), [])
        self.assertEqual(app.mentions('Cyberattack on Omaha, Douglas County was ransomware attack'), [])
        self.assertEqual(app.mentions('Datenklau bei Douglas'), ['DEU'])

    def test_origin(self):
        for title, expected in (('Russischer Cyberangriff auf Bundestag', ['RUS']), ('Russische Ransomware-Gruppe greift Klinik in Bayern an', ['RUS']), ('Hacker aus dem Iran greifen Wasserwerke an', ['IRN']),
                                ('Mutmaßlicher Hacker nach Deutschland ausgeliefert', []), ('Russische Hacker greifen Klinik an', ['RUS']), ('Russland-nahe Hacker greifen Banken an', ['RUS']), ('Nordkoreas Hacker erbeuten Rekordsumme', ['PRK']),
                                ('Großbritannien beschuldigt Russland eines Cyberangriffs', ['RUS']), ('Hacker aus China greifen Behörde an', ['CHN']),
                                ('Australien - Hacker greifen Daten von Kunden ab', []), ('Immer mehr Hacker-Angriffe in der Schweiz', []), ('Schweizer Hacker-Angriffe nehmen zu', [])):
            self.assertEqual(app.origins(title), expected, title)
        self.assertEqual(app.mentions('Russische Hacker greifen Munich Re an'), ['RUS', 'DEU'])

    def test_sectors(self):
        for title, expected in (('Cyberangriff auf Stadtwerke', 'Energie'), ('Hackerangriff auf Universität', 'Bildung'), ('Hacker greifen Landratsamt an', 'Behörden'), ('Datenleck bei Zahnarztpraxis', 'Gesundheitswesen'),
                                ('Cyberangriff auf Sparkasse', 'Finanzwesen'), ('Hackerangriff legt Hotel lahm', 'Gastgewerbe'), ('Nach Angriff auf Ergo: Systeme offline', 'Finanzwesen'), ('Hacker greifen Verein an', 'Unbekannt'),
                                ('Hackerangriff auf Musterhotel: Polizei ermittelt', 'Gastgewerbe'), ('Hackerangriff auf Datenbank', 'Unbekannt'), ('Hacker greifen Onlinehändler an', 'Handel'), ('Cyberangriff auf Finanzamt', 'Behörden'),
                                ('Hackerangriff auf Otto-von-Guericke-Universität', 'Bildung')):
            self.assertEqual(analysis.sector(title), expected, title)
            self.assertIn(expected, analysis.SECTORS)

    def test_lists_fit_the_program(self):
        self.assertLessEqual({land for land, _, _ in deutsch.FIRMS} | set(deutsch.LANDS) | set(deutsch.PLACES), set(app.WORLD))
        self.assertLessEqual({name for _, name, _ in deutsch.FIRMS} | {name for name, _ in deutsch.SECTOR_WORDS}, set(analysis.SECTORS))

    def test_feed(self):
        app.reports(app.GERMAN, self.feed('Muster von Hackern angegriffen', 'Muster-Aktie: Hackerangriff belastet Kurs', 'Neues Rathaus in Musterstadt', 'Cyber\u00adangriff auf Beispiel - Wirtschaft - Testblatt'))
        self.assertEqual(self.sql('SELECT title,topic,source FROM reports ORDER BY 1'), [('Cyberangriff auf Beispiel', 'Angriff', 'Testblatt'), ('Muster von Hackern angegriffen', 'Angriff', 'Testblatt')])
        self.assertEqual(self.sql("SELECT DISTINCT state FROM seen WHERE source='Google News Deutsch'"), [('',)], 'Der erste Abruf legt nur den Vergleichsstand an')

    def test_new_source_makes_no_wave(self):
        """Der erste Abruf bringt vor allem frische Meldungen. Bis 30 Tage lückenlos vorliegen, zählen sie nicht für die Bedrohungsstufe."""
        app.reports('BornCity', self.feed('Cyberangriff auf Beispiel', day='Wed, 29 Jan 2025 09:00:00 GMT').replace(b'news.google.com', b'borncity.com'))
        app.changed()
        before = self.facts()
        app.reports(app.GERMAN, self.feed('Hackerangriff auf Muster', 'Muster GmbH: Ransomware legt Betrieb lahm', 'Cyberangriff auf Beispiel', day='Wed, 29 Jan 2025 09:00:00 GMT'))
        app.changed()
        self.assertEqual((before['news'], self.facts()['news'], self.facts()['ransom']), ((1, 0), (1, 0), (0, 0)), 'Was eine andere Quelle kennt, zählt weiter')
        self.assertEqual(len(app.incidents()), 1)
        with app.database() as db:
            rows = {r['name']: sum(r['values']) for r in app.heatmap(db, app.settling(db))['rows']}
            rule = next(x['rule'] for x in analysis.threat(app.threat_facts(db))['factors'] if x['key'] == 'news')
        self.assertEqual((rows['Berichte: Angriff'], rows['Berichte: Ransomware']), (1, 0), 'Auch die KI erfährt nur vergleichbare Zahlen')
        self.assertIn('1 Artikel nur aus der deutschen Suche', rule)
        self.sql("UPDATE meta SET value='2025-01-01' WHERE key='german_since'")
        self.assertEqual((self.facts()['news'], self.facts()['ransom']), ((2, 0), (1, 0)))

    def facts(self):
        with app.database() as db:
            return app.threat_facts(db)

    def test_incidents(self):
        report = lambda title, day='2025-01-10', topic='Ransomware': dict(title=title, url='https://example.org', source='News', day=day, codes=app.mentions(title), origins=app.origins(title), sector='Unbekannt',
                                                                         topic=topic, **(dict(subject=deutsch.subject(title)) if deutsch.german(title) else {}))
        # Ratgeber, Statistik und der Name der Schadsoftware sind kein Vorfall.
        found = analysis.bundle([], [report(t) for t in ('Ransomware im Gesundheitswesen: Mehr Verschlüsselung, längere Ausfälle', '2.830 Opfer von Ransomware weltweit', 'Ransomware: Großbritannien plant Verbot für Lösegeld',
                                                         'Beispiel Ransomware: 16 Opfer in 7 Minuten')])
        self.assertEqual(found, [])
        # Gemeinsame Hauptwörter wie „Kunden“ oder „Daten“ verbinden keine Vorfälle, derselbe Name schon.
        found = analysis.bundle([], [report('Ransomware-Angriff auf Musterwerke: Daten von Kunden betroffen'), report('Musterwerke bestätigt Ransomware: Kunden warten', '2025-01-12'),
                                     report('Ransomware-Angriff auf Beispielhaus: Daten von Kunden betroffen')])
        self.assertEqual(sorted((len(i['reports']), i['status']) for i in found), [(1, 'berichtet'), (2, 'bestaetigt')])
        # „Stadtwerke“ nennt nur die Art der Stelle. Ein Dementi ist keine Bestätigung.
        found = analysis.bundle([], [report('Ransomware-Angriff auf Stadtwerke Musterstadt'), report('Ransomware-Angriff auf Stadtwerke Beispielstadt: Polizei bestätigt Datenabfluss nicht')])
        self.assertEqual([(len(i['reports']), i['status']) for i in found], [(1, 'berichtet'), (1, 'berichtet')])
        # Zu einer Behauptung der Täter gehört auch ein Bericht ohne das Wort Ransomware.
        claim = dict(id='x', source='ransomware.live', victim='Musterwerke AG', domain='', grp='alpha', sector='Unbekannt', country='DEU', discovered='2025-01-09T00:00:00Z', url='https://example.org', press='')
        found, = analysis.bundle([claim], [report('Hacker greifen Musterwerke an', topic='Angriff'), report('Hacker nutzen Sicherheitslücke in Musterwerke-Software', topic='Ausnutzung')])
        self.assertEqual((found['status'], len(found['reports'])), ('berichtet', 1))
        # Kurze Namen, die auch ein Hauptwort sind, zählen in deutschen Überschriften nur mit passender Domain.
        found, = analysis.bundle([dict(claim, victim='Bank')], [report('Hacker greifen eine Bank in Musterstadt an', topic='Angriff')])
        self.assertEqual(found['reports'], [])


class SupplyTest(Base):
    def notice(self, number, buyers, winners, day='2025-01-10', country='DEU', helpers=(), title='Auftrag', codes=('48180000',), activity=('health',), **more):
        return ketten.notice(number, day, '', country, title, codes, buyers, winners, helpers, activity, **more)

    def supply(self, *notices):
        patcher = patch.object(app, 'shipped_awards', lambda: ('2025-01-20', [app.prepare(n) for n in notices], frozenset()))
        patcher.start()
        self.addCleanup(patcher.stop)
        app.changed()

    def claim(self, victim, day='2025-01-20', country=''):
        app.store_claims('ransomware.live', [dict(id=victim, source='ransomware.live', victim=victim, domain='', grp='g', sector='', country=country, discovered=day+'T00:00:00Z', url='https://www.ransomware.live/id/1', press='', period='2025-01')], ['2025-01'])
        app.changed()

    def test_firm_names(self):
        same = lambda *names: self.assertEqual(len({ketten.firm(n)[0] for n in names}), 1, names)
        same('Dedalus HealthCare GmbH', 'DEDALUS Healthcare Ges.m.b.H.', 'Dedalus')
        same('Bechtle GmbH & Co. KG IT-Systemhaus Köln', 'Bechtle AG')
        same('Recare Deutschland GmbH', 'recare')
        same('Muster Software GmbH & Co. KG', 'MUSTER SOFTWARE')
        self.assertNotEqual(ketten.firm('Muster Nord GmbH')[0], ketten.firm('Muster Süd GmbH')[0])
        for nobody in ('', 'k.A.', 'Nicht zur Veröffentlichung bestimmt', '12', None):
            self.assertIsNone(ketten.firm(nobody))
        house = lambda *names: self.assertEqual(len({ketten.house(n)[0] for n in names}), 1, names)
        house('KLINIKUM MUSTERSTADT gGmbH', 'Klinikum Musterstadt GmbH', 'Klinikum Musterstadt AöR - Einkauf')
        house('Bundesrepublik Deutschland, vertreten durch das Bundesministerium des Innern, vertreten durch das Beschaffungsamt des BMI', 'Beschaffungsamt des Bundesministeriums des Innern')
        house('Land Hessen, vertreten durch die Hessische Zentrale für Datenverarbeitung', 'Hessische Zentrale für Datenverarbeitung')
        house('Stadtwerke Muster GmbH, vertreten durch den Vorstand', 'Stadtwerke Muster')
        house('BARMER', 'Barmer Beschaffung und Vergabe', 'BARMER K.d.ö.R.')
        for name in ('ACP Electromedicina, S.L.L.', 'DMI Ltd', 'Orange controls s.r.o.', 'RISE'):
            self.assertNotIn(ketten.firm(name)[0], ketten.LABELS, name)
        self.assertEqual(ketten.firm('Bietergemeinschaft Muster GmbH')[1], 'Muster GmbH')
        self.assertEqual((ketten.firm('Информационно обслужване АД')[0][:13], ketten.house('22131 2713 601')), ('informatsionn', None))

    def test_reading_ted(self):
        entry = {'publication-number': '1-2025', 'publication-date': '2025-01-15+01:00', 'contract-conclusion-date': ['2025-01-05+01:00'], 'buyer-country': ['DEU'], 'title-proc': {'eng': 'Record', 'deu': 'Akte'},
                 'classification-cpv': ['48814000'], 'buyer-name': {'deu': ['Klinikum A', 'Klinikum A']}, 'winner-name': {'deu': ['Dedalus GmbH']}, 'organisation-name-subcontractor': {'deu': ['Helfer GmbH', 'Dedalus AG']}, 'links': {}}
        broken = dict(entry, **{'publication-number': '2-2025', 'winner-name': {}})
        future = dict(entry, **{'publication-number': '3-2025', 'contract-conclusion-date': ['2035-01-05']})
        rows, token, count = ketten.ted(json.dumps(dict(notices=[entry, broken, future], iterationNextToken='x')))
        self.assertEqual((len(rows), token, count), (2, 'x', 3))
        self.assertEqual({k: rows[0][k] for k in ('day', 'title', 'kind', 'country')}, dict(day='2025-01-05', title='Akte', kind='Medizinische Software', country='DEU'))
        self.assertEqual((rows[0]['buyers'], rows[0]['winners'], rows[0]['helpers'], rows[1]['day']), (['Klinikum A'], ['Dedalus GmbH'], ['Helfer GmbH', 'Dedalus AG'], '2025-01-15'))
        for bad in ('{"message":"Fehler"}', '{"notices":[],"timedOut":true}'):
            with self.assertRaises(ValueError):
                ketten.ted(bad)
        for values, name in ((['health'], 'Gesundheitswesen'), (['gen-pub'], 'Öffentliche Verwaltung'), (['General public services'], 'Öffentliche Verwaltung'), (['Education', 'Health'], 'Gesundheitswesen'), (['Urban railway, tramway'], 'Verkehr und Post'), (['Other'], 'Sonstige'), ([], 'Sonstige')):
            self.assertEqual(ketten.sector(values), name)
        self.assertNotIn('SORT', ketten.request())
        self.assertIn('publication-date >= 20250105', json.loads(ketten.request('2025-01-05'))['query'])

    def test_chain(self):
        self.supply(self.notice('1-2025', ['Klinik A'], ['Dedalus GmbH'], helpers=['Helfer GmbH']), self.notice('2-2025', ['Klinik B'], ['Dedalus AG']), self.notice('3-2025', ['Klinik A', 'Klinik B'], ['Zweite GmbH']),
                    self.notice('4-2025', ['Szpital'], ['Dedalus GmbH'], country='POL'), self.notice('5-2025', ['Klinik A'], ['Dritte GmbH']))
        found = app.supply({'country': 'DACH'})
        self.assertEqual([(r['name'], r['partners'], r['count']) for r in found['rows']], [('Dedalus', 2, 2), ('Zweite GmbH', 2, 1), ('Dritte GmbH', 1, 1)])
        self.assertEqual(app.supply({})['rows'][0]['partners'], 3)
        chain = app.supply({'id': 'dedalus', 'country': 'DACH'})
        self.assertEqual(([r['name'] for r in chain['rows']], [(s['name'], s['count']) for s in chain['second']], [h['name'] for h in chain['helpers']]), (['Klinik A', 'Klinik B'], [('Zweite GmbH', 2)], ['Helfer GmbH']))
        self.assertEqual([h['name'] for h in app.supply({'id': 'helfer'})['leads']], ['Dedalus'])
        house = app.supply({'part': 'houses', 'id': 'klinik a'})
        self.assertEqual({r['name'] for r in house['rows']}, {'Dedalus', 'Zweite GmbH', 'Dritte GmbH'})
        self.assertEqual([r['name'] for r in app.supply({'part': 'houses', 'q': 'klinik b'})['rows']], ['Klinik B'])
        self.assertEqual(chain['spellings'], ['Dedalus GmbH', 'Dedalus AG'], 'Zusammengefasste Namen bleiben prüfbar')
        with self.assertRaises(ValueError):
            app.supply({'id': 'gibt es nicht'})

    def test_sectors(self):
        self.supply(self.notice('1-2025', ['Klinik A'], ['Dedalus GmbH']), self.notice('2-2025', ['Stadt B'], ['Dedalus GmbH', 'Amt GmbH'], activity=('gen-pub',)))
        self.assertEqual((app.supply({})['notices'], dict(app.supply({})['sectors'])), (2, {'Gesundheitswesen': 1, 'Öffentliche Verwaltung': 1}))
        town = app.supply({'sector': 'Öffentliche Verwaltung'})
        self.assertEqual((town['notices'], town['houses'], {x['name']: x['partners'] for x in town['rows']}), (1, 1, {'Dedalus': 1, 'Amt GmbH': 1}))
        chain = app.supply({'id': 'dedalus', 'sector': 'Gesundheitswesen'})
        self.assertEqual(([x['name'] for x in chain['rows']], chain['everywhere']), (['Klinik A'], 2))
        self.assertEqual(app.supply({'sector': 'Unsinn'})['total'], 0)

    def test_incidents_reach_customers(self):
        self.supply(self.notice('1-2025', ['Klinik A'], ['CGM Clinical Deutschland GmbH']), self.notice('2-2025', ['Klinik A'], ['Orange Business GmbH']), self.notice('3-2025', ['Klinik A'], ['Muster Software GmbH']))
        self.claim('Orange County Schools')
        self.assertEqual(app.supply({})['alerts'], [], 'Ein gemeinsamer Wortanfang ist kein Treffer')
        self.claim('MUSTER SOFTWARE')
        alert, = app.supply({})['alerts']
        self.assertEqual((alert['name'], alert['partners'], alert['alerts'][0]['status']), ('Muster Software GmbH', 1, 'behauptet'))
        self.assertEqual(app.supply({'part': 'houses', 'id': 'klinik a'})['rows'][0]['warned'], 'behauptet')

    def test_incident_names(self):
        self.supply(self.notice('1-2025', ['Klinik A'], ['T-Systems International GmbH', 'IBM Deutschland GmbH', 'Hewlett-Packard GmbH', 'Cegedim SA', 'Medical Corp', 'SAS', 'BWI GmbH']))
        for victim, name in (('T-Systems', 'Deutsche Telekom'), ('IBM', 'IBM'), ('HP Inc.', 'HPE / HP'), ('cegedim.com', 'Cegedim SA')):
            self.claim(victim)
            self.assertEqual([a['name'] for a in app.supply({})['alerts']], [name], victim)
        for victim, country, hits in (('Medical', 'USA', 0), ('Medical', 'DEU', 1), ('SAS', 'SWE', 0), ('IBMX', '', 0), ('BWI Group', 'CHN', 0), ('BWI', 'DEU', 1)):
            self.claim(victim, country=country)
            self.assertEqual(len(app.supply({})['alerts']), hits, (victim, country))

    def test_short_name_counts_in_every_country_of_its_awards(self):
        self.supply(self.notice('1-2020', ['Amt'], ['Qxo GmbH'], day='2020-01-10', country='CHE'), *(self.notice('{}-2025'.format(i), ['Klinik'], ['Qxo GmbH'], helpers=['Qyo GmbH']) for i in range(2, 9)))
        for victim, country, hits in (('Qxo', 'DEU', ['Qxo GmbH']), ('Qxo', 'CHE', ['Qxo GmbH']), ('Qxo', 'USA', []), ('Qxo', '', []), ('Qyo', 'DEU', ['Qyo GmbH']), ('Qyo', 'CHE', [])):
            self.claim(victim, country=country)
            self.assertEqual([a['name'] for a in app.supply({})['alerts']], hits, (victim, country))

    def test_umlauts_written_out(self):
        self.assertEqual(ketten.forms('MÜLLER Elektronik Gesellschaft mit beschränkter Haftung'), {'muller elektronik', 'mueller elektronik'})
        self.assertEqual(ketten.forms('Mu\u0308ller Elektronik'), {'muller elektronik', 'mueller elektronik'}, 'Auch mit einzeln gespeichertem Umlautzeichen')
        self.assertEqual((ketten.forms('Böhm GmbH'), ketten.forms('Neue Quelle AG')), ({'bohm'}, {'neue quelle'}))
        self.supply(self.notice('1-2025', ['Klinik A'], ['Müller Elektronik GmbH']), self.notice('2-2025', ['Klinik A'], ['Muller Technik GmbH']))
        for victim, hits in (('Mueller Elektronik GmbH', ['Müller Elektronik GmbH']), ('Müller Elektronik', ['Müller Elektronik GmbH']), ('Mueller Technik', [])):
            self.claim(victim)
            self.assertEqual([a['name'] for a in app.supply({})['alerts']], hits, victim)

    def test_common_words_stay_apart(self):
        self.supply(self.notice('1-2025', ['Klinik A'], ['Software AG']), self.notice('2-2025', ['Szpital'], ['Software Sp. z o.o.'], country='POL'))
        self.assertEqual(len(app.supply({})['rows']), 2)

    def test_headlines(self):
        self.supply(*(self.notice('{}-2025'.format(i), ['Klinik {}'.format(i)], ['Vodafone GmbH', 'Microsoft GmbH']) for i in range(1, 12)))
        with app.database() as db:
            for title, topic, sector in (('Vodafone says it was hit by cyberattack', 'Angriff', ''), ('Microsoft warns of cyberattack on mail servers', 'Angriff', ''), ('Klinikum offline', 'Angriff', 'Gesundheitswesen'), ('Bank hit by cyberattack', 'Angriff', 'Finanzwesen')):
                db.execute('INSERT INTO reports VALUES(?,?,?,?,?)', (title, '2025-01-20', 'https://x.example', 'X', topic))
                db.execute('INSERT INTO report_meta VALUES(?,?,?)', (title, '2025-01-20T10:00:00Z', sector))
        app.changed()
        found = app.supply({'sector': 'Gesundheitswesen'})
        self.assertEqual({n['title'].split()[0]: [x['name'] for x in n['names']] for n in found['news']}, {'Vodafone': ['Vodafone'], 'Microsoft': ['Microsoft'], 'Klinikum': []})
        self.assertEqual([(a['name'], a['alerts'][0]['status']) for a in found['alerts']], [('Vodafone', 'berichtet')], 'Wer warnt, ist nicht das Opfer')

    def test_headline_reaches_supplier_and_buyer_of_one_name(self):
        self.supply(self.notice('1-2025', ['Klinik A'], ['Musterwerke Nord GmbH']), self.notice('2-2025', ['Musterwerke Nord'], ['Andere GmbH']))
        self.sql('INSERT INTO reports VALUES(?,?,?,?,?)', 'Musterwerke Nord bestätigt Cyberangriff', '2025-01-20', 'https://x.example', 'X', 'Angriff')
        app.changed()
        found = app.supply({})
        self.assertEqual(sorted((a['part'], a['key'], len(a['alerts'])) for a in found['alerts']), [('firms', 'musterwerke nord', 1), ('houses', 'musterwerke nord', 1)])
        self.assertEqual(app.supply({'part': 'houses', 'id': 'klinik a'})['rows'][0]['warned'], 'berichtet')

    def test_headline_victim(self):
        for title, name in (('IT-Dienstleister Adesso Opfer eines Cyberangriffs (Dezember 2026)', 'adesso'), ('Sicherheitsvorfall/Datenabfluss bei Plusnet (Dez. 2026)', 'plusnet'), ('Cyberangriff auf US-Anbieter ZeroTier (21.12.2026)', 'zerotier'),
                            ('Vodafone data breach exposes banking details', 'vodafone'), ('IT-Dienstleister Bechtle bestätigt Cyberangriff', 'bechtle'), ('Nach Cyberangriff: Bechtle meldet Datenabfluss', 'bechtle'),
                            ('Hackerangriff: Bechtle fährt Systeme herunter', 'bechtle'), ('Hackers breach Fujitsu, steal customer data', 'fujitsu'), ('Hackers steal data from Accenture in breach', 'accenture'), ('Ransomware attack disrupts Fresenius clinics', 'fresenius'),
                            ('Vodafone says cyberattack affected limited information', 'vodafone'), ('Roche hit by cyberattack, with hackers seeking ransom', 'roche'), ('Hackers Behind Ivanti Breach Signed In to Microsoft Tenants', 'ivanti')):
            self.assertTrue(ketten.victim(title, name), title)
        for title, name in (('Hackers Behind Ivanti Breach Signed In to Microsoft Tenants', 'microsoft'), ('Microsoft warns of cyberattack', 'microsoft'), ('Cisco patches flaw after attacks', 'cisco'),
                            ('Cyberattack on hospital, says Deloitte report', 'deloitte'), ('Orangerie hit by cyberattack', 'orange'), ('Orange County hit by ransomware attack', 'orange'), ('Nexus Mods hit by data breach', 'nexus'),
                            ('Fujitsu study: ransomware attacks double in Germany', 'fujitsu'), ('Capgemini-Studie: Datenlecks kosten Millionen', 'capgemini'), ('Vodafone reports rise in ransomware attacks', 'vodafone'), ('Accenture buys firm after data breach wave', 'accenture'),
                            ('Oracle WebLogic flaw exploited in ransomware attacks', 'oracle'), ('Cyberattack on Microsoft customers uses new trick', 'microsoft'), ('Siemens Healthineers customers hit by data breach', 'siemens healthineers')):
            self.assertFalse(ketten.victim(title, name), (title, name))

    def test_updating_awards(self):
        self.supply(self.notice('1-2025', ['Klinik A'], ['Dedalus GmbH']))
        page = lambda *numbers: json.dumps(dict(iterationNextToken='t', notices=[{'publication-number': n, 'publication-date': '2025-01-25', 'buyer-country': ['DEU'], 'buyer-name': {'deu': ['Klinik ' + n]}, 'winner-name': {'deu': ['Neu GmbH']}} for n in numbers]))
        bodies = []

        def fetch(url, body=None):
            bodies.append(json.loads(body))
            return [page('7-2025', '8-2025'), page('9-2025'), page()][len(bodies)-1]
        with patch.object(app, 'fetch', fetch), patch.object(app.time, 'sleep'):
            app.awards()
        app.changed()
        self.assertEqual((len(bodies), bodies[1]['iterationNextToken'], app.supply({'q': 'neu'})['rows'][0]['partners']), (3, 't', 3))
        self.assertIn('20250115', bodies[0]['query'], 'Fünf Tage vor dem mitgelieferten Stand')
        self.assertEqual(self.sql("SELECT value FROM meta WHERE key='awards_until'"), [(app.window()[1],)])

    def test_corrected_awards(self):
        first, second = '708ff44e-49af-4a36-9aec-6de861cbc610', 'bcc06986-c72b-4224-8b64-f08ef16be696'
        self.assertEqual([ketten.version(v) for v in (first+'-01', '00539355-2023', 'None-None', None, 'x')], ['708ff44e-1', '539355-2023', '', '', ''])
        self.supply(self.notice('10-2025', ['Klinik A'], ['Falsch GmbH'], mark=ketten.version(first+'-01')), self.notice('11-2025', ['Klinik B'], ['Falsch GmbH']), self.notice('12-2025', ['Klinik C'], ['Bleibt GmbH']))
        entry = lambda number, winner, uid, old=None: dict({'publication-number': number, 'publication-date': '2025-01-25', 'buyer-country': ['DEU'], 'buyer-name': {'deu': ['Klinik A']}, 'winner-name': {'deu': [winner]},
                                                            'notice-identifier': uid, 'notice-version': 1}, **({'change-notice-version-identifier': old} if old else {}))
        pages = [[entry('20-2025', 'Auch Falsch GmbH', second, first+'-01'), entry('21-2025', 'Richtig GmbH', '4a2606dd-94f7-4073-989c-212facc1c38f', second+'-01'),
                  entry('22-2025', 'Andere GmbH', '5eb1d7a8-9841-4592-9e26-dfee0c5ea5cc', '00000011-2025'), entry('9-2025', 'Alt GmbH', '6eb1d7a8-9841-4592-9e26-dfee0c5ea5cc', '12-2025')], []]
        with patch.object(app, 'fetch', lambda url, body=None: json.dumps(dict(notices=pages.pop(0), iterationNextToken='t'))), patch.object(app.time, 'sleep'):
            app.awards()
        app.changed()
        found = app.supply({})
        self.assertEqual({r['name'] for r in found['rows']}, {'Richtig GmbH', 'Andere GmbH', 'Bleibt GmbH', 'Alt GmbH'}, 'Nur die jüngste Fassung zählt, und nie ersetzt eine ältere eine neuere')
        self.assertEqual(found['notices'], 4)
        self.assertEqual({n['id'] for part in app.current_awards()[:2] for n in part}, {'9-2025', '12-2025', '21-2025', '22-2025'})
        self.assertEqual({r[1] for r in app.fixed_rows() if r[0] == 'vergabe'} | {r[1] for r in app.current_rows() if r[0] == 'vergabe'}, {'9-2025', '12-2025', '21-2025', '22-2025'}, 'Auch die Suche zeigt keine überholte Fassung')
        self.assertEqual(self.sql('SELECT count(*) FROM awards'), [(4,)], 'Gespeichert bleibt alles')

    def test_rebuilding_waits_for_ted(self):
        answers, pauses = [app.FetchError('gebremst', 429), 'Seite', app.FetchError('kaputt', 500)], []
        with patch.object(app, 'fetch', side_effect=answers), patch.object(lieferanten.time, 'sleep', pauses.append), patch('builtins.print'):
            self.assertEqual((lieferanten.page('{}'), pauses), ('Seite', [60]))
            with self.assertRaises(app.FetchError):
                lieferanten.page('{}')

    def test_shipped_awards(self):
        app.shipped_awards.cache_clear()
        stand, rows, gone = app.shipped_awards()
        self.assertGreater(len(gone), 300)
        self.assertFalse(gone & {r['id'] for r in rows} or ketten.outdated(rows), 'Überholte Fassungen gehören nicht in die Liste')
        self.assertGreater(len(rows), 50000)
        self.assertEqual(len({r['id'] for r in rows}), len(rows))
        self.assertEqual({r['sector'] for r in rows}, {s[0] for s in ketten.SECTORS} | {ketten.OTHER})
        abroad = [r for r in rows if r['country'] not in ('DEU', 'AUT', 'CHE')]
        self.assertLess(sum(r['sector'] != 'Gesundheitswesen' for r in abroad), len(abroad) / 100, 'Nur gemeinsame Vergaben mit deutscher Beteiligung')
        for r in rows:
            self.assertTrue(r['buyers'] and r['winners'] and re.fullmatch(r'\d{4}-\d\d-\d\d', r['day']) and r['day'] <= stand, r['id'])

    def test_spellings_of_one_company(self):
        same = lambda *names: self.assertEqual(len({ketten.firm(n)[0] for n in names}), 1, [ketten.firm(n)[0] for n in names])
        same('DE_Bechtle Schweiz AG', 'Bechtle AG', 'Fa. Bechtle GmbH')
        same('Muster ITS Spółka z ograniczoną odpowiedzialnością', 'Muster ITS Sp. z o.o.', 'MUSTER ITS Sp. zo.o.')
        same('Muster Bürowelt GmbH, Standort Siegburg', 'Muster Bürowelt GmbH')
        same('Muster GmbH & CoKG', 'Muster GmbH & Co. KG')
        self.assertNotEqual(ketten.firm('Muster GmbH Nord')[0], ketten.firm('Muster GmbH')[0])
        with patch.dict(ketten.SPELLED):
            self.supply(self.notice('1-2025', ['Klinik A'], ['Open Quer GmbH']), self.notice('2-2025', ['Klinik B'], ['OpenQuer GmbH']))
            self.assertEqual([r['partners'] for r in app.supply({})['rows']], [2])
            # Bekannte Konzerne behalten ihren Namen, egal welche Schreibweise zuerst kommt.
            self.assertEqual((ketten.spelled('nttdata'), ketten.spelled('bbraun')), ('ntt data', 'b braun'))

    def test_former_customers(self):
        self.supply(self.notice('1-2019', ['Klinik A'], ['Alt GmbH'], day='2019-01-10'), self.notice('2-2019', ['Klinik B'], ['Alt GmbH'], day='2019-01-10'), self.notice('3-2025', ['Klinik A'], ['Frisch GmbH']))
        self.assertEqual([(r['name'], r['current'], r['partners']) for r in app.supply({})['rows']], [('Frisch GmbH', 1, 1), ('Alt GmbH', 0, 2)])
        self.assertTrue(app.supply({'id': 'alt'})['rows'][0]['old'])

    def test_pure_subcontractors(self):
        self.supply(self.notice('1-2025', ['Klinik A'], ['Haupt GmbH'], helpers=['Helfer GmbH']))
        row, = app.supply({'q': 'helfer'})['rows']
        self.assertEqual((row['count'], row['helping'], row['last']), (0, 1, '2025-01-10'))
        self.claim('Helfer GmbH')
        self.assertEqual([(a['name'], a['alerts'][0]['unsure']) for a in app.supply({})['alerts']], [('Helfer GmbH', True)])

    def test_no_warning_is_cut_off(self):
        self.supply(*(self.notice('{}-2025'.format(i), ['Klinik A'], ['Beispiel Nummer{:03} GmbH'.format(i)]) for i in range(1, 61)))
        app.store_claims('ransomware.live', [dict(id=str(i), source='ransomware.live', victim='Beispiel Nummer{:03} GmbH'.format(i), domain='', grp='g', sector='', country='DEU',
                                                  discovered='2025-01-{:02}T00:00:00Z'.format(10 + i % 20), url='https://www.ransomware.live/id/1', press='', period='2025-01') for i in range(1, 61)], ['2025-01'])
        app.changed()
        self.assertEqual(len(app.supply({})['alerts']), 60)


class SearchTest(Base):
    def build(self, *rows, part='laufend'):
        return suche.build(app.index_file(), part, 'x', [(k, ref, day, data, title, body) for k, ref, day, data, title, body in rows])

    def found(self, q, **more):
        return [r['ref'] for g in suche.search(app.index_file(), q, **more)['groups'] for r in g['rows']]

    def test_symbols(self):
        """Jede Kategorie, die in den Daten vorkommt, hat ein eigenes Symbol, und jedes genannte Symbol gibt es."""
        text = (app.ROOT / 'symbole.js').read_text(encoding='utf-8')
        shapes = set(re.findall(r"^ (\w+):\{f:'", text, re.M))
        named = {name.strip(' ,'): form for name, form in re.findall(r"'?([\w äöüÄÖÜß,-]+)'?:\['(\w+)',", text)}
        self.assertGreater(len(shapes), 40)
        self.assertEqual(set(named.values()) - shapes, set())
        used = {t for t, _ in app.TOPICS} | {app.ANALYSIS} | set(analysis.SECTORS) | set(profil.BRANCH_NAMES) | set(profil.KINDS) | {name for name, _ in profil.REGIONS.values()} | {s[0] for s in ketten.SECTORS} | {ketten.OTHER, 'kritisch', 'hoch', 'mittel', 'niedrig'}
        self.assertEqual(used - set(named), set())
        # Schwachstellenarten und Überschriften nennen ihre Symbole getrennt davon.
        groups = re.findall(r"\['(\w+)',[A-Z]+,\[([\d,]+)\]\]", text)
        numbers = [n for _, ids in groups for n in ids.split(',')]
        kinds = re.search(r'^const KINDS=\{(.+)\}$', (app.ROOT / 'app.js').read_text(encoding='utf-8'), re.M)[1]
        self.assertEqual(len(numbers), len(set(numbers)))
        with gzip.open(app.ROOT / 'statistik.json.gz', 'rt', encoding='utf-8') as file:
            shown = {name[4:] for part in json.load(file)['jahre'].values() for name, _ in part['kinds'][:10]}
        self.assertEqual((shown | set(re.findall(r"(\d+):'", kinds))) - set(numbers), set())
        rules = re.findall(r"\[/(.+?)/i,'(\w+)'\]", text)
        self.assertEqual(({form for form, _ in groups} | {form for _, form in rules}) - shapes, set())
        for attributes, content in re.findall(r'<h2([^>]*)>(.*?)</h2>', (app.ROOT / 'index.html').read_text(encoding='utf-8'), re.S):
            head = re.sub('<[^>]+>', '', content).strip() or re.search(r'id="(\w+)"', attributes)[1]
            self.assertTrue(any(re.search(words, head, re.I) for words, _ in rules), 'Überschrift ohne Symbol: ' + head)
        register = [f['symbol'] for part in ('funktionen', 'seiten', 'profile') for f in funktionen.REGISTER[part].values() if 'symbol' in f]
        settings = re.findall(r"^ \w+:\['[^']+','(\w+)'", (app.ROOT / 'einstellungen.js').read_text(encoding='utf-8'), re.M) + re.findall(r"icon:'(\w+)'", (app.ROOT / 'einstellungen.js').read_text(encoding='utf-8'))
        self.assertGreater(len(settings), 20)
        self.assertEqual(set(register + settings) - shapes, set())

    def test_finding(self):
        self.build(('cve', 'A', '2025-01-02', {}, 'CVE-2025-1 Exchange', 'Ein Fehler in Krankenhausinformationssystemen erlaubt remote code execution'),
                   ('cve', 'B', '2025-01-03', {}, 'CVE-2025-2 HP Drucker', 'code wird remote geladen'), ('partner', 'C', '', {'count': 5}, 'Müller GmbH', ''), ('partner', 'D', '', {'count': 9}, 'Müller-Lüdenscheidt', ''))
        self.build(('hersteller', 'E', '2024', {'count': 3}, 'HP', 'Drucker'), part='fest')
        for q, refs in (('informationssystem', ['A']), ('REMOTE code', ['B', 'A']), ('"remote code"', ['A']), ('remote -exchange', ['B']), ('hp', ['E', 'B']), ('muller', ['D', 'C']), ('müller gmbh', ['C']), ('hp drucker', ['B', 'E']),
                        ('a', []), ('', []), ('%_', []), ('"', []), ('x" OR title:"', []), ('-exchange', []), ('NEAR(', []), ('ex*', [])):
            self.assertEqual(self.found(q), refs, q)
        self.assertEqual(suche.search(app.index_file(), 'drucker')['counts'], {'cve': 1, 'hersteller': 1})
        self.assertEqual(self.found('drucker', kind='hersteller'), ['E'])

    def test_duplicates_leave_no_ghosts(self):
        twice = [('vorfall', 'gleich', '2025-01-01', {}, 'Erster Vorfall', ''), ('vorfall', 'gleich', '2025-01-01', {}, 'Zweiter Vorfall', '')]
        for _ in range(3):
            self.build(*twice)
            self.assertEqual(self.found('vorfall'), ['gleich'])
        self.build()
        self.build(('cve', 'neu', '', {}, 'Neuer Vorfall', ''))
        self.assertEqual(self.found('vorfall'), ['neu'])

    def test_every_script(self):
        self.build(('vergabe', 'gr', '', {}, 'Ανάπτυξη εφαρμογών', ''), ('vergabe', 'bg', '', {}, 'Майкрософт лиценз', ''), ('vergabe', 'oo', '', {}, 'Netz OÖ', ''), ('vergabe', 'oel', '', {}, 'Öl AG', ''), ('cve', 'raum', '', {}, 'X', 'ein double  reverse\n\nproxy'))
        for q, ref in (('Ανάπτυξη', 'gr'), ('εφαρμογών', 'gr'), ('Майкрософт', 'bg'), ('OÖ', 'oo'), ('öl', 'oel'), ('"double reverse proxy"', 'raum')):
            self.assertEqual(self.found(q), [ref], q)

    def test_terms(self):
        self.build(('cve', 'A', '', {}, 'CVE-2026-88779 · Fehler in .NET und C++', ''))
        for q in ('CVE-2026-88779.', '(CVE-2026-88779)', '»CVE-2026-88779«', '.NET', 'C++', "'fehler'"):
            self.assertEqual(self.found(q), ['A'], q)
        self.assertEqual(self.found('eins zwei drei vier fuenf sechs sieben acht neun'), [])
        self.assertEqual(self.found('cve fehler net und fehler gibtsnicht'), [])
        self.assertEqual(suche.terms('cve ab cd ef gh')[2], ['gh'])

    def test_costly_searches_stop(self):
        self.build(*(('cve', str(i), '', {}, 'Titel', 'text ' * 200) for i in range(400)))
        with patch.object(suche, 'LIMIT', 0), self.assertRaises(suche.SearchError):
            self.found('titel -ab')
        self.assertEqual(len(self.found('titel')), 5, 'Danach geht es normal weiter')

    def test_titles_stay_whole(self):
        title = 'CVE-2026-61500 · ' + 'Server ' * 60 + 'schwacher Zufall'
        self.build(('cve', 'A', '', {}, title, ''))
        shown = suche.search(app.index_file(), 'zufall')['groups'][0]['rows'][0]['title']
        self.assertEqual((''.join(shown), shown[1]), (title, 'Zufall'))

    def test_whole_words_first(self):
        self.build(('cve', 'mitten', '2025-01-09', {}, 'gssapi Fehler', ''), ('cve', 'text', '2025-01-08', {}, 'Fehler', 'in SAP'), ('cve', 'titel', '2025-01-01', {}, 'Lücke in SAP NetWeaver', ''), ('partner', 'firma', '', {'count': 1}, 'SAP', ''),
                   ('cve', 'w8', '', {}, 'Windows 8', ''), ('cve', 'w10', '', {}, 'Windows 10', ''))
        self.assertEqual(self.found('sap'), ['firma', 'titel', 'text', 'mitten'])
        self.assertEqual(self.found('windows 8'), ['w8'])

    def test_order_and_pages(self):
        self.build(*(('vergabe', str(i), '2025-01-{:02}'.format(i), {}, 'Auftrag Netz {}'.format(i), '') for i in range(1, 26)), ('vergabe', 'genau', '2020-01-01', {}, 'Netz', ''), ('vergabe', 'text', '2025-02-01', {}, 'Anderes', 'mit Netz'))
        self.assertEqual(self.found('netz'), ['genau', '25', '24', '23', '22'], 'Genauer Name zuerst, dann die neuesten')
        first, second = self.found('netz', kind='vergabe'), self.found('netz', kind='vergabe', offset=20)
        self.assertEqual((len(first), len(second), second[-1], set(first) & set(second)), (20, 7, 'text', set()))

    def test_only_changes_are_written(self):
        rows = [('cve', str(i), '', {}, 'Titel {}'.format(i), 'Text') for i in range(5)]
        self.assertEqual(self.build(*rows), (5, 0))
        self.assertEqual(self.build(*rows), (0, 0))
        self.assertEqual(self.build(*rows[1:4], ('cve', '4', '', {}, 'Neuer Name', 'Text')), (1, 1))
        self.assertEqual((sorted(self.found('text')), self.found('neuer'), self.found('titel 4')), (['1', '2', '3', '4'], ['4'], []))

    def test_excerpt(self):
        text = 'Vorspann ' * 30 + 'mit KRANKENHÄUSERN und <b>HP</b> ' + 'Nachspann ' * 30
        parts = suche.excerpt(text, ['krankenhauser', 'hp'])
        self.assertEqual([parts[1], parts[3]], ['KRANKENHÄUSER', 'HP'])
        self.assertTrue(parts[0].startswith('… ') and parts[-1].endswith(' …') and len(''.join(parts)) < 260)
        self.assertEqual(suche.excerpt('Chip SHPX', ['hp']), ['Chip SHPX'], 'Zwei Zeichen zählen nur als Wort')
        for value in ('Straße İstanbul ﬁn', 'ǅ', '日本'):
            self.assertEqual(len(suche.fold(value)), len(value))

    def test_everything_is_indexed(self):
        self.nvd(dict(id='CVE-2025-1000', affected=self.product('Fortinet', 'FortiOS', span('7.4.0', '7.4.5')), descriptions=[dict(lang='en', value='Pufferüberlauf im Dienst')]))
        app.store_advisories('Fortinet', [self.advisory('FG-1')])
        award = app.prepare(ketten.notice('1-2025', '2025-01-10', '', 'DEU', 'Netzwerktechnik', ['48180000'], ['Klinik A'], ['Dedalus GmbH']))
        self.sql("INSERT INTO systems(id,name,ip,os,repository) VALUES('s1','srv-mail','10.0.0.5','Windows','R')")
        app.store_claims('ransomware.live', [dict(id='x', source='ransomware.live', victim='Beispiel AG', domain='', grp='gruppe', sector='Handel', country='DEU', discovered='2025-01-20T00:00:00Z', url='https://www.ransomware.live/id/1', press='', period='2025-01')], ['2025-01'])
        with patch.object(app, 'shipped_awards', lambda: ('2025-01-20', [award], frozenset())), patch.object(app, 'catalogue', lambda: ('x', [app.vendor_entry('Cisco', 7, 2025, {'IOS XE': 3})])):
            app.changed()
            self.assertFalse(app.search({'q': 'cisco'})['ready'], 'Ohne Index gibt es eine ehrliche Antwort statt eines Fehlers')
            app.index_wanted.set()
            app.index_run()
        self.assertNotIn('Volltextsuche', app.status['errors'])
        for q, kind in (('pufferüberlauf', 'cve'), ('fortios', 'cve'), ('FG-1', 'warnung'), ('netzwerktechnik', 'vergabe'), ('dedalus', 'partner'), ('ios xe', 'hersteller'), ('10.0.0.5', 'system'), ('gruppe', 'vorfall'), ('deutschland', 'vorfall')):
            self.assertIn(kind, app.search({'q': q})['counts'], q)
        self.assertTrue(app.search({'q': 'cisco'})['ready'])
        with self.assertRaises(ValueError):
            app.search({'q': 'x', 'kind': 'unsinn'})

    def test_damaged_pages_are_rebuilt(self):
        rows = [('cve', str(i), '', {}, 'Begriff {}'.format(i), 'text ' * 300) for i in range(300)]
        with patch.object(app, 'fixed_rows', lambda: iter(())), patch.object(app, 'current_rows', lambda: iter(rows)):
            app.index_wanted.set()
            app.index_run()
            raw = bytearray(app.index_file().read_bytes())
            raw[8192:len(raw)] = bytes(len(raw) - 8192)
            app.index_file().write_bytes(raw)
            with patch.object(app, 'index_soon', app.index_wanted.set):
                self.assertFalse(app.search({'q': 'begriff'})['ready'])
            app.index_run()
            self.assertEqual(app.search({'q': 'begriff'})['total'], 300)

    def test_broken_index_is_rebuilt(self):
        app.index_file().write_bytes(b'kaputt' * 500)
        self.assertEqual(app.search({'q': 'cisco'})['total'], 0)
        with patch.object(app, 'fixed_rows', lambda: iter(())), patch.object(app, 'current_rows', lambda: iter([('cve', 'A', '', {}, 'Neu gebaut', '')])):
            app.index_wanted.set()
            app.index_run()
        self.assertEqual(app.search({'q': 'gebaut'})['total'], 1)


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

    def test_french_titles(self):
        for title, expected in (('Multiples vulnérabilités dans les produits Beispiel (11 décembre 2026)', 'Mehrere Schwachstellen in Produkten von Beispiel'),
                                ('[MàJ] Vulnérabilité dans Beispiel Tor et Fenster (1er avril 2026)', 'Schwachstelle in Beispiel Tor und Fenster'),
                                ("Multiples vulnérabilités dans le noyau Linux d'Ubuntu", 'Mehrere Schwachstellen im Linux-Kernel von Ubuntu'),
                                ('Multiples vulnérabilités dans le noyau Linux de Red Hat', 'Mehrere Schwachstellen im Linux-Kernel von Red Hat'),
                                ('Vulnérabilité dans le noyau Linux (Beispiel)', 'Schwachstelle im Linux-Kernel (Beispiel)'),
                                ("Vulnérabilité dans l'outil Beispiel", "Vulnérabilité dans l'outil Beispiel"), ('Compromission de Beispiel', 'Compromission de Beispiel')):
            self.assertEqual(sources.french_title(title), expected)

    def test_exploited_needs_a_clear_sentence(self):
        one, two = ['CVE-2025-1'], ['CVE-2025-1000', 'CVE-2025-1001']
        for value in ('Cette vulnérabilité est activement exploitée.', "La faille fait l'objet d'une exploitation active.", 'This is being actively exploited.', 'Exploited in the wild'):
            self.assertEqual(sources.exploited(one, value), one, value)
        for value in ("Des tentatives d'exploitation sont constatées.", "La vulnérabilité n'est pas activement exploitée.", "Le système d'exploitation est actif.", 'There is no evidence it is actively exploited.', 'Exploitation',
                      'It has not, to our knowledge, been exploited in the wild.', 'It has not been\nactively exploited.'):
            self.assertEqual(sources.exploited(one, value), [], value)
        self.assertEqual(sources.exploited(two, 'La vulnérabilité CVE-2025-1001 est activement exploitée. CVE-2025-1000 non.'), ['CVE-2025-1001'])
        table = '| CVE-2025-1000 |\n| CVE-2025-1 |\n\n| Type | Date |\n| Exploitation | 5 janvier 2025 | Beleg {} |'
        self.assertEqual((sources.exploited(one, table), sources.exploited(two, table), sources.exploited(two, table.format('CVE-2025-1001'))), (one, [], ['CVE-2025-1001']))
        self.assertEqual(sources.exploited(one, '| Preuve de concept | 5 janvier 2025 | Exploitation |'), [])
        self.assertEqual(sources.exploited(one, '| Exploitation | Depuis janvier 2025 | Beleg |'), one)
        self.assertEqual(sources.exploited(one, '| Exploitation | Date | Confiance |'), [])
        self.assertEqual(sources.exploited(two, 'La vulnérabilité CVE-2025-1001\nest activement exploitée.'), ['CVE-2025-1001'])
        for value in ('Requires no user interaction and is being actively exploited.', "Elle n'est pas corrigée et est activement exploitée."):
            self.assertEqual(sources.exploited(one, value), one, value)
        self.assertEqual(sources.exploited(two, 'Une vulnérabilité est activement exploitée.'), [], 'Unklar, welche gemeint ist')

    def test_cert_fr(self):
        base, when = 'https://www.cert.cyber.gouv.fr/', 'Fri, 10 Jan 2025 00:00:00 +0000'
        alerts = self.feed(('Vulnérabilité dans Beispiel Tor (10 janvier 2025)', base + 'alerte/CERTFR-2025-ALE-001/', when, 'Une vulnérabilité'),
                           ('Vulnérabilité dans Altbau', base + 'alerte/CERTFR-2024-ALE-016/', 'Mon, 02 Dec 2024 00:00:00 +0000', 'Une vulnérabilité'))
        notices = self.feed(('Multiples vulnérabilités dans les produits Beispiel', base + 'avis/CERTFR-2025-AVI-0001/', when, 'De multiples vulnérabilités'))
        documents = {'CERTFR-2025-ALE-001': dict(cves=[dict(name='CVE-2025-1000')], content='CVE-2025-1000 est activement exploitée.', revisions=[dict(revision_date='2025-01-10T00:00:00.000000')],
                                                 affected_systems=[dict(product=dict(name='N/A', vendor=dict(name='Beispiel')))], risks=[dict(description='Déni de service')]),
                     'CERTFR-2024-ALE-016': dict(cves=[dict(name='CVE-2025-1002')], revisions=[dict(revision_date='2025-01-15T00:00:00.000000')], closed_at='2025-01-15'),
                     'CERTFR-2025-AVI-0001': dict(cves=[dict(name='CVE-2025-1000'), dict(name='CVE-2025-1001')], content='', revisions=[dict(revision_date='2025-01-12T00:00:00.000000')],
                                                  affected_systems=[dict(product=dict(name='Tor', vendor=dict(name='Beispiel')))], risks=[dict(description='Élévation de privilèges'), dict(description='Unbekannt')])}
        calls = []

        def fetch(url, *_, **__):
            calls.append(url)
            if 'feed' in url:
                return alerts if 'alerte' in url else notices
            document = documents[url.split('/')[-3]]
            if document is None:
                raise app.FetchError('gescheitert')
            return json.dumps(document)
        rows = "SELECT id,title,severity,summary,substr(updated,1,10) FROM advisories ORDER BY id"
        expected = [('CERTFR-2024-ALE-016', 'Schwachstelle in Altbau', 'hoch', 'Une vulnérabilité', '2025-01-15'),
                    ('CERTFR-2025-ALE-001', 'Schwachstelle in Beispiel Tor', 'kritisch', 'Betroffen: Beispiel. Mögliche Folgen: Ausfall', '2025-01-10'),
                    ('CERTFR-2025-AVI-0001', 'Mehrere Schwachstellen in Produkten von Beispiel', '', 'Betroffen: Beispiel Tor. Mögliche Folgen: Erlangen höherer Rechte', '2025-01-12')]
        with patch.object(app, 'fetch', fetch):
            app.cert_fr()
            self.assertEqual(self.sql(rows), expected)
            calls.clear()
            app.cert_fr()
            self.assertEqual(sorted(u.split('/')[-3] for u in calls if 'json' in u), ['CERTFR-2024-ALE-016', 'CERTFR-2025-ALE-001'], 'Nur Warnungen werden erneut gelesen')
            self.assertEqual(self.sql(rows), expected, 'Der zweite Abruf verliert keine Einzelheiten')
            documents['CERTFR-2025-ALE-001'] = None
            app.cert_fr()
            self.assertEqual(self.sql(rows), expected, 'Ein gescheiterter Abruf auch nicht')
            self.assertNotIn('CERT-FR', app.status['notes'])
            notice = documents['CERTFR-2025-AVI-0001']
            notice['cves'].append(dict(name='CVE-2025-1003'))
            notice['affected_systems'][0]['product']['name'] = 'Tor \ud83d'
            app.cert_fr()
            self.assertEqual(self.sql("SELECT count(*) FROM links WHERE ref='CERTFR-2025-AVI-0001'"), [(2,)], 'Erst nach sechs Stunden')
            with app.database() as db:
                app.set_meta(db, 'certfr_full', '2025-01-01T00:00:00Z')
            app.cert_fr()
            self.assertEqual(self.sql("SELECT count(*) FROM links WHERE ref='CERTFR-2025-AVI-0001'"), [(3,)], 'Nachträge kommen an')
        self.assertEqual(self.sql('SELECT cve,text FROM flags'), [('CVE-2025-1000', 'CERT-FR meldet aktive Ausnutzung')])

    def test_cert_vde(self):
        page, target = 'https://certvde.com/de/advisories/VDE-2025-001/', 'https://beispiel.csaf-tp.certvde.com/.well-known/csaf/white/2025/vde-2025-001.json'
        raw = self.feed(('Beispiel: Steuerung', page, 'Fri, 10 Jan 2025 11:00:00 +0000', '[VDE-2025-001] Eine Lücke'))
        document = dict(document=dict(tracking=dict(initial_release_date='2022-05-01T10:00:00.000Z')), vulnerabilities=[dict(cve='CVE-2025-1000', scores=[dict(cvss_v3=dict(baseScore=7.5), cvss_v4=None)])])
        answers = {app.CERT_VDE: raw, page: '<a href="{}">CSAF</a>'.format(target).encode(), target: json.dumps(document)}
        with patch.object(app, 'fetch', side_effect=lambda url, *_, **__: answers[url]) as fetch:
            app.cert_vde()
            app.cert_vde()
            self.assertEqual(fetch.call_count, 4, 'Der zweite Abruf liest nur den Feed')
            row = 'SELECT severity,summary,substr(published,1,10),substr(updated,1,10),detail FROM advisories'
            self.assertEqual(self.sql(row), [('hoch', 'Eine Lücke', '2022-05-01', '2025-01-10', 1)])
            answers[app.CERT_VDE] = raw.replace('10 Jan', '17 Jan')
            for broken in (b'<h1>Wartung</h1>', b'<a href="' + target.encode() + b'">'):
                answers[page], answers[target] = broken, '[' * 200000
                app.cert_vde()
                self.assertEqual(self.sql(row), [('hoch', 'Eine Lücke', '2022-05-01', '2025-01-17', 0)], 'Die bekannte Stufe bleibt, geladen wird später')
                self.assertIn('CERT@VDE', app.status['notes'])
            # Nennt nur der Feed eine CVE, gilt eine Wartungsseite trotzdem nicht als gelesen. Fehlt das Dokument dauerhaft, zählt die Seite.
            answers[app.CERT_VDE], answers[page] = raw.replace('10 Jan', '18 Jan').replace('Eine Lücke', 'Eine Lücke CVE-2025-1009'), b'Wartung'
            app.cert_vde()
            self.assertEqual(self.sql('SELECT detail FROM advisories'), [(0,)])
            answers[page] = b'CVE-2025-1001 <a href="' + target.encode() + b'">'
            fetch.side_effect = lambda url, *_, **__: answers[url] if url != target else (_ for _ in ()).throw(app.FetchError('fehlt', 404))
            app.cert_vde()
            self.assertEqual(self.sql('SELECT detail,severity FROM advisories'), [(1, 'hoch')])
            self.assertEqual({r[0] for r in self.sql('SELECT cve FROM links')}, {'CVE-2025-1001', 'CVE-2025-1009'})
        self.assertEqual(self.sql('SELECT cve FROM links'), [('CVE-2025-1001',), ('CVE-2025-1009',)])
        for other in ('http://beispiel.csaf-tp.certvde.com/.well-known/csaf/white/2025/vde-2025-001.json', 'https://beispiel.example/.csaf-tp.certvde.com/.well-known/csaf/white/2025/vde-2025-001.json',
                      'https://beispiel.csaf-tp.certvde.com.example/.well-known/csaf/white/2025/vde-2025-001.json'):
            self.assertEqual(sources.cert_vde_document(other.encode()), '')
        self.assertEqual([sources.csaf_rating(json.dumps(d))[0] for d in (dict(document=dict(aggregate_severity=dict(text='Critical'))), dict())], ['kritisch', ''])

    def test_feed_cannot_choose_the_address(self):
        when = 'Fri, 10 Jan 2025 11:00:00 +0000'
        for read, link, expected in ((sources.cert_fr, 'https://192.168.1.1:8443/x?CERTFR-2025-AVI-0001', 'https://www.cert.cyber.gouv.fr/avis/CERTFR-2025-AVI-0001/'),
                                     (sources.cert_vde, 'https://192.168.1.1/VDE-2025-001/[1-2000]', 'https://certvde.com/de/advisories/VDE-2025-001/'),
                                     (sources.aws, 'https://192.168.1.1/security-bulletins/2025-001-aws/?x', 'https://aws.amazon.com/security/security-bulletins/2025-001-aws/')):
            self.assertEqual([e['url'] for e in read(self.feed(('Titel', link, when, '')))], [expected])
        self.assertEqual(sources.nhs(self.feed(('CC-1 - Titel', 'https://digital.nhs.uk.example/cc-1', when, ''))), [])

    def test_cert_eu_feed_stays_on_its_host(self):
        when, own = 'Fri, 10 Jan 2025 11:00:00 +0000', 'https://cert.europa.eu/publications/security-advisories/2025-001/'
        for link in ('https://192.168.1.1/admin?x=', 'https://cert.europa.eu.example/2025-001/', 'https://cert.europa.eu@192.168.1.1/', 'https://cert.europa.eu:8443/2025-001/', own):
            self.assertEqual([e['url'] for e in sources.cert_eu(self.feed(('2025-001: Titel', link, when, '')))], [own] if link == own else [], link)

    READERS = ((sources.bsi, 'https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2025-{:04}', 'Titel'), (sources.cert_eu, 'https://cert.europa.eu/{}', '2025-{:03}: Titel'),
               (sources.cert_at, 'https://www.cert.at/de/warnungen/2025/1/{}', 'Titel'), (sources.aws, 'https://aws.amazon.com/security/security-bulletins/2025-{:03}-aws/', 'Titel'),
               (sources.nhs, 'https://digital.nhs.uk/{}', 'CC-{} - Titel'), (sources.cert_fr, 'https://www.cert.cyber.gouv.fr/avis/CERTFR-2025-AVI-{:04}/', 'Titel'),
               (sources.cert_vde, 'https://certvde.com/de/advisories/VDE-2025-{:03}/', 'Titel'), (sources.cisco, 'https://sec.cloudapps.cisco.com/{}', 'Titel'),
               (sources.fortinet, 'https://fortiguard.fortinet.com/psirt/FG-IR-25-{:03}', 'Titel'))

    def listing(self, link, title, *dates):
        return self.feed(*((title.format(i), link.format(i), when, 'Text') for i, when in enumerate(dates, 1)))

    def test_one_broken_entry_stops_no_feed(self):
        good = 'Fri, 10 Jan 2025 11:00:00 +0000'
        for read, link, title in self.READERS:
            for broken in ('', 'gestern'):
                found = read(self.listing(link, title, broken, good, good))
                self.assertEqual((len(found), len(found.bad)), (2, 1), read.__name__)
                for dates in ((broken,), (broken, good), (broken, broken, good)):
                    with self.assertRaisesRegex(ValueError, 'nicht lesbar'):
                        read(self.listing(link, title, *dates))
        # Was Lagebild ohnehin übergeht, zählt nicht mit. Sonst verdeckte es ein geändertes Format.
        with self.assertRaises(ValueError):
            sources.bsi(self.listing('https://wid.cert-bund.de/{}', 'Anderes', *[good] * 9).replace('</channel>', '<item><link>https://wid.cert-bund.de/?name=WID-SEC-2025-0001</link></item></channel>'))

    def test_broken_package_advisory(self):
        note = lambda n, **extra: dict(dict(ghsa_id='GHSA-' + str(n), cve_id='CVE-2025-1000', summary='x', html_url='https://github.com/advisories/GHSA-1', published_at='2025-01-10T00:00:00Z', updated_at='2025-01-10T00:00:00Z'), **extra)
        rows = [note(i) for i in range(98)] + [note(98, published_at='2025-01-09T00:00:00Z'), note(99, summary=None, updated_at=None, published_at=None)]
        urls, pages = [], [rows, [note(100), None, note(101), dict(withdrawn_at='x')]]
        with patch.object(app, 'fetch', side_effect=lambda url, *_, **__: urls.append(url) or json.dumps(pages[len(urls) - 1])), patch('builtins.print'):
            app.github()
        self.assertTrue(urls[1].endswith('..2025-01-09T00:00:00Z'), 'Weiter geht es ab dem letzten lesbaren Eintrag')
        self.assertEqual(self.sql('SELECT count(*) FROM advisories'), [(101,)])
        self.assertEqual(app.status['notes'], {'GitHub Advisories': '2 Einträge nicht lesbar'})
        with self.assertRaises(ValueError):
            sources.github(json.dumps([dict(id=1), dict(id=2)]))

    def test_unreadable_entries_are_shown(self):
        good, link = 'Fri, 10 Jan 2025 11:00:00 +0000', self.READERS[0][1]
        raw = self.listing(link, 'Titel', good, good, good)
        answers = [raw, *['{}'] * 3, self.listing(link, 'Titel', good, 'kaputt', good), '{"vulnerabilities": 1}']
        with patch.object(app, 'fetch', side_effect=lambda *_, **__: answers.pop(0)), patch('builtins.print'):
            app.bsi()
            self.assertEqual(app.status['notes'], {})
            self.sql("UPDATE advisories SET detail=0 WHERE id='WID-SEC-2025-0003'")
            app.bsi()
        self.assertEqual(self.sql('SELECT id FROM advisories ORDER BY id'), [('WID-SEC-2025-000{}'.format(i),) for i in (1, 2, 3)], 'Der übersprungene Hinweis bleibt gespeichert')
        note = app.status['notes']['BSI / CERT-Bund']
        self.assertEqual(note, '1 Eintrag nicht lesbar · 1 Hinweise noch ohne CVE-Zuordnung, werden beim nächsten Abruf nachgeladen')
        self.assertEqual(sprache.english(note), '1 entry could not be read · 1 advisory not yet linked to CVEs, they will be loaded with the next update')
        self.assertEqual(sprache.english('Zu viele Einträge nicht lesbar: 3 von 4'), 'Too many entries could not be read: 3 of 4')

    def test_only_the_newest_daily_report_counts(self):
        good, link = 'Fri, 10 Jan 2025 11:00:00 +0000', 'https://www.cert.at/de/tagesberichte/{}'
        found = sources.cert_at_daily(self.listing(link, 'Bericht', good, 'kaputt', 'kaputt'))
        self.assertEqual(([e['url'][-1] for e in found], found.bad), (['1'], []), 'Ältere Berichte braucht niemand')
        found = sources.cert_at_daily(self.listing(link, 'Bericht', 'kaputt', 'kaputt', good))
        self.assertEqual(([e['url'][-1] for e in found], len(found.bad)), (['3'], 2))
        with self.assertRaisesRegex(ValueError, '2 von 2'):
            sources.cert_at_daily(self.listing(link, 'Bericht', 'kaputt', 'kaputt'))

    def test_broken_report(self):
        item = lambda n, when='Fri, 10 Jan 2025 11:00:00 GMT', link='https://www.bleepingcomputer.com/{}': ('Cyberattack on hospital ' + str(n), link.format(n), when, '')
        with patch('builtins.print'):
            app.reports('BleepingComputer', self.feed(item(1), item(2), item(3)))
            self.assertEqual(app.status['notes'], {})
            app.reports('BleepingComputer', self.feed(item(1), item(2, ''), item(4), item(5, link='https://[x/'), item(6), item(7, link='https://example.org/')))
        self.assertEqual(self.sql('SELECT title FROM reports ORDER BY title'), [('Cyberattack on hospital {}'.format(n),) for n in (1, 2, 3, 4, 6)])
        self.assertEqual(app.status['notes'], {'BleepingComputer': '2 Einträge nicht lesbar'})
        self.assertEqual(json.loads(self.sql("SELECT value FROM meta WHERE key='feed:BleepingComputer'")[0][0]), dict(read=6, kept=3))
        google = [self.feed(*(('Cyberangriff auf Klinik ' + str(n), 'https://news.google.com/' + str(n), when, '') for n in range(k, k + 3))) for k, when in ((10, item(1)[2]), (20, 'kaputt'), (30, item(1)[2]))]
        with self.assertRaisesRegex(ValueError, '3 von 3'):
            app.reports(app.GERMAN, *google)
        self.assertEqual(self.sql("SELECT count(*) FROM reports WHERE title LIKE '%Klinik%'"), [(0,)], 'Ein ganz unlesbarer Feed fällt auch neben zwei guten auf')

    @contextmanager
    def curl(self, answer=b'', code=22):
        """Statt curl: sammelt die Aufrufe als {Adresse: Aufruf}."""
        calls = {}

        class Done:
            def __init__(self, command, **_):
                calls[command[-1]] = command
                self.stdout, self.stderr, self.returncode = io.BytesIO(answer), io.BytesIO(b''), code
            __enter__ = lambda self: self
            __exit__ = kill = lambda self, *_: None
        with patch.object(app.subprocess, 'Popen', Done):
            yield calls

    def test_limits_per_source(self):
        """Feeds und einzelne Hinweise bleiben klein. Die großen Datenbestände brauchen mehr."""
        option = lambda command, name: int(command[command.index(name) + 1])
        self.sql("INSERT INTO meta VALUES('nvd_complete','x')")
        self.sql("INSERT INTO fetches VALUES('modified',?,NULL,NULL,NULL)", app.now())
        with self.curl() as calls, patch('builtins.print'):
            self.assertTrue(app.start_sync())
            with app.lock:
                pass
        found = {url: option(command, '--max-filesize') for url, command in calls.items()}
        large = {url for url, most in found.items() if most == 75000000}
        self.assertEqual(large, {app.KEV, app.NVD.format('modified'), app.RELEASE, app.EPSS, app.MSRC + 'updates', app.BREACHES, app.RANSOMLOOK, app.ketten.TED,
                                 app.GITHUB.format('2025-01-01', '2025-01-30T23:59:59Z'), app.RANSOMWARE_LIVE.format(2024, 12)})
        small = {app.BSI, app.CERT_EU, app.CERT_AT, app.CERT_FR[0], app.CERT_VDE, app.AWS, app.NHS, app.CISCO, app.FORTINET, app.NIST_STATUS, *(url for url, _ in app.GUIDANCE.values()), *app.RSS.values()}
        self.assertEqual({url: most for url, most in found.items() if url not in large}, dict.fromkeys(small, 10000000))
        # Entpackt gilt dieselbe Grenze. curl selbst zählt nur, was übertragen wird.
        with self.curl(b'x' * 10000001, 0):
            with self.assertRaisesRegex(app.FetchError, 'Antwort zu groß bei x.example'):
                app.document('https://x.example/')
            self.assertEqual(len(app.fetch('https://x.example/')), 10000001)
        for left, expected in ((500, 120), (30.5, 30), (-5, 1)):
            with self.curl(b'', 0) as calls:
                app.document('https://x.example/', time.monotonic() + left + .4)
            self.assertEqual(option(calls['https://x.example/'], '--max-time'), expected)

    def test_hanging_documents_leave_time_for_other_sources(self):
        link, when = self.READERS[0][1], 'Fri, 10 Jan 2025 11:00:00 +0000'
        raw, order, hang = self.listing(link, 'CVE-2025-1000', *[when] * 40), [], True

        def fetch(url, *_, **__):
            if url == app.BSI:
                return raw
            order.append('WID-SEC-2025-' + url[-9:-5])
            if hang:
                time.sleep(.2)
                raise app.FetchError('Zeitüberschreitung')
            return '{}'
        note = lambda n: {'BSI / CERT-Bund': str(n) + ' Hinweise noch ohne CVE-Zuordnung, werden beim nächsten Abruf nachgeladen'}
        with patch.object(app, 'fetch', fetch), patch('builtins.print'), patch.object(app, 'postponed', {}):
            with patch.object(app, 'DETAIL_TIME', .3):
                started = time.monotonic()
                app.bsi()
                self.assertLess(time.monotonic() - started, 1)
            first = set(order)
            self.assertLess(len(first), 40)
            self.assertEqual((self.sql('SELECT count(*),sum(detail) FROM advisories'), app.status['notes']), ([(40, 0)], note(40)), 'Offenes wird wie bisher gemeldet')
            order.clear()
            app.status['notes'].clear()
            hang = False
            with patch.object(app, 'ThreadPoolExecutor', lambda _, pool=app.ThreadPoolExecutor: pool(1)):  # Mit mehreren Threads ist die Reihenfolge Zufall.
                app.bsi()
            self.assertEqual((len(order), app.status['notes']), (40, {}))
            self.assertFalse(first & set(order[:40 - len(first)]), 'Zuerst, wofür zuletzt keine Zeit blieb')
        self.assertEqual(self.sql('SELECT sum(detail) FROM advisories'), [(40,)])

    def test_no_time_left_keeps_known_details(self):
        raw = self.listing('https://www.cert.cyber.gouv.fr/alerte/CERTFR-2025-ALE-{:03}/', 'Titel', 'Fri, 10 Jan 2025 11:00:00 +0000')
        page = json.dumps(dict(cves=[dict(name='CVE-2025-1000')], affected_systems=[dict(product=dict(name='Tor'))]))
        rows = 'SELECT summary,detail,(SELECT count(*) FROM links) FROM advisories'
        with patch.object(app, 'fetch', side_effect=lambda url, *_, **__: raw if 'feed' in url else page), patch('builtins.print'), patch.object(app, 'postponed', {}):
            app.cert_fr()
            before = self.sql(rows)
            self.assertEqual(before, [('Betroffen: Tor', 1, 1)])
            self.sql("DELETE FROM meta WHERE key='certfr_full'")
            with patch.object(app, 'DETAIL_TIME', 0):
                app.cert_fr()
            self.assertEqual((self.sql(rows), app.status['notes']), (before, {}))
            self.assertEqual(self.sql("SELECT * FROM meta WHERE key='certfr_full'"), [], 'Der volle Durchgang wird nachgeholt')

    def test_broken_text_stays_fast(self):
        started = time.process_time()
        for part in ('<p>', '<script ', '<a', '</script '):
            sources.text(part * 40000)
            sources.nhs(self.feed(('CC-1 - Titel', 'https://digital.nhs.uk/cc-1', 'Fri, 10 Jan 2025 11:00:00 GMT', html.escape(part * 40000))))
        self.assertLess(time.process_time() - started, 5)
        self.assertEqual(sources.text('A<script>x</script>B <b title="1">C</b> 1 < 2'), 'A B C 1 < 2')
        self.assertEqual(sources.text('a\ud83db'), 'ab')
        self.assertEqual(sources.text('Filtert &lt;script&gt; nicht. CVE-2025-1000'), 'Filtert nicht. CVE-2025-1000', 'Nur erwähnt, nicht geschlossen')
        self.assertEqual((sources.https('https://x.example/\ud83d'), sources.https('https://x.example/a')), ('', 'https://x.example/a'))

    def test_aws_keeps_no_text(self):
        raw = self.feed(('Issue with Beispiel', 'https://aws.amazon.com/security/security-bulletins/rss/2025-001-aws/', 'Fri, 10 Jan 2025 11:00:00 +0000', 'Langer Text zu CVE-2025-1000'),
                        ('Fremd', 'https://example.org/2025-002-aws/', 'Fri, 10 Jan 2025 11:00:00 +0000', ''))
        entry, = sources.aws(raw)
        self.assertEqual((entry['id'], entry['url'], entry['cves'], entry['summary']), ('AWS-2025-001', 'https://aws.amazon.com/security/security-bulletins/2025-001-aws/', ['CVE-2025-1000'], ''))

    def test_nhs(self):
        body = '&lt;p&gt;Severity: Medium&lt;/p&gt;&lt;p&gt;CVE-2025-1000 text&lt;/p&gt;&lt;p&gt;CVE-2025-1000 text&lt;/p&gt;&lt;p&gt;Updated: 23 January 2025&lt;/p&gt;'
        raw = self.feed(('CC-1 - Exploited Vulnerability in Beispiel', 'https://digital.nhs.uk/cyber-alerts/2025/cc-1', 'Fri, 10 Jan 2025 11:00:00 GMT', body),
                        ('CC-2 - Vulnerability in Beispiel', 'https://digital.nhs.uk/cyber-alerts/2025/cc-2', 'Fri, 10 Jan 2025 11:00:00 GMT', body)).replace('<description>', '<category>High</category><description>')
        first, second = sources.nhs(raw)
        self.assertEqual((first['id'], first['title'], first['severity'], first['summary']), ('CC-1', 'Exploited Vulnerability in Beispiel', 'hoch', 'CVE-2025-1000 text'))
        self.assertEqual((first['exploited'], second['exploited']), (['CVE-2025-1000'], []))
        self.assertEqual((first['published'][:10], first['updated'][:10]), ('2025-01-10', '2025-01-23'))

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

    def test_encoded_host_is_not_local(self):
        """curl löst %2e auf. Ohne sichtbaren Punkt sähe der Name sonst nach dem eigenen Netz aus."""
        for host in ('ai%2eexample%2ecom', '8%2e8%2e8%2e8'):
            self.assertFalse(ki.is_local(host), host)
            for scheme in ('http', 'https'):
                with self.subTest(host), self.assertRaisesRegex(ValueError, 'ungültige Zeichen'):
                    ki.update(ki.DEFAULTS, dict(self.GOOD, url=scheme + '://' + host + '/v1', personal=True))
        self.assertEqual(ki.check_url('http://mein_server-1:80/a%2eb'), 'http://mein_server-1:80/a%2eb')

    def test_file(self):
        self.assertEqual(ki.load(app.DB), ki.DEFAULTS)
        ki.save(app.DB, ki.update(ki.DEFAULTS, self.GOOD))
        self.assertEqual(ki.load(app.DB)['key'], 'geheim-123')
        for file in app.DB.parent.iterdir():
            self.assertFalse(file.is_file() and b'geheim-123' in file.read_bytes(), file.name)
        datenbank.store(app.DB, 'ki', '{"enabled": 1, "url"')
        with patch('builtins.print'):
            self.assertEqual(ki.load(app.DB), ki.DEFAULTS)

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
        ki.save(app.DB, settings)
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
        self.assertNotRegex(json.dumps(app.ai_facts(False)), 'Geheimfirma|Spezialprodukt|7\\.7\\.7|Watchlist|[Bb]etroffenheit')
        # Die Stufe geht mit, weil sie nur die weltweite Lage beschreibt. Eigene Produkte ändern sie nicht, siehe test_own_products_do_not_change_the_world.
        with app.database() as db:
            self.assertEqual(app.ai_facts(False)['uebersicht']['bedrohungsstufe_weltweit']['punkte_von_100'], analysis.threat(app.threat_facts(db))['score'])
        self.assertIn('Spezialprodukt', json.dumps(app.ai_facts(True)['watchlist']))
        app.store_claims('RansomLook', [dict(id='1', source='RansomLook', victim='Angebliches Opfer', domain='', grp='g', sector='', country='', discovered='2025-01-29T00:00:00Z', url='https://www.ransomlook.io/', press='', period='')])
        app.changed()
        self.assertNotIn('Angebliches', json.dumps(app.ai_facts(True), ensure_ascii=False))

    def test_only_changed_parts_are_requested(self):
        settings = ki.update(ki.DEFAULTS, self.GOOD)
        ki.save(app.DB, settings)
        with patch.object(ki, 'ask', return_value='Text.') as ask:
            app.summarize(settings, False)
            self.assertEqual(ask.call_count, 4)
            app.summarize(settings, False)
            self.assertEqual(ask.call_count, 4)
            app.summarize(settings, True)
            self.assertEqual(ask.call_count, 8)
            ki.save(app.DB, dict(settings, enabled=False))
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
        tenable.save(app.DB, dict(tenable.DEFAULTS, **dict(self.GOOD, **settings)))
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

    def test_dripping_answer_ends_in_time(self):
        body, clock, step = json.dumps(dict(response='x' * 3000, error_code=0)).encode(), [0], [0]

        class Drip(io.RawIOBase):
            def __init__(self, data):
                self.data = io.BytesIO(data)

            def readable(self):
                return True

            def readinto(self, target):
                clock[0] += step[0]
                return self.data.readinto(memoryview(target)[:1 if step[0] else 500])

        def ask(head, data):
            response = http.client.HTTPResponse(unittest.mock.Mock(makefile=lambda mode: io.BufferedReader(Drip(b'HTTP/1.1 200 OK\r\n' + head + b'\r\n' + data))))
            response.begin()
            clock[0] = 0
            with patch.object(tenable, 'Connection', return_value=unittest.mock.Mock(getresponse=lambda: response)), patch.object(tenable.time, 'monotonic', lambda: clock[0]):
                return tenable.request(dict(tenable.DEFAULTS, **self.GOOD), 'currentUser')

        for head, data in ((b'Content-Length: %d\r\n' % len(body), body), (b'Transfer-Encoding: chunked\r\n', b'%x\r\n%s\r\n5\r\n%s\r\n0\r\n\r\n' % (len(body) - 5, body[:-5], body[-5:])), (b'', body)):
            with self.subTest(head):
                step[0] = 0
                self.assertEqual(ask(head, data), 'x' * 3000)
                step[0] = 10
                with self.assertRaisesRegex(tenable.TenableError, 'Zeitüberschreitung'):
                    ask(head, data)
                self.assertLess(clock[0], 400, 'Die Grenze gilt während der Antwort, nicht erst an ihrem Ende')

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
        self.assertNotRegex(json.dumps(app.ai_facts(True), ensure_ascii=False), 'geheimserver|10\\.9\\.8|Tenable|eigenen? System|[Bb]etroffenheit')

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
            tenable.save(app.DB, dict(tenable.DEFAULTS, **self.GOOD))
            with self.server([self.row('CVE-2021-44228')]):
                app.scan_fetch()
        self.assertEqual(fetch.call_args[0][0], app.KEV)
        self.assertFalse(app.overview({})['scan']['catalog'])

    def test_changes_during_a_run(self):
        self.connect(self.row('CVE-2021-44228'))
        calls = []

        def request(*args, **_):
            calls.append(1)
            tenable.save(app.DB, dict(tenable.DEFAULTS))
            raise tenable.TenableError('Zeitüberschreitung') if len(calls) == 2 else AssertionError('Anfrage nach dem Löschen')
        with patch.object(tenable, 'request', side_effect=[dict(results=[dict(cveID='CVE-2021-44228')] * tenable.PAGE)]) as sent, \
                patch.object(tenable, 'number', side_effect=lambda v: tenable.save(app.DB, dict(tenable.DEFAULTS)) or 0):
            app.scan_fetch()
        self.assertEqual((sent.call_count, app.status['errors']), (1, {}), 'Nach dem Löschen geht nichts mehr hinaus')
        tenable.save(app.DB, dict(tenable.DEFAULTS, **self.GOOD))
        with patch.object(tenable, 'request', side_effect=lambda *a, **k: request()):
            calls.append(1)
            app.scan_fetch()
        self.assertEqual(app.status['errors'], {}, 'Der Fehler einer gelöschten Verbindung zählt nicht')

    def test_delete_wins_over_pending_save(self):
        self.connect(self.row('CVE-2021-44228'))
        with patch.object(app, 'start_scan'):
            with patch.object(tenable, 'check', side_effect=lambda _: app.scan_save(dict(forget=True))), self.assertRaisesRegex(ValueError, 'inzwischen geändert'):
                app.scan_save(dict(self.GOOD, access='', secret='', days=90))
        self.assertEqual(tenable.load(app.DB), tenable.DEFAULTS)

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

    def test_incomplete_scan_fixes_nothing(self):
        """Eine leere oder gekürzte Liste belegt keine Behebung."""
        def log(*keys):
            with app.database() as db:
                app.log_risks(db, dict(level=dict(score=50), own=[dict(key=k, title=k, kind='cve', score=70, cve=k[4:]) for k in keys]))
            return self.sql('SELECT reason FROM risk_log')
        rows = self.row('CVE-2025-1000'), self.row('CVE-2021-44228', '10.0.0.2', 'srv2')
        self.connect(*rows)
        log('cve CVE-2021-44228')
        self.connect()
        self.assertEqual(log(), [(None,)], 'leer')
        with patch.object(tenable, 'PAGE', 1), patch.object(tenable, 'MAX_PAGES', 1):
            self.connect(*rows)
        self.assertIn('Nur die ersten 1 von 2', self.sql("SELECT value FROM meta WHERE key='scan_note'")[0][0])
        self.assertEqual(log(), [(None,)], 'gekürzt')
        self.connect(rows[0])
        self.assertEqual(log(), [('nicht mehr gemeldet',)], 'Auch ein akzeptiertes Risiko fehlt in der Liste')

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
        self.assertEqual(tenable.load(app.DB), tenable.DEFAULTS, 'Vor der Bestätigung wird nichts gespeichert')
        self.connect(self.row('CVE-2021-44228'))
        with patch.object(app, 'start_scan'):
            app.scan_save(dict(forget=True))
        self.assertEqual([self.sql('SELECT count(*) FROM ' + t)[0][0] for t in ('scan', 'systems', 'hits')], [0, 0, 0])
        self.assertFalse(tenable.load(app.DB)['access'])

    def test_impact(self):
        self.assertEqual(analysis.impact('AV:L/AC:L/PR:H/UI:R/S:U/C:N/I:L/A:H'), dict(how='nur lokal, mit Administratorrechten, nur mit Zutun eines Nutzers', effect='System lahmlegen', open=False))
        self.assertEqual(analysis.impact('AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N')['effect'], 'begrenzte Auswirkung')
        for value in ('', None, 'AV:N/AC:L/Au:N/C:C/I:C/A:C', 'quatsch'):
            self.assertEqual(analysis.impact(value)['how'], '')


class ThreatTest(unittest.TestCase):
    """Beispiele, an denen die Regeln geprüft sind."""

    def level(self, stale=(), **changes):
        facts = dict(kev7=2, epss10=10, critical=(100, 330), news=(10, 33), ransom=(100, 330),
                     fresh={k: k not in stale for k in ('kev', 'epss', 'critical', 'news', 'ransom')})
        facts.update(changes)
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

    OWN = dict(entries=0, kev_confirmed=0, kev_possible=0, critical_confirmed=0, critical_possible=0, unversioned=0, current=True, scan=False, scan_ok=None, scan_stale=True, scan_cves=0, scan_kev=0)

    def test_own_exposure(self):
        scan = dict(scan=True, scan_ok='2025-01-10T00:00:00Z', scan_stale=False, scan_cves=5)
        for facts, step, words in (({}, 0, 'keine Produkte'), (dict(entries=2), 1, 'hinterlegten Produkten'), (dict(entries=1, kev_confirmed=1), 3, '1 bestätigt'), (dict(entries=1, kev_possible=1), 2, '1 möglich'),
                                   (dict(entries=1, critical_confirmed=2), 2, 'Kritische'), (dict(entries=2, unversioned=1), 2, '1 von 2'), (dict(entries=1, current=False), 2, 'älter als 3 Tage'),
                                   (scan, 1, 'laut Tenable'), (dict(scan, scan_kev=4), 3, 'Tenable: 4'), (dict(scan, scan_cves=0), 2, 'keine CVEs'), (dict(scan=True), 2, 'noch keine Daten'),
                                   (dict(scan, scan_stale=True), 2, '10.01.2025')):
            found = analysis.exposure(dict(self.OWN, **facts))
            self.assertEqual((found['step'], words in ' '.join(found['parts'])), (step, True), facts)
        # Ein alter Befund verschwindet nicht und wird nicht harmloser, er trägt nur sein Datum.
        old = analysis.exposure(dict(self.OWN, **dict(scan, scan_kev=4, scan_stale=True)))
        self.assertEqual((old['step'], len(old['parts'])), (3, 2))

    def test_missing_source_is_named(self):
        found = self.level(missing=dict(news=['Google News'], ransom=[]))
        self.assertTrue(found['partial'])
        self.assertIn('Ohne Google News', next(f['rule'] for f in found['factors'] if f['key'] == 'news'))
        self.assertFalse(self.level()['partial'])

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
        with app.database() as db:
            app.save_account(db, 'Chefin', konto.digest(self.PASSWORD))
            self.local = 'lagebild_session=' + app.open_session(db, '', app.LOCAL)

    PASSWORD = 'ein langes Passwort'

    def call(self, method, path, body=None, **headers):
        """Ohne eigenes Cookie als Admin. Cookie='' ruft ohne Anmeldung auf."""
        headers.setdefault('Cookie', self.local)
        connection = http.client.HTTPConnection('127.0.0.1', self.server.server_port, timeout=10)
        connection.request(method, path, body, {k.replace('_', '-'): v for k, v in dict(dict(Host=self.host), **headers).items()})
        response = connection.getresponse()
        data = response.read()
        connection.close()
        return response.status, data, response.headers


class OwnTest(Base):
    """Eigene Lieferantenliste. Alle Firmen sind erfunden."""
    USER = dict(name='Chefin', mail='', role=app.ADMIN)
    notice, supply = SupplyTest.notice, SupplyTest.supply

    def add(self, name, **fields):
        return app.own_save(dict(name=name, **fields), self.USER)['id']

    def rows(self):
        return {r['name']: r for r in app.own_list({})['rows']}

    def claims(self, *victims):
        """Je Eintrag (Name, Tag) oder (Name, Tag, weitere Felder)."""
        app.store_claims('ransomware.live', [dict(dict(id='{} {}'.format(v[0], v[1]), source='ransomware.live', victim=v[0], domain='', grp='g', sector='', country='', discovered=v[1] + 'T00:00:00Z',
                                                       url='https://www.ransomware.live/id/1', press='', period=v[1][:7]), **(v[2] if len(v) > 2 else {})) for v in victims], ['2025-01', '2025-02'])
        app.changed()
        app.collect_cases()

    def report(self, title, day='2025-01-20', url='https://example.org/1', topic='Angriff'):
        self.sql('INSERT OR REPLACE INTO reports VALUES(?,?,?,?,?)', title, day, url, 'Testblatt', topic)
        app.changed()
        app.collect_cases()

    def test_fields(self):
        for value, wanted in (('https://www.Muster.de/de/', 'muster.de'), ('info@muster.example', 'muster.example'), ('bücher.example', 'xn--bcher-kva.example'), ('muster.de:443', 'muster.de'), ('', '')):
            self.assertEqual(eigene.domain(value), wanted)
        for value in ('10.0.0.1', 'a..b', 'localhost', '<script>'):
            with self.assertRaises(ValueError):
                eigene.domain(value)
        self.assertEqual([eigene.until(v) for v in ('31.12.2027', '2027-12-31', '1.1.28', 'Unbefristet', '')], ['2027-12-31', '2027-12-31', '2028-01-01', 'unbefristet', ''])
        for wrong in (dict(name=''), dict(name='…'), dict(name='x' * 121), dict(name='a', weight='egal'), dict(name='a', until='31.02.2027'), dict(name='a', fremd='x'), dict(name=1)):
            with self.assertRaises(ValueError):
                eigene.check(wrong)
        # Alle Felder am Anschlag passen in eine Anfrage.
        full = dict(name='ü' * 120, domain='muster.de', until='31.12.2027', weight='hoch', access='dauernd', data='ja', **{f: 'ü' * limit for f, (_, limit) in eigene.TEXTS.items()})
        self.assertLess(len(json.dumps(full, ensure_ascii=False).encode()), 8192)

    def test_add_change_delete(self):
        self.supply(self.notice('1-2025', ['Klinik A'], ['Musterwerke GmbH']))
        number = self.add('Musterwerke GmbH', ref='musterwerke', domain='muster.de', weight='hoch')
        row = self.rows()['Musterwerke GmbH']
        self.assertEqual((row['state'], row['weight'], row['links'][0]['key']), ('ruhig', 'hoch', 'musterwerke'))
        for wrong in ('MUSTERWERKE GmbH', 'Musterwerke  GmbH'):
            with self.assertRaisesRegex(ValueError, 'gibt es schon'):
                self.add(wrong)
        with self.assertRaisesRegex(ValueError, 'inzwischen geändert'):
            app.own_save(dict(id=number, name='Musterwerke GmbH', changed='alt'), self.USER)
        app.own_save(dict(id=number, name='Musterwerke GmbH', changed=row['changed'], number='4711'), self.USER)
        self.assertEqual((self.rows()['Musterwerke GmbH']['number'], self.rows()['Musterwerke GmbH']['weight']), ('4711', ''))
        with self.assertRaisesRegex(ValueError, 'schon vergeben'):
            self.add('Andere Firma', number='4711')
        self.claims(('Musterwerke GmbH', '2025-01-20'))
        app.own_delete(dict(id=number), self.USER)
        self.assertEqual([self.sql('SELECT count(*) FROM ' + t) for t in ('suppliers', 'supplier_links', 'supplier_cases', 'supplier_proofs')], [[(0,)]] * 4)

    def test_another_company_in_the_form_needs_a_yes(self):
        """Aus „Musterwerke Nord“ „Beispielhaus Süd“ zu machen, überträgt Zuordnung und Meldungen. Wie beim Einlesen fragt Lagebild vorher."""
        self.supply(self.notice('1-2025', ['Klinik A'], ['Musterwerke Nord GmbH']))
        number = self.add('Musterwerke Nord GmbH', ref='musterwerke nord')
        self.report('Musterwerke Nord bestätigt Cyberangriff')
        save = lambda name, **more: app.own_save(dict(id=number, name=name, changed=self.sql('SELECT changed FROM suppliers')[0][0], **more), self.USER)
        for name in ('Beispielhaus Süd', 'Musterwerke', 'Musterwerke Nord Holding Süd'):
            for more in ({}, dict(andere=False), dict(andere='ja')):
                with self.assertRaisesRegex(konto.Denied, 'eine andere Firma') as refused:
                    save(name, **more)
        self.assertEqual((refused.exception.code, list(self.rows())), (409, ['Musterwerke Nord GmbH']))
        self.assertTrue(sprache.english(str(refused.exception)).startswith('This is a different company'))
        for name in ('MUSTERWERKE NORD AG', 'Musterwerke-Nord', 'MusterWerke Nord Deutschland GmbH', 'Musterwerke  nord', 'Muster Werke Nord'):
            save(name)
        save('Müller Nord', andere=True)
        row = self.rows()['Müller Nord']
        self.assertEqual((row['state'], row['links'][0]['key'], len(row['open'])), ('gemeldet', 'musterwerke nord', 1), 'Mit Ja geht alles über')
        for name in ('Mueller Nord GmbH', 'Müller Nord AG', 'Müller Nord AG'):
            save(name)

    def test_form_asks_before_another_company(self):
        """Das Ja gilt nur für den Namen, nach dem gefragt wurde."""
        found = browser("""
         globalThis.FormData=class{constructor(form){this.form=form}*[Symbol.iterator](){for(const e of this.form.querySelectorAll('input'))yield [e.attrs.name,e.value]}}
         const sent=[],row={id:7,name:'Alt GmbH',changed:'x',links:[],proposals:[],past:[],open:[]}
         answer=async(path,options)=>{if(path!=='/eigene/speichern')return {data:{rows:[],counts:{},stale:[],total:0}}
          const d=JSON.parse(options.body);sent.push([d.name,d.andere??null]);return d.andere?{data:{id:7}}:{status:409,data:{error:'Das ist eine andere Firma als bisher'}}}
         ownForm(row)
         const form=$('info').querySelector('form'),name=form.querySelectorAll('input').find(e=>e.attrs.name==='name'),button=form.querySelectorAll('button').find(e=>e.attrs.type==='submit')
         const label=()=>button.textContent,submit=async()=>{await form.onsubmit({preventDefault(){},submitter:button,target:form});await rest()}
         const seen=[label()]
         name.value='Neu GmbH';name.oninput();await submit();seen.push(label());const held=button.disabled
         for(const t of [...timers.values()])if(!button.disabled)break;else if(/disabled/.test(t.run))t.run()
         const freed=!button.disabled
         name.value='Neuer GmbH';name.oninput();seen.push(label(),form.textContent.includes('andere Firma'));await submit();seen.push(label());await submit()
         show({sent,seen,held,freed,open:$('detail').open})""")
        self.assertEqual((found.pop('held'), found.pop('freed')), (True, True), 'Ein Doppelklick ist noch keine Antwort')
        self.assertEqual(found, dict(sent=[['Neu GmbH', None], ['Neuer GmbH', None], ['Neuer GmbH', True]], seen=['Speichern', 'Ja, andere Firma', 'Speichern', False, 'Ja, andere Firma'], open=False))

    def test_nothing_is_matched_silently(self):
        self.supply(self.notice('1-2025', ['Klinik A'], ['Musterwerke GmbH']), self.notice('2-2025', ['Klinik B'], ['Musterwerke Nord AG']))
        number = self.add('Musterwerke')
        row = self.rows()['Musterwerke']
        self.assertEqual((row['state'], row['matched'], {p['name'] for p in row['proposals']}), ('zuordnen', False, {'Musterwerke GmbH', 'Musterwerke Nord AG'}))
        app.own_assign(dict(id=number, ref='musterwerke nord', state='nein'), self.USER)
        self.assertEqual([p['name'] for p in self.rows()['Musterwerke']['proposals']], ['Musterwerke GmbH'])
        app.own_assign(dict(id=number, unlisted=True), self.USER)
        self.assertEqual(self.rows()['Musterwerke']['state'], 'ruhig')
        # Ohne Vorschlag gibt es nichts zu entscheiden. Ein Allerweltswort lässt sich trotzdem nur mit Webseite beobachten.
        self.add('Unbekannt und Söhne')
        self.add('Software GmbH')
        self.add('Service AG', domain='service.example')
        self.assertEqual({n: r['state'] for n, r in self.rows().items() if n != 'Musterwerke'}, {'Unbekannt und Söhne': 'ruhig', 'Software GmbH': 'zuordnen', 'Service AG': 'ruhig'})

    def test_linked_name_that_no_headline_can_match(self):
        """Eine Zuordnung lässt auch kurze Namen gelten, als offene Frage. Bei Allerweltswörtern reicht der Name nie, der Hinweis bleibt."""
        self.supply(self.notice('1-2025', ['Klinik A'], ['Qxo GmbH', 'SAP AG', 'Musterwerke GmbH', 'Digital GmbH', 'RISE GmbH']))
        for name in ('Qxo GmbH', 'SAP AG', 'Musterwerke GmbH', 'Digital GmbH', 'RISE GmbH'):
            self.add(name, ref={'Digital GmbH': 'digital deu'}.get(name) or ketten.firm(name)[0])
        self.add('Software GmbH')
        for number, title in enumerate(('Cyberangriff auf Qxo GmbH', 'Digital attack on ministry', 'Cyberangriff auf Digital-Ministerium', 'Ransomware attacks on the rise', 'Cyberangriff auf Software GmbH')):
            self.report(title, url='https://example.org/{}'.format(number))
        self.assertEqual({n: (r['state'], r['vague']) for n, r in self.rows().items()},
                         {'Qxo GmbH': ('pruefen', False), 'SAP AG': ('ruhig', False), 'Musterwerke GmbH': ('ruhig', False), 'Digital GmbH': ('ruhig', True), 'RISE GmbH': ('ruhig', True), 'Software GmbH': ('zuordnen', False)})

    def test_short_name_needs_the_link(self):
        """„Qxo“ allein beweist nichts. Erst mit Zuordnung wird daraus eine Frage, und ohne sie verschwindet auch die Frage."""
        self.supply(self.notice('1-2025', ['Klinik A'], ['Qxo GmbH']), self.notice('2-2025', ['Klinik A'], ['Software AG']))
        short, general = self.add('Qxo GmbH'), self.add('Software AG')
        self.report('Qxo bestätigt Cyberangriff')
        self.report('Hackerangriff auf Software AG', url='https://example.org/2')
        self.assertEqual([self.rows()[n]['open'] for n in ('Qxo GmbH', 'Software AG')], [[], []])
        for _ in range(2):
            app.own_assign(dict(id=short, ref='qxo', state='ja'), self.USER)
            app.own_assign(dict(id=general, ref='software deu', state='ja'), self.USER)
        self.assertEqual([(r['state'], [(c['sure'], c['count']) for c in r['open']], r['vague']) for r in map(self.rows().get, ('Qxo GmbH', 'Software AG'))], [('pruefen', [(False, 1)], False), ('pruefen', [(False, 1)], True)])
        app.own_case(dict(case=self.rows()['Qxo GmbH']['open'][0]['id'], action='unsere'), self.USER)
        self.report('Cyberangriff auf Qxo legt Werk lahm', '2025-01-22', 'https://example.org/3')
        self.assertEqual([(c['kind'], c['count']) for c in self.rows()['Qxo GmbH']['open']], [('gemeldet', 2)])
        app.own_assign(dict(id=general, ref='software deu', state='nein'), self.USER)
        self.assertEqual(self.rows()['Software AG']['open'], [])
        self.assertEqual(self.sql('SELECT count(*) FROM supplier_proofs WHERE supplier=?', general), [(0,)])

    def test_short_words_in_headlines(self):
        """Kurze Lieferantennamen sind oft gewöhnliche Wörter. Gemeint ist die Firma nur, wenn sie als Name dasteht."""
        for name, title, wanted in (('Hays AG', 'Cyberangriff auf Hays legt Systeme lahm', True), ('Dürr AG', 'Dürr bestätigt Cyberangriff', True), ('Bull SAS', 'Hackers steal data from Bull', True), ('Software AG', 'Cyberangriff auf Software AG', True),
                                    ('Das GmbH', 'Cyberangriff auf das Rathaus', False), ('Vier GmbH', 'Cyberangriff auf vier Kliniken', False), ('DNS a.s.', 'DNS Attack Hits Major Provider', False), ('Open GmbH', 'Data Breach at Open University', False),
                                    ('Hub GmbH', 'Angriff auf hub der Bahn', False), ('Horn AG', 'Cyberangriff auf Horn-Bach', False), ('Software AG', 'Cyberangriff auf Software-Anbieter', False), ('S&IT', "Attack on Hospital's IT Systems", False), ('Hays AG', 'Hays meldet Gewinn', False)):
            self.assertEqual(bool(eigene.brief(name)) and eigene.briefly(title, eigene.brief(name)), wanted, title)

    def test_confirm_all_exact(self):
        self.supply(self.notice('1-2025', ['Klinik A'], ['Musterwerke GmbH']), self.notice('2-2025', ['Klinik B'], ['Beispielhaus AG']), self.notice('3-2025', ['Klinik B'], ['Siemens AG']))
        for name in ('Musterwerke GmbH', 'Beispielhaus', 'Siemens AG'):
            self.add(name)
        self.assertEqual(app.own_assign({'all': True}, self.USER), {'done': 1})
        self.assertEqual({n: r['matched'] for n, r in self.rows().items()}, {'Musterwerke GmbH': True, 'Beispielhaus': False, 'Siemens AG': False})

    def test_case_survives_the_window(self):
        self.supply(self.notice('1-2025', ['Klinik A'], ['Musterwerke Nord GmbH']))
        self.add('Musterwerke Nord GmbH', ref='musterwerke nord')
        self.claims(*(('Musterwerke Nord GmbH', '2025-01-%02d' % d, dict(id=str(d), grp='g%d' % d)) for d in range(10, 15)))
        case, = self.rows()['Musterwerke Nord GmbH']['open']
        self.assertEqual((case['status'], case['count'], case['sure']), ('behauptet', 5, True), 'Fünf Täter ergeben noch keinen Beleg')
        with patch.object(app, 'window', lambda: ('2025-02-15', '2025-03-16')):
            app.changed()
            app.evaluate()
            self.assertEqual(self.sql('SELECT count(*) FROM claims'), [(0,)])
            self.assertEqual(len(self.rows()['Musterwerke Nord GmbH']['open']), 1)

    def test_settled_case_does_not_hide_the_next_one(self):
        self.supply(self.notice('1-2025', ['Klinik A'], ['Musterwerke Nord GmbH']))
        self.add('Musterwerke Nord GmbH', ref='musterwerke nord')
        self.report('Musterwerke Nord bestätigt Cyberangriff', '2025-01-10')
        case, = self.rows()['Musterwerke Nord GmbH']['open']
        self.assertEqual(case['status'], 'bestaetigt')
        with patch.object(app, 'now', lambda *a: '2025-01-12T08:00:00Z'):
            app.own_case(dict(case=case['id'], action='geklaert'), self.USER)
        self.report('Cyberangriff auf Musterwerke Nord', '2025-01-11', 'https://example.org/2')
        self.assertEqual(self.rows()['Musterwerke Nord GmbH']['open'], [], 'Ein Nachzügler gehört zum geklärten Fall')
        self.report('Musterwerke Nord bestätigt erneuten Cyberangriff', '2025-01-20', 'https://example.org/3')
        fresh, = self.rows()['Musterwerke Nord GmbH']['open']
        self.assertTrue(fresh['again'])
        self.assertEqual(self.rows()['Musterwerke Nord GmbH']['past'][0]['settled_by'], 'Chefin')

    def test_claim_reopens_when_the_press_reports(self):
        self.supply(self.notice('1-2025', ['Klinik A'], ['Musterwerke Nord GmbH']))
        self.add('Musterwerke Nord GmbH', ref='musterwerke nord')
        self.claims(('Musterwerke Nord GmbH', '2025-01-10'))
        app.own_case(dict(case=self.rows()['Musterwerke Nord GmbH']['open'][0]['id'], action='geklaert'), self.USER)
        self.assertEqual(self.rows()['Musterwerke Nord GmbH']['state'], 'ruhig')
        self.claims(('Musterwerke Nord GmbH', '2025-01-10', dict(press='https://zeitung.example/a')))
        self.assertEqual(self.rows()['Musterwerke Nord GmbH']['state'], 'gemeldet')

    def test_confirming_the_company_makes_it_sure(self):
        self.supply(self.notice('1-2025', ['Klinik A'], ['Mustermann GmbH']), self.notice('2-2025', ['Klinik A'], ['Mustermann Nord GmbH']))
        self.claims(('Mustermann', '2025-01-10', dict(press='https://zeitung.example/a')))
        number = self.add('Mustermann GmbH')
        self.assertEqual((self.rows()['Mustermann GmbH']['state'], self.rows()['Mustermann GmbH']['open'][0]['sure']), ('pruefen', False), 'Nur ein einzelnes Wort passt')
        app.own_assign(dict(id=number, ref='mustermann', state='ja'), self.USER)
        self.assertEqual(self.rows()['Mustermann GmbH']['state'], 'gemeldet')
        app.own_assign(dict(id=number, ref='mustermann', state='nein'), self.USER)
        self.assertEqual((self.rows()['Mustermann GmbH']['open'], self.rows()['Mustermann GmbH']['state']), ([], 'zuordnen'), 'Falsche Firma, falscher Vorfall')
        app.collect_cases()
        self.assertEqual(self.rows()['Mustermann GmbH']['open'], [], 'Ein Nein kommt nicht zurück')

    def test_supplier_that_also_buys(self):
        """Die Firma vergibt auch selbst Aufträge. Der Bericht gehört trotzdem zum zugeordneten Lieferanten."""
        self.supply(*(self.notice('{}-2025'.format(i), ['Klinik A'], ['Musterdruckerei GmbH']) for i in range(1, 11)), *(self.notice('{}-2025'.format(i), ['Musterdruckerei GmbH'], ['Andere GmbH']) for i in range(11, 21)))
        self.add('Musterdruckerei GmbH', ref='musterdruckerei')
        self.report('Musterdruckerei bestätigt Cyberangriff')
        self.assertEqual(self.rows()['Musterdruckerei GmbH']['state'], 'gemeldet')

    def test_umlauts_written_out(self):
        """Täter und englische Medien schreiben „Mueller“. Gemeint ist „Müller“."""
        name = 'Müller Elektronik GmbH'
        self.supply(self.notice('1-2025', ['Klinik A'], [name]))
        number = self.add(name)
        self.claims(('Mueller Elektronik GmbH', '2025-01-10'))
        self.assertEqual(self.state(name), 'behauptet')
        self.report('Cyberangriff auf Mueller Elektronik')
        self.assertEqual(self.state(name), 'gemeldet')
        app.own_assign(dict(id=number, ref='muller elektronik', state='ja'), self.USER)
        self.assertEqual((self.state(name), len(self.rows()[name]['open'])), ('gemeldet', 1))
        app.own_assign(dict(id=number, ref='muller elektronik', state='nein'), self.USER)
        self.assertEqual(self.rows()[name]['open'], [], 'Das Nein gilt für beide Schreibweisen')

    def test_umlauts_only_in_the_source(self):
        """Listen aus älteren Systemen schreiben „Mueller“, die Presse schreibt „Müller“."""
        self.supply(self.notice('1-2025', ['Klinik A'], ['Mueller Elektronik GmbH']))
        name = 'Mueller Elektronik GmbH'
        number = self.add(name)
        self.claims(('Müller Elektronik GmbH', '2025-01-10'))
        self.assertEqual(self.state(name), 'behauptet')
        self.report('Müller Elektronik bestätigt Cyberangriff')
        self.assertEqual((self.state(name), len(self.rows()[name]['open'])), ('gemeldet', 1))
        self.assertEqual([a['name'] for a in app.supply({})['alerts']], [name])
        app.own_assign(dict(id=number, ref='mueller elektronik', state='nein'), self.USER)
        self.assertEqual(self.rows()[name]['open'], [], 'Das Nein gilt für beide Schreibweisen')
        self.report('Cyberangriff auf Müller Elektronik Schweden', url='https://example.org/3')
        self.assertEqual(self.state(name), 'ruhig')

    def test_umlauts_after_no_to_the_group(self):
        self.supply(self.notice('1-2025', ['Klinik A'], ['Siemens AG']))
        number = self.add('Siemens Müller GmbH')
        app.own_assign(dict(id=number, ref='siemens', state='nein'), self.USER)
        self.report('Siemens Mueller bestätigt Cyberangriff')
        self.assertEqual(self.state('Siemens Müller GmbH'), 'gemeldet', 'Das Nein gilt dem Konzern, nicht der eigenen Firma')

    def test_umlauts_with_website_and_longer_names(self):
        self.supply()
        self.add('Müller GmbH', domain='mueller.example')
        self.claims(('Mueller Gruppe Nord', '2025-01-10', dict(domain='mueller.example')))
        self.assertEqual(self.state('Müller GmbH'), 'behauptet', 'Webseite und Name passen')
        app.own_case(dict(case=self.rows()['Müller GmbH']['open'][0]['id'], action='unsere'), self.USER)
        self.report('Cyberangriff auf Mueller Energietechnik', url='https://example.org/2')
        self.assertEqual(self.state('Müller GmbH'), 'behauptet', 'Eine Firma mit längerem Namen ist auch nach „Ja, unsere Firma“ nicht gemeint')

    def test_website_with_umlaut(self):
        self.supply()
        self.add('Bäder Süd', domain='bäder-süd.de')
        victim, = sources.ransomlook(json.dumps([dict(post_title='bäder-süd.de', group_name='g', discovered='2025-01-10 12:00:00')]))
        app.store_claims('RansomLook', [victim], ['2025-01'])
        app.changed()
        app.collect_cases()
        self.assertEqual(self.state('Bäder Süd'), 'behauptet')

    def test_sister_company_is_not_the_supplier(self):
        """„Siemens“ steht für viele Firmen. Ein Vorfall bei einer Schwester darf nicht wie einer beim eigenen Lieferanten aussehen."""
        self.supply(self.notice('1-2025', ['Klinik A'], ['Siemens AG']))
        self.add('Siemens Beispiel GmbH', ref='siemens')
        names = lambda: [(c['proofs'][0]['title'], c['sure']) for c in self.rows()['Siemens Beispiel GmbH']['open']]
        with patch.dict(ketten.ALIASES, siemens=ketten.ALIASES['siemens'] | {'siemens anders'}):
            self.claims(('Siemens Anders AG', '2025-01-10'))
            self.assertEqual(names(), [('Siemens Anders AG (g)', False)])
            self.claims(('Siemens Beispiel GmbH', '2025-01-10'))
            self.assertTrue(self.rows()['Siemens Beispiel GmbH']['open'][0]['sure'])

    def state(self, name):
        return self.rows()[name]['state']

    def test_sister_in_a_headline(self):
        """„Siemens Energy“ ist nicht Siemens. Der Bericht bleibt sichtbar, aber als offene Frage."""
        self.supply(self.notice('1-2025', ['Klinik A'], ['Siemens AG']), self.notice('2-2025', ['Klinik A'], ['Vodafone GmbH']), self.notice('3-2025', ['Klinik A'], ['Musterwerke Nord GmbH']))
        self.add('Siemens AG', ref='siemens')
        self.add('Vodafone GmbH', ref='vodafone')
        self.add('Musterwerke Nord GmbH', ref='musterwerke nord')
        for title, name, wanted in (('Hackerangriff auf Siemens Energy', 'Siemens AG', 'pruefen'), ('Cyberangriff auf Siemens-Energy legt Werk lahm', 'Siemens AG', 'pruefen'), ('Siemens bestätigt Cyberangriff', 'Siemens AG', 'gemeldet'),
                                    ('Cyberangriff auf Vodafone Portugal', 'Vodafone GmbH', 'pruefen'), ('Vodafone Deutschland bestätigt Cyberangriff', 'Vodafone GmbH', 'gemeldet'),
                                    ('Cyberangriff auf Musterwerke Nord Logistik', 'Musterwerke Nord GmbH', 'pruefen'), ('Ransomware Attack on Musterwerke Nord Disrupts Production', 'Musterwerke Nord GmbH', 'gemeldet'),
                                    ('Cyberangriff auf Musterwerke Nord und Beispielhaus', 'Musterwerke Nord GmbH', 'gemeldet')):
            for table in ('reports', 'supplier_cases', 'supplier_proofs'):
                self.sql('DELETE FROM ' + table)
            self.report(title)
            self.assertEqual(self.state(name), wanted, title)
        self.sql('DELETE FROM reports')
        for victim, wanted in (('Vodafone Portugal', 'pruefen'), ('Vodafone GmbH', 'gemeldet')):
            self.sql('DELETE FROM supplier_cases')
            self.sql('DELETE FROM supplier_proofs')
            self.claims((victim, '2025-01-10', dict(press='https://zeitung.example/a')))
            self.assertEqual(self.state('Vodafone GmbH'), wanted, victim)

    def test_no_to_the_group_keeps_the_own_name(self):
        """Ein Nein gilt dem vorgeschlagenen Eintrag. Die eigene Firma mit vollem Namen wird weiter beobachtet."""
        self.supply(self.notice('1-2025', ['Klinik A'], ['Siemens AG']), self.notice('2-2025', ['Klinik A'], ['Mustermann Nord GmbH']))
        number = self.add('Siemens Beispiel GmbH')
        app.own_assign(dict(id=number, ref='siemens', state='nein'), self.USER)
        self.report('Siemens Beispiel bestätigt Cyberangriff')
        self.assertEqual(self.state('Siemens Beispiel GmbH'), 'gemeldet')
        other = self.add('Mustermann GmbH')
        app.own_assign(dict(id=other, ref='mustermann nord', state='nein'), self.USER)
        self.report('Cyberangriff auf Mustermann Nord', url='https://example.org/9')
        self.assertEqual(self.rows()['Mustermann GmbH']['open'], [], 'Die abgelehnte Firma kommt nicht zurück')

    def test_everyday_group_names(self):
        self.supply(self.notice('1-2025', ['Klinik A'], ['NEXUS AG']), self.notice('2-2025', ['Klinik A'], ['Research Industrial Systems Engineering (RISE) GmbH']))
        self.add('NEXUS AG', ref='nexus')
        self.add('RISE GmbH', ref='rise')
        self.claims(('Nexus LLC', '2025-01-10', dict(country='USA', press='https://zeitung.example/a')))
        self.report('Ransomware attacks on the rise', topic='Ransomware')
        self.assertEqual((self.state('NEXUS AG'), self.state('RISE GmbH')), ('pruefen', 'ruhig'))

    def test_report_after_a_settled_claim(self):
        self.supply(self.notice('1-2025', ['Klinik A'], ['Musterwerke Nord GmbH']))
        self.add('Musterwerke Nord GmbH', ref='musterwerke nord')
        self.claims(('Musterwerke Nord GmbH', '2025-01-10'))
        with patch.object(app, 'now', lambda *a: '2025-01-12T08:00:00Z'):
            app.own_case(dict(case=self.rows()['Musterwerke Nord GmbH']['open'][0]['id'], action='geklaert'), self.USER)
        self.report('Musterwerke Nord bestätigt Cyberangriff', '2025-01-12')
        case, = self.rows()['Musterwerke Nord GmbH']['open']
        self.assertEqual((case['status'], case['count']), ('bestaetigt', 2), 'Derselbe Fall, jetzt mit Beleg')

    def wrong(self, name):
        for case in self.rows()[name]['open']:
            app.own_case(dict(case=case['id'], action='falsch'), self.USER)

    def test_wrong_company_does_not_hide_the_right_one(self):
        """„Falsche Firma“ gilt für das, was jemand gesehen hat, und für nichts Stärkeres."""
        name = 'Musterwerke Nord GmbH'
        shown = lambda: ([(c['status'], c['count']) for c in self.rows()[name]['open']], [c['count'] for c in self.rows()[name]['past']])
        self.supply()
        self.add(name)
        self.claims(('Musterwerke Nord LLC', '2025-01-08', dict(country='USA')))
        self.assertEqual(self.state(name), 'behauptet')
        self.wrong(name)
        self.claims(('Musterwerke Nord LLC', '2025-01-08', dict(country='USA')), ('Musterwerke Nord LLC', '2025-01-09', dict(country='USA', grp='h')))
        self.assertEqual(shown(), ([], [2]), 'Eine weitere Behauptung gleicher Stärke bleibt still')
        self.report('Musterwerke Nord bestätigt Cyberangriff', '2025-01-25')
        self.report('Cyberangriff auf Musterwerke Nord', '2025-01-24', 'https://example.org/2')
        for _ in range(3):
            app.collect_cases()
        self.assertEqual(shown(), ([('bestaetigt', 2)], [2]))
        self.wrong(name)
        self.report('Musterwerke Nord meldet Cyberangriff auf eigene Systeme', '2025-01-26', 'https://example.org/3')
        self.report('Musterwerke Nord bestätigt Hackerangriff', '2025-01-10', 'https://example.org/4')
        app.collect_cases()
        self.assertEqual(shown()[0], [], 'Weitere Schlagzeilen über die abgelehnte Firma bleiben still')

    def test_wrong_company_in_any_order(self):
        """Ob der stärkere Beleg vor oder nach dem schwächeren kommt: Es entsteht genau ein neuer Fall."""
        name, reports = 'Musterwerke Nord GmbH', (('Musterwerke Nord bestätigt Cyberangriff', '2025-01-09', 'https://example.org/1'), ('Cyberangriff auf Musterwerke Nord', '2025-01-12', 'https://example.org/2'))
        self.supply()
        self.add(name)
        for order in (reports, reports[::-1]):
            for table in ('reports', 'claims', 'supplier_cases', 'supplier_proofs'):
                self.sql('DELETE FROM ' + table)
            self.claims(('Musterwerke Nord LLC', '2025-01-10'))
            self.wrong(name)
            for title, day, url in order:
                self.report(title, day, url)
            app.collect_cases()
            self.assertEqual([c['status'] for c in self.rows()[name]['open']], ['bestaetigt'])

    def test_wrong_company_keeps_its_strength(self):
        """Bekommt die abgelehnte Behauptung selbst einen Bericht, bleibt sie abgelehnt. Ein anderer Bericht zählt trotzdem als neu."""
        name = 'Musterwerke Nord GmbH'
        self.supply()
        self.add(name)
        self.claims(('Musterwerke Nord LLC', '2025-01-08'))
        self.wrong(name)
        self.claims(('Musterwerke Nord LLC', '2025-01-08', dict(press='https://zeitung.example/a')))
        self.assertEqual(self.rows()[name]['open'], [], 'Derselbe Beleg')
        self.report('Cyberangriff auf Musterwerke Nord', '2025-01-10')
        self.assertEqual([c['status'] for c in self.rows()[name]['open']], ['berichtet'])
        app.own_case(dict(case=self.rows()[name]['past'][0]['id'], action='offen'), self.USER)
        app.collect_cases()
        self.assertEqual([c['status'] for c in self.rows()[name]['open']], ['berichtet', 'berichtet'], 'Wieder geöffnet gilt der heutige Stand')

    def test_same_listing_months_later(self):
        self.supply()
        self.add('Musterwerke Nord')
        self.claims(('Musterwerke Nord', '2025-01-02', dict(id='x')))
        app.own_case(dict(case=self.rows()['Musterwerke Nord']['open'][0]['id'], action='geklaert'), self.USER)
        self.claims(('Musterwerke Nord', '2025-01-28', dict(id='x')))
        app.collect_cases()
        self.assertEqual((len(self.rows()['Musterwerke Nord']['open']), len(self.rows()['Musterwerke Nord']['past'])), (1, 1))

    def test_later_report_after_yes(self):
        self.supply()
        self.add('Mustermann GmbH')
        self.claims(('Mustermann', '2025-01-10'))
        app.own_case(dict(case=self.rows()['Mustermann GmbH']['open'][0]['id'], action='unsere'), self.USER)
        self.assertEqual(self.state('Mustermann GmbH'), 'behauptet')
        self.report('Mustermann bestätigt Cyberangriff', '2025-01-12')
        self.assertEqual(self.state('Mustermann GmbH'), 'gemeldet')

    def test_claim_keeps_its_own_label(self):
        """Hat ein Lieferant einen Bericht und eine Behauptung, trägt jeder Fall seine eigene Marke, der belegte steht vorn."""
        self.supply()
        self.add('Musterwerke Nord')
        self.report('Musterwerke Nord bestätigt Cyberangriff', '2025-01-02')
        self.claims(('Musterwerke Nord', '2025-01-28'))
        self.assertEqual([c['kind'] for c in self.rows()['Musterwerke Nord']['open']], ['gemeldet', 'behauptet'])

    def test_lost_link_can_be_removed(self):
        self.supply(self.notice('1-2025', ['Klinik A'], ['Musterwerke GmbH']))
        number = self.add('Musterwerke GmbH', ref='musterwerke')
        self.sql("UPDATE supplier_links SET ref='weg',name='Verschwunden GmbH'")
        app.own_assign(dict(id=number, ref='weg', state='nein'), self.USER)
        self.assertEqual(self.sql('SELECT count(*) FROM supplier_links'), [(0,)])
        # Ein Nein überlebt neue Schlüssel ebenso wie ein Ja.
        app.own_assign(dict(id=number, ref='musterwerke', state='nein'), self.USER)
        self.sql("UPDATE supplier_links SET ref='alter schluessel'")
        self.assertEqual(self.rows()['Musterwerke GmbH']['proposals'], [])

    def test_card_button_confirms_an_existing_entry(self):
        self.supply(self.notice('1-2025', ['Klinik A'], ['Musterwerke GmbH']))
        number = self.add('Musterwerke GmbH', contact='Technik')
        self.assertEqual(self.add('Musterwerke GmbH', ref='musterwerke'), number)
        row = self.rows()['Musterwerke GmbH']
        self.assertEqual((row['matched'], row['contact']), (True, 'Technik'))

    def test_import_from_real_lists(self):
        self.supply()
        states = lambda text: [(r['name'], r['state']) for r in app.own_check({'text': text}, self.USER)['rows']]
        self.assertEqual(states('Kreditor\tName 1\tOrt\n100234\tMuster GmbH\tKiel\nK200\t1&1\tBonn'), [('Muster GmbH', 'neu'), ('1&1', 'neu')])
        self.assertEqual(states('Lieferantenliste 2025\n\nFirma;Webseite;Kritikalität\nMuster GmbH;-;k.A.'), [('Muster GmbH', 'neu')])
        self.assertEqual(states('Bezeichnung;Firma\nWartung;Muster GmbH'), [('Muster GmbH', 'neu')])
        with self.assertRaisesRegex(ValueError, 'Überschriften fehlen'):
            states('Muster GmbH;muster.de\nBeispiel AG;beispiel.de')
        self.add('Alt GmbH', number='0000100234')
        self.assertEqual(states('Firma;Lieferantennummer\nAlt GmbH;100234'), [('Alt GmbH', 'gleich')])
        self.assertEqual(states('Firma;Lieferantennummer\nNeu GmbH;100234\nAlt GmbH;'), [('Neu GmbH', 'aehnlich'), ('Alt GmbH', 'fehler')])
        # Laufende Nummern sind keine Lieferantennummern, und eine Umbenennung braucht eine Bestätigung.
        found = app.own_check({'text': 'Nr;Firma\n1;Eins GmbH'}, self.USER)
        self.assertEqual((found['unknown'], found['rows'][0]['fields']), (['Nr'], {}))
        text = 'Firma;Kreditorennummer\nGanz andere AG;0000100234'
        app.own_import(dict(text=text, digest=app.own_check({'text': text}, self.USER)['digest']), self.USER)
        self.assertEqual(set(self.rows()), {'Alt GmbH'})

    def test_no_replacement_is_no_entry(self):
        """„keiner“ unter Ersatz heißt: Es gibt keinen. Beim Fernzugang ist es dagegen eine Angabe."""
        self.supply()
        words = ('keine', 'Keiner', 'kein', 'keinen', 'nein', 'None', 'nicht vorhanden', '-')
        found = app.own_check({'text': 'Firma;Webseite;Ersatz;Konzern;Fernzugang;Vertrauliche Daten\n' + '\n'.join('Firma {0};{1};{1};{1};keiner;nein'.format(i, w) for i, w in enumerate(words)) + '\nEcht;echt.example;Kein & Söhne;Nein AG;;'}, self.USER)['rows']
        self.assertEqual([r.get('fields') for r in found], [dict(access='keiner', data='nein')] * len(words) + [dict(domain='echt.example', instead='Kein & Söhne', parent='Nein AG')])

    def test_hostile_names_stay_fast(self):
        start = time.perf_counter()
        for name in ('ab ' + 's a u ' * 19 + 'x', 'ab ' + 's a s ' * 19 + 'x', 'ab ' + 'deutschland dach ' * 7 + 'x', 'a ' * 60):
            ketten.bare(name[:120]), ketten.house(name[:120]), ketten.lands(name[:120]), ketten.sister(name, 'ab', set())
        self.assertLess(time.perf_counter() - start, 1)
        self.assertEqual(ketten.bare('Muster GmbH & Co. KG Deutschland'), 'muster')

    def test_double_click_is_one_case(self):
        self.supply()
        number = self.add('Musterwerke Nord')
        for _ in range(2):
            app.own_case(dict(id=number, action='melden'), self.USER)
        self.assertEqual(len(self.rows()['Musterwerke Nord']['open']), 1)

    def test_own_entry_and_buttons(self):
        self.supply()
        number = self.add('Musterwerke Nord')
        app.own_case(dict(id=number, action='melden'), self.USER)
        case, = self.rows()['Musterwerke Nord']['open']
        self.assertEqual((case['status'], self.rows()['Musterwerke Nord']['state']), ('bestaetigt', 'gemeldet'))
        app.own_case(dict(case=case['id'], action='falsch'), self.USER)
        self.assertEqual(len(self.rows()['Musterwerke Nord']['past']), 1)
        app.own_case(dict(case=case['id'], action='offen'), self.USER)
        self.assertEqual(len(self.rows()['Musterwerke Nord']['open']), 1)
        for wrong in (dict(case=999, action='geklaert'), dict(case=case['id'], action='x'), dict(action='geklaert')):
            with self.assertRaises(ValueError):
                app.own_case(wrong, self.USER)

    def test_link_survives_new_name_rules(self):
        self.supply(self.notice('1-2025', ['Klinik A'], ['Musterwerke GmbH']))
        self.add('Musterwerke GmbH', ref='musterwerke')
        self.sql("UPDATE supplier_links SET ref='alter schluessel'")
        self.assertEqual(self.rows()['Musterwerke GmbH']['links'][0]['key'], 'musterwerke')
        self.sql("UPDATE supplier_links SET name='Ganz andere GmbH'")
        self.assertEqual((self.rows()['Musterwerke GmbH']['links'][0]['key'], self.rows()['Musterwerke GmbH']['matched']), (None, False))

    def test_stays_here(self):
        """Weder KI noch Security Briefing, dessen PDF oder der Suchindex erfahren etwas über die eigene Liste."""
        self.supply(self.notice('1-2025', ['Klinik A'], ['Musterwerke Nord GmbH']))
        self.add('Geheimlieferant Süd GmbH', domain='geheim-sued.example', contact='Geheimkontakt Qzwxy', service='Geheimdienst')
        self.report('Cyberangriff auf Geheimlieferant Süd')
        self.assertEqual(self.rows()['Geheimlieferant Süd GmbH']['state'], 'gemeldet')
        self.sql('DELETE FROM reports')
        with app.database() as db:
            app.track(db, 'CISA', {})
        app.changed()
        app.evaluate()
        app.index_run()
        secret = re.compile(rb'geheim', re.I)
        # Nur „mine“ nennt die Lieferanten: Die eigene Stufe zeigt, worauf sie beruht. Das bleibt in der Oberfläche.
        shown = app.overview({})
        self.assertIn('Geheimlieferant', json.dumps(shown.pop('mine')))
        for data in (json.dumps(app.ai_facts(True)), json.dumps(shown), str(self.sql('SELECT data FROM briefings')), *(app.report_pdf(dict(kind=k)) for k in ('leitung', 'technik'))):
            self.assertIsNone(secret.search(data if isinstance(data, bytes) else data.encode()))
        self.assertEqual(app.suche.search(app.index_file(), 'geheimlieferant')['total'], 0)
        found = app.search({'q': 'geheimdienst'})
        self.assertEqual((found['groups'][0]['kind'], found['total']), ('eigener', 1))
        self.assertEqual([app.search({'q': q})['total'] for q in ('Qzwxy', 'Unbeteiligt')], [0, 0], 'Personen sind nicht suchbar')
        app.own_clear({'sure': True}, self.USER)
        self.assertEqual(app.search({'q': 'geheimlieferant'})['total'], 0)

    def test_deleted_names_leave_the_history(self):
        """Der Verlauf nennt eigene Fälle mit dem Namen des Lieferanten. Mit ihm verschwindet er auch dort, öffentliche Vorfälle bleiben."""
        self.supply()
        with app.database() as db:
            app.track(db, 'CISA', {})
        first, second = self.add('Geheimlieferant Süd GmbH'), self.add('Bleibt GmbH')
        for number in (first, second):
            app.own_case(dict(id=number, action='melden'), self.USER)
        self.report('Cyberangriff auf Geheimlieferant Süd', '2025-01-03')
        app.evaluate()
        today = json.loads(self.sql('SELECT data FROM days')[0][0])
        self.assertEqual(sorted(r['title'] for r in today['top']), ['Bleibt GmbH', 'Cyberangriff auf Geheimlieferant Süd', 'Geheimlieferant Süd GmbH'])
        # Ein Tag aus einer älteren Fassung, einer mit über 50 Risiken und ein früherer Fall, dessen Lieferant schon fehlt.
        hidden, = [r for r in today['top'] if r['title'] == 'Geheimlieferant Süd GmbH']
        old = {k: v for k, v in today.items() if k != 'rest'}
        many = dict(today, risks=4, top=[r for r in today['top'] if r != hidden], rest={hidden['key']: 7, 'cve CVE-2025-1': 3})
        for day, data in (('2025-01-10', old), ('2025-01-11', many)):
            self.sql('INSERT INTO days VALUES(?,?)', day, json.dumps(data, ensure_ascii=False))
        self.sql("INSERT INTO risk_log VALUES('fall 99','2025-01-02','2025-01-05','2025-01-05','geklaert','Längst Gelöscht GmbH','vorfall',50,50,NULL),('fall 98','2025-01-02','2025-01-05','2025-01-05','geklaert','BLEIBT GmbH','vorfall',50,50,NULL)")
        app.own_delete(dict(id=first), self.USER)
        for _ in range(2):
            log, days = self.sql('SELECT title FROM risk_log ORDER BY title'), dict(self.sql('SELECT day,data FROM days'))
            self.assertEqual(log, [('BLEIBT GmbH',), ('Bleibt GmbH',), ('Cyberangriff auf Geheimlieferant Süd',)])
            self.assertNotIn('Geheimlieferant Süd GmbH', ''.join(days.values()))
            self.assertEqual([len(json.loads(days[d])['top']) for d in ('2025-01-10', '2025-01-11')], [2, 2])
            self.assertEqual(json.loads(days['2025-01-11'])['rest'], {'cve CVE-2025-1': 3})
            app.evaluate()
        self.assertEqual({r['title'] for r in app.course(dict(a='2025-01-10', b='2025-01-11'))['compare']['removed']}, set(), 'Der ältere Tag bekommt nichts dazu')
        app.own_clear({'sure': True}, self.USER)
        self.assertEqual(self.sql('SELECT title FROM risk_log'), [('Cyberangriff auf Geheimlieferant Süd',)])
        self.assertNotIn('Bleibt', str(self.sql('SELECT data FROM days')))

    def test_names_deleted_before_the_update_go_once(self):
        self.supply()
        self.add('Bleibt GmbH')
        row = "INSERT INTO risk_log VALUES('fall 77','2025-01-02','2025-01-05','2025-01-05','geklaert','Längst Gelöscht GmbH','vorfall',50,50,NULL)"
        self.sql(row)
        self.sql('INSERT INTO days VALUES(?,?)', '2025-01-10', json.dumps(dict(risks=1, top=[dict(key='fall 77', title='Längst Gelöscht GmbH', score=5)], rest={}), ensure_ascii=False))
        self.sql("DELETE FROM meta WHERE key='names_cleared'")
        app.init()
        self.assertEqual((self.sql('SELECT count(*) FROM risk_log'), json.loads(self.sql('SELECT data FROM days')[0][0])['top']), ([(0,)], []))
        self.sql(row)
        app.init()
        self.assertEqual(self.sql('SELECT count(*) FROM risk_log'), [(1,)], 'Nur einmal nach dem Update')

    def test_parallel_rating_does_not_bring_a_name_back(self):
        self.supply()
        with app.database() as db:
            app.track(db, 'CISA', {})
        number = self.add('Geheimlieferant Süd GmbH')
        app.own_case(dict(id=number, action='melden'), self.USER)
        real, deleting = app.save_archive, []

        def between(*args):
            # Genau zwischen Berechnung und Speichern löscht jemand den Lieferanten.
            deleting.append(threading.Thread(target=app.own_delete, args=(dict(id=number), self.USER)))
            deleting[0].start()
            deleting[0].join(.3)
            return real(*args)
        with patch.object(app, 'save_archive', between):
            app.save_day()
        deleting[0].join(10)
        self.assertEqual(self.sql("SELECT title FROM risk_log WHERE title LIKE 'Geheim%'"), [])

    def test_deleted_name_on_a_public_incident(self):
        """Nach 30 Tagen fehlt der Bericht, dann trägt der öffentliche Vorfall den Namen des Lieferanten. Nach dem Löschen heißt er wieder wie zuvor."""
        self.supply()
        with app.database() as db:
            app.track(db, 'CISA', {})
        number = self.add('Geheimlieferant Süd GmbH')
        self.report('Cyberangriff auf Geheimlieferant Süd', '2025-01-20')
        app.evaluate()
        with patch.object(app, 'window', lambda: ('2025-02-15', '2025-03-16')):
            app.changed()
            app.evaluate()
            self.assertEqual(self.sql('SELECT title FROM risk_log'), [('Geheimlieferant Süd GmbH',)])
            app.own_delete(dict(id=number), self.USER)
            self.assertEqual(self.sql('SELECT title FROM risk_log'), [('Cyberangriff auf Geheimlieferant Süd',)])
            self.assertNotIn('GmbH', str(self.sql('SELECT data FROM days')))

    def test_table(self):
        self.assertEqual(eigene.table('Lieferant;Webseite\r\n"Muster & Söhne; Nord";muster.de\r\n'), [['Lieferant', 'Webseite'], ['Muster & Söhne; Nord', 'muster.de']])
        self.assertEqual(eigene.table('Firma\tNr\nMuster\t1'), [['Firma', 'Nr'], ['Muster', '1']])
        self.assertEqual(eigene.table('Muster, Beispiel & Co. KG\nZweite GmbH'), [['Muster, Beispiel & Co. KG'], ['Zweite GmbH']], 'Ein Komma im Namen trennt keine Spalten')
        # Excel kopiert Zellen mit Anführungszeichen am Anfang unverändert.
        self.assertEqual(eigene.table('Firma\tOrt\n"Muster" GmbH\tKiel\nZwei GmbH\tBonn'), [['Firma', 'Ort'], ['"Muster" GmbH', 'Kiel'], ['Zwei GmbH', 'Bonn']])
        self.assertEqual(eigene.table('Firma\n"Muster" GmbH'), [['Firma'], ['"Muster" GmbH']])
        self.assertEqual(eigene.table('Firma\tOrt\n"Eins\nGmbH"\tKiel')[1], ['Eins\nGmbH', 'Kiel'])
        for wrong in ('Firma\tOrt\n"Muster GmbH\tKiel', 'Firma\tOrt\n"Muster" GmbH\t"Kiel\nHafen"', 'Firma;Ort\n"Muster" GmbH;Kiel'):
            with self.assertRaisesRegex(ValueError, 'Anführungszeichen'):
                eigene.table(wrong)
        for wrong in ('', 'PK\x03\x04x', 'a;"b', 'x\n' * 1002, ';' * 70):
            with self.assertRaises(ValueError):
                eigene.table(wrong)
        for value in ('=1+1', "'=1", '+49 30', '@x', '-1', 'x', "'x", '＝1'):
            self.assertEqual(eigene.back(eigene.safe(value)), value)
        self.assertEqual(eigene.safe('=1+1'), "'=1+1")

    def test_import(self):
        self.supply()
        self.add('Musterwerke GmbH', number='1', weight='hoch', contact='Technik')
        self.add('Bleibt GmbH')
        text = 'Kreditor;Kreditorennummer;Kritikalität;Umsatz\nMusterwerke GmbH;1;niedrig;5\nNeu & Co;2;;1\nNeu & Co;3;;1\nBeispiel;4;egal;1\nMusterwerke AG;5;;1\n;6;;1'
        found = app.own_check({'text': text}, self.USER)
        self.assertEqual([r['state'] for r in found['rows']], ['geaendert', 'neu', 'fehler', 'fehler', 'aehnlich', 'fehler'])
        self.assertEqual((found['unknown'], found['missing'], found['rows'][2]['note']), (['Umsatz'], 1, 'Steht schon in Zeile 3'))
        self.assertEqual(len(self.rows()), 2, 'Die Vorschau speichert nichts')
        with self.assertRaisesRegex(ValueError, 'inzwischen geändert'):
            app.own_import(dict(text=text, digest='alt'), self.USER)
        self.assertEqual(app.own_import(dict(text=text, digest=found['digest']), self.USER), dict(new=1, changed=1))
        rows = self.rows()
        self.assertEqual((set(rows), rows['Musterwerke GmbH']['weight'], rows['Musterwerke GmbH']['contact']), ({'Musterwerke GmbH', 'Bleibt GmbH', 'Neu & Co'}, 'gering', 'Technik'))
        # Eine reine Namensliste genügt.
        self.assertEqual([r['state'] for r in app.own_check({'text': 'Eins GmbH\nZwei GmbH'}, self.USER)['rows']], ['neu', 'neu'])
        with self.assertRaisesRegex(ValueError, 'Spalte'):
            app.own_check({'text': 'Webseite;Nummer\na.de;1'}, self.USER)

    def test_export_round_trip(self):
        self.supply()
        self.add('=Muster "Eins" GmbH', domain='müller.de', service='Zeile; mit Trennzeichen', until='31.12.2027', access='anfrage', data='nein', products='A | B')
        self.add('Zweite Übung', until='unbefristet')
        first = app.own_export()
        self.assertTrue(first.startswith(b'\xef\xbb\xbf"Lieferant";'))
        self.assertIn(b'"\'=Muster', first)
        text = first.decode()
        self.assertEqual({r['state'] for r in app.own_check({'text': text}, self.USER)['rows']}, {'gleich'})
        app.own_clear({'sure': True}, self.USER)
        app.own_import(dict(text=text, digest=app.own_check({'text': text}, self.USER)['digest']), self.USER)
        self.assertEqual(app.own_export(), first)

    def test_many_suppliers_stay_fast(self):
        self.supply(self.notice('1-2025', ['Klinik A'], ['Musterwerke GmbH']))
        for i in range(400):
            self.sql('INSERT INTO reports VALUES(?,?,?,?,?)', 'Cyberangriff auf Beispielfirma {} legt Betrieb lahm'.format(i), '2025-01-20', 'https://example.org/{}'.format(i), 'Blatt', 'Angriff')
        text = 'Firma\n' + '\n'.join('Beispielfirma {} GmbH'.format(i) for i in range(1000))
        app.changed()
        start = time.perf_counter()
        app.own_import(dict(text=text, digest=app.own_check({'text': text}, self.USER)['digest']), self.USER)
        found = app.own_list({})
        self.assertLess(time.perf_counter() - start, 8)
        self.assertEqual((found['total'], found['counts']['gemeldet']), (1000, 400))


class OwnRightsTest(Web):
    notice, supply = SupplyTest.notice, SupplyTest.supply

    def test_rights(self):
        self.supply()
        send = lambda path, data, **h: self.call('POST', path, json.dumps(data), Origin='http://' + self.host, **h)
        self.assertEqual(send('/eigene/speichern', dict(name='Musterwerke'))[0], 200)
        self.assertEqual(self.call('POST', '/eigene/speichern', '{}', Origin='http://evil.example')[0], 403)
        for method, path in (('GET', '/eigene'), ('GET', '/eigene.csv'), ('POST', '/eigene/speichern'), ('POST', '/eigene/import')):
            self.assertEqual(self.call(method, path, '{}' if method == 'POST' else None, Cookie='', Origin='http://' + self.host)[0], 401, path)
        # Große Anfragen ohne Anmeldung werden verworfen, nicht gelesen, und bekommen trotzdem eine Antwort.
        with patch.object(app.Handler, 'read_body', side_effect=AssertionError('gelesen')):
            self.assertEqual(send('/eigene/import', {'text': 'x' * 900000}, Cookie='')[0], 401)
        self.assertEqual(send('/eigene/pruefen', {'text': 'Firma\n' + 'x' * 500000})[0], 400)
        self.assertEqual(send('/eigene/speichern', dict(name='x' * 9000))[0], 413)
        code, data, headers = self.call('GET', '/eigene.csv')
        self.assertEqual((code, 'attachment' in headers['Content-Disposition'], b'Musterwerke' in data), (200, True, True))
        with patch.object(app, 'session_user', lambda *a: dict(name='Mitglied', mail='m@x.example', role='mitglied', local=False)):
            for method, path in (('GET', '/eigene.csv'), ('POST', '/eigene/leeren'), ('POST', '/eigene/pruefen'), ('POST', '/eigene/import')):
                self.assertEqual(self.call(method, path, '{}' if method == 'POST' else None, Origin='http://' + self.host)[0], 403, path)
            self.assertEqual(self.call('GET', '/eigene')[0], 200)
            self.assertEqual(send('/eigene/speichern', dict(name='Vom Mitglied'))[0], 200)


class ServerTest(Web):
    def test_pages(self):
        self.nvd(dict(id='CVE-2025-1000'))
        for path in ('/tenable/systems', '/', '/app.js', '/style.css', '/theme.js', *('/icons/' + p.name for p in (app.ROOT / 'icons').glob('*.svg')), '/world.json', '/data', '/overview', '/ransomware', '/cve?id=CVE-2025-1000', '/health'):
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
        self.assertEqual(ki.load(app.DB)['key'], 'geheim-123')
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

    def test_public_name_needs_https_origin(self):
        self.server.allowed_hosts.add('lagebild.firma.example')
        def send(path, origin, body=json.dumps(dict(vendor='Cisco'))):
            code, data, _ = self.call('POST', path, body, Host='lagebild.firma.example', Origin=origin + '://lagebild.firma.example', Cookie=self.local.replace('lagebild', '__Host-lagebild'))
            return code, json.loads(data).get('error', '')
        for path in ('/watch', '/people', '/regeln/loeschen', '/login/ende'):
            self.assertEqual(send(path, 'http'), (403, 'Anfrage abgelehnt'), path)
        self.assertEqual(self.sql('SELECT vendor FROM watch'), [])
        self.assertEqual(send('/watch', 'https')[0], 200)
        # Wer sich über http anmelden will, erfährt weiterhin den Grund.
        for path in ('/login/lokal', '/login/passwort', '/login/setup'):
            code, error = send(path, 'http', '{}')
            self.assertEqual((code, 'braucht die Anmeldung https' in error), (400, True), path)

    def test_unreadable_address(self):
        for method in ('GET', 'POST'):
            code, body, _ = self.call(method, 'http://[')
            self.assertEqual((code, json.loads(body)), (400, dict(error='Ungültige Anfrage')))

    def test_database_failure(self):
        with patch.dict(app.API, {'/data': lambda params: (_ for _ in ()).throw(app.sqlite3.OperationalError('disk full'))}), patch('builtins.print'):
            code, body, _ = self.call('GET', '/data')
        self.assertEqual(code, 503)
        self.assertIn('disk full', json.loads(body)['error'])
        with patch.object(app, 'DB', Path('/nicht/vorhanden.db')):
            self.assertEqual(self.call('GET', '/health')[0], 503)

    def connect(self, server, *parts, pause=0.0):
        """Eine Verbindung, die ihre Anfrage in Stücken schickt."""
        connection = socket.create_connection(('127.0.0.1', server.server_port), timeout=10)
        self.addCleanup(connection.close)
        for part in parts:
            connection.sendall(part)
            time.sleep(pause)
        return connection

    def test_headers_have_a_deadline(self):
        """Ein Byte alle paar Sekunden hielt eine Verbindung sonst beliebig lange offen, auch ohne Anmeldung."""
        whole = [b'GET /health HTTP/1.1\r\n', b'Host: x\r\n', b'\r\n']
        with patch.object(app.Handler, 'patience', .6):
            for start in (b'', whole[0]):
                connection, started = self.connect(self.server, start), time.monotonic()
                with self.assertRaises(OSError):
                    while time.monotonic() - started < 3:
                        connection.sendall(b'x')
                        time.sleep(.05)
                self.assertLess(time.monotonic() - started, 2)
            self.assertIn(b'200', self.connect(self.server, *whole, pause=.1).recv(100), 'Langsam, aber rechtzeitig')
            # Für den Inhalt gilt weiter die eigene Frist.
            body = json.dumps(dict(vendor='Cisco')).encode()
            head = 'POST /watch HTTP/1.1\r\nHost: {0}\r\nOrigin: http://{0}\r\nCookie: {1}\r\nContent-Length: {2}\r\n\r\n'.format(self.host, self.local, len(body)).encode()
            self.assertIn(b'200', self.connect(self.server, head + body[:3], body[3:], pause=.8).recv(100))

    def test_connections_are_limited(self):
        with patch.object(app.Server, 'most', 3):
            server = app.Server(('127.0.0.1', 0), app.Handler)
        server.daemon_threads, server.allowed_hosts = True, set()
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)

        def ask():
            try:
                return self.connect(server, b'GET /health HTTP/1.1\r\n\r\n').recv(100)
            except ConnectionError:
                return b''

        def free():
            for _ in range(200):
                if server.slots._value == 3:
                    return True
                time.sleep(.01)
        with patch('builtins.print') as log:
            idle = [self.connect(server) for _ in range(3)]
            for _ in range(5):
                started = time.monotonic()
                self.assertIn(b' 503 ', self.connect(server).recv(100))
                self.assertLess(time.monotonic() - started, 1)
            self.assertEqual(log.call_count, 1, 'Das Protokoll füllt sich nicht')
            for connection in idle:
                connection.close()
            for _ in range(5):
                self.assertTrue(free())
                self.assertIn(b' 200 ', ask())
            # Auch ein Fehler gibt den Platz frei, in der Verbindung wie beim Start ihres Threads.
            with patch.object(app.Handler, 'handle', side_effect=RuntimeError), patch.object(server, 'handle_error'):
                for _ in range(5):
                    self.assertTrue(free())
                    self.assertEqual(ask(), b'')
            with patch.object(threading.Thread, 'start', side_effect=RuntimeError), patch.object(server, 'handle_error'):
                for _ in range(5):
                    self.assertTrue(free())
                    self.assertEqual(ask(), b'')
            self.assertTrue(free())
            self.assertIn(b' 200 ', ask())

    def test_default_port(self):
        with patch.dict(app.os.environ, {'LAGEBILD_ALLOWED_HOSTS': '127.0.0.1:80,localhost:8080'}):
            self.assertEqual(app.allowed_hosts(1), {'127.0.0.1:80', '127.0.0.1', 'localhost:8080'})

    def test_pdf(self):
        self.nvd(dict(id='CVE-2025-1000', metrics=self.score(9.8), descriptions=[dict(lang='en', value='Klammer (x) \\ Zeichen 漢字')]))
        app.save_briefing()
        for kind in ('leitung', 'technik', 'leitung&lang=en', 'technik&lang=en'):
            code, data, headers = self.call('GET', '/briefing.pdf?kind=' + kind)
            self.assertIn(b'/Lang (en-GB)' if 'en' in kind.split('=') else b'/Lang (de-DE)', data)
            self.assertEqual((b'Threat level' in b''.join(data.split(b'\n')), b'Bedrohungsstufe' in data), (True, False) if 'en' in kind.split('=') else (False, True))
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

    def call(self, method, path, body=None, **headers):
        """Hier zählt ohne eigenes Cookie niemand als angemeldet."""
        headers.setdefault('Cookie', '')
        return super().call(method, path, body, **headers)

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
        code, data, headers = self.send('/login/setup', dict(tenant=self.TENANT, client=self.CLIENT, secret='wert~123', mail='Ada@Firma.example'), self.local)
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
            self.assertFalse(entra.load(app.DB)['enabled'])
            self.assertEqual(self.call('GET', '/overview', Cookie=self.local)[0], 200)
        session = self.admin()
        self.assertEqual(self.call('GET', '/overview')[0], 401)
        me = json.loads(self.call('GET', '/overview', Cookie=session)[1])['me']
        self.assertEqual((me['mail'], me['role'], me['microsoft'], me['admin']), ('ada@firma.example', 'verwalter', True, True))
        self.assertEqual(self.send('/login/setup', dict(tenant=self.TENANT, client=self.CLIENT, secret='x', mail='fremd@firma.example'))[0], 401)

    def test_everything_needs_a_session(self):
        self.local_only_page = self.call('GET', '/')[1].decode()
        session = self.admin()
        public = {'/style.css', '/designs.css', '/theme.js', '/login.js', '/sprache.js', '/englisch.js', '/login', '/login/antwort', '/health'}
        for path in (*app.STATIC, *app.API, '/people', '/briefing.pdf', '/login.json', '/unbekannt'):
            code, body, _ = self.call('GET', path)
            if path in public or path.startswith('/icons/'):
                continue
            self.assertEqual(code, 200 if path == '/' else 401, path)
            self.assertNotIn(b'app.js', body)
        for path in (*app.POSTS, *app.ACCESS, '/login/setup', '/login/ende', '/login/passwort'):
            self.assertEqual(self.send(path, {})[0], 401, path)
            self.assertEqual(self.send(path, {}, 'lagebild_session=falsch')[0], 401, path)
            self.assertEqual(self.send(path, {}, session, Origin='http://evil.example')[0], 403, path)
        self.assertIn(b'app.js', self.call('GET', '/', Cookie=session)[1])
        page = self.call('GET', '/')[1].decode()
        self.assertTrue('Mit Microsoft anmelden' in page and '/login/lokal' in page, 'Mit eingerichtetem Entra gibt es beide Wege')
        self.assertNotIn('Mit Microsoft anmelden', self.local_only_page)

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

    def test_the_local_admin_always_remains(self):
        session = self.admin()
        self.assertEqual(self.send('/people', dict(action='delete', mail='ada@firma.example'), session)[0], 200)
        self.assertEqual(self.call('GET', '/overview', Cookie=session)[0], 401)
        self.assertEqual(json.loads(self.call('GET', '/people', Cookie=self.local)[1])['people'], [])
        self.assertEqual(self.send('/people', dict(action='invite', mail='neu@firma.example', role='mitglied'), self.local)[0], 200)
        self.assertEqual(self.sql('SELECT invited_by FROM people'), [('Chefin',)])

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
            app.login_begin(self.host, entra.load(app.DB))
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
        self.assertTrue(entra.load(app.DB)['enabled'])
        self.assertEqual(self.sql('SELECT mail FROM people'), [('ada@firma.example',)])
        for action in (lambda user: app.people_change(dict(action='invite', mail='x@firma.example', role='verwalter'), user), lambda user: app.login_off({}, user)):
            with self.assertRaisesRegex(ValueError, 'nur Verwalter'):
                action(dict(mail='ben@firma.example', name='Ben', local=False))

    def test_failed_setup_leaves_login_off(self):
        with patch.object(app, 'set_meta', side_effect=app.sqlite3.OperationalError('disk full')):
            self.assertEqual(self.setup_login()[0], 503)
        self.assertEqual((entra.load(app.DB)['enabled'], self.call('GET', '/overview', Cookie=self.local)[0]), (False, 200))
        self.assertFalse(app.running)
        self.sql('DROP TABLE sessions')
        self.sql('CREATE TABLE sessions(hash TEXT PRIMARY KEY, mail TEXT, created TEXT, expires TEXT)')
        app.init()
        with app.database() as db:
            self.local = 'lagebild_session=' + app.open_session(db, '', app.LOCAL)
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
            entra.save(app.DB, dict(settings, secret='anders'))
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
        self.nvd(dict(id='CVE-2025-1000'))
        self.sql("UPDATE fetches SET ok=tried WHERE source='Tenable'")
        app.save_briefing()
        for kind, lang in ((k, l) for k in ('leitung', 'technik') for l in ('', '&lang=en')):
            path = '/briefing.pdf?kind=' + kind + lang
            code, data, _ = self.call('GET', path, Cookie=ben)
            self.assertEqual((code, b'geheimserver' in data, b'An administrator' in data if lang else b'Einzelheiten' in data), (200, False, True), path)
            self.assertIn(b'geheimserver', self.call('GET', path, Cookie=session)[1])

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
        code, data, headers = self.send('/login/setup', dict(tenant=other, client=self.CLIENT, secret='w', mail='ada@firma.example'), self.local)
        self.assertEqual(self.answer(data['url'], self.cookies(headers), self.GAST, 'ada@firma.example', tid=other, iss='https://login.microsoftonline.com/' + other + '/v2.0')[0], 303)
        self.assertEqual(self.sql('SELECT mail,oid FROM people'), [('ada@firma.example', self.GAST)])

    def test_small_things(self):
        self.assertEqual(self.send('/login/setup', dict(tenant=self.TENANT, client=self.CLIENT, secret='w', mail='a@firma.example'), self.local.replace('lagebild', '__Host-lagebild'), Host='lagebild.firma.example', Origin='http://lagebild.firma.example')[0], 400, 'Dort nur mit https')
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
        self.assertEqual(entra.load(app.DB)['client'], self.CLIENT)
        code, data, headers = self.send('/login/setup', change, session)
        self.assertEqual(self.answer(data['url'], self.cookies(headers), self.ADA, 'ada@firma.example', aud=self.BEN)[0], 303)
        self.assertEqual(entra.load(app.DB)['client'], self.BEN)
        self.assertEqual(self.send('/login/off', {}, session)[0], 200)
        self.assertEqual((self.call('GET', '/overview', Cookie=session)[0], self.call('GET', '/overview', Cookie=self.local)[0]), (401, 200), 'Danach gilt nur noch das Admin-Konto')
        self.assertEqual((self.sql('SELECT oid FROM sessions'), self.sql('SELECT count(*) FROM people')), ([(app.LOCAL,)], [(1,)]))

    def test_broken_settings_stay_closed(self):
        session = self.admin()
        datenbank.store(app.DB, 'login', '{"enabled": fal')
        with patch('builtins.print'):
            self.assertEqual([self.call('GET', '/overview', Cookie=c)[0] for c in ('', session, self.local)], [401, 401, 200])

    def test_admin_account_repairs_microsoft(self):
        """Ein abgelaufenes Geheimnis lässt sich mit dem Admin-Konto ersetzen, ohne dass andere ihren Zugang verlieren."""
        session = self.admin()
        self.send('/people', dict(action='invite', mail='ben@firma.example', role='mitglied'), session)
        change = dict(tenant=self.TENANT, client=self.CLIENT, secret='neu', mail='ada@firma.example')
        for between, expected in ((lambda: None, 303), (lambda: self.sql("UPDATE account SET hash='anders'"), 403)):
            code, data, headers = self.send('/login/setup', change, self.local)
            self.assertEqual(code, 200)
            between()
            self.assertEqual(self.answer(data['url'], self.cookies(headers), self.ADA, 'ada@firma.example')[0], expected)
        self.assertEqual((entra.load(app.DB)['secret'], self.sql('SELECT count(*) FROM people')), ('neu', [(2,)]))

    def test_secrets_stay_inside(self):
        session = self.admin()
        for path in ('/overview', '/data', '/people'):
            self.assertNotIn(b'wert~123', self.call('GET', path, Cookie=session)[1])
        self.assertFalse(any(b'wert~123' in f.read_bytes() for f in app.DB.parent.iterdir() if f.is_file()))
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


class AccountTest(Web):
    def post(self, path, data, cookie='', **headers):
        code, body, found = self.call('POST', path, json.dumps(data), **dict(dict(Origin='http://' + self.host, Cookie=cookie), **headers))
        return code, json.loads(body).get('error', ''), (found.get('Set-Cookie') or '').split(';')[0]

    def fresh(self):
        self.sql('DELETE FROM account')
        self.sql('DELETE FROM sessions')

    def test_first_start(self):
        self.fresh()
        page = self.call('GET', '/', Cookie='')[1].decode()
        self.assertTrue('Admin-Konto anlegen' in page and 'current-password' not in page and 'Einrichtungscode' not in page and '/login"' not in page and '<!--' not in page)
        for path in (*app.API, *app.BY_PERSON, '/app.js', '/symbole.js', '/world.json', '/people', '/briefing.pdf'):
            self.assertEqual(self.call('GET', path, Cookie=self.local)[0], 401, path)
        good = dict(name='  Matze  W ', password='ein langes Passwort')
        for change in (dict(password='zu kurz'), dict(password='aaaaaaaaaaaaaaaa'), dict(password='x' * 201), dict(password=None), dict(name=''), dict(name='a\nb' * 40), dict(name='Matze Matze W', password='matze matze w')):
            self.assertEqual(self.post('/login/einrichten', dict(good, **change))[0], 400, change)
        self.assertEqual(self.post('/login/einrichten', good, Origin='http://evil.example')[0], 403)
        self.assertEqual(self.post('/login/lokal', good)[0], 409)
        code, _, session = self.post('/login/einrichten', good)
        me = json.loads(self.call('GET', '/overview', Cookie=session)[1])['me']
        self.assertEqual((code, me['name'], me['admin'], me['local'], me['microsoft']), (200, 'Matze W', True, True, False))
        self.assertEqual(self.post('/login/einrichten', good)[0], 409, 'Das Konto lässt sich nur einmal anlegen')
        stored = self.sql('SELECT hash FROM account')[0][0]
        self.assertTrue(stored.startswith('pbkdf2-sha256$') and good['password'] not in stored)
        page = self.call('GET', '/', Cookie='')[1].decode()
        self.assertTrue('current-password' in page and 'Admin-Konto anlegen' not in page)

    def test_only_one_wins(self):
        self.fresh()
        with app.ThreadPoolExecutor(6) as pool:
            codes = sorted(r[0] for r in pool.map(lambda i: self.post('/login/einrichten', dict(name='Person %d' % i, password='ein langes Passwort')), range(6)))
        self.assertEqual(codes, [200] + [409] * 5)

    def test_code_when_others_can_reach_it(self):
        self.fresh()
        good = dict(name='Admin', password='ein langes Passwort')
        for env in (dict(LAGEBILD_HOST='0.0.0.0'), dict(LAGEBILD_HOST='0.0.0.0', LAGEBILD_NUR_LOKAL='1', LAGEBILD_ALLOWED_HOSTS='localhost:1,lagebild.firma.example')):
            with patch.dict(app.os.environ, env):
                self.assertIn('Einrichtungscode', self.call('GET', '/', Cookie='')[1].decode())
                self.assertEqual([self.post('/login/einrichten', dict(good, code=c))[0] for c in ('', 'AAAA-BBBB-CCCC')], [401, 401])
        with patch.dict(app.os.environ, dict(LAGEBILD_HOST='0.0.0.0', LAGEBILD_NUR_LOKAL='1')):
            self.assertFalse(app.code_needed())
        with patch.dict(app.os.environ, dict(LAGEBILD_HOST='0.0.0.0')):
            self.assertEqual(self.post('/login/einrichten', dict(good, code=' ' + app.setup_code.lower().replace('-', ' ')))[0], 200)

    def test_sign_in(self):
        for data in (dict(name='Chefin', password='falsch'), dict(name='Chef', password=self.PASSWORD), dict(name='Chefin'), dict(name=None, password=5)):
            self.assertEqual(self.post('/login/lokal', data)[:2], (401, 'Name oder Passwort ist falsch'))
        code, _, session = self.post('/login/lokal', dict(name=' chefin ', password=self.PASSWORD))
        self.assertEqual((code, self.call('GET', '/overview', Cookie=session)[0]), (200, 200))
        self.assertEqual(self.post('/login/ende', {}, session)[0], 200)
        self.assertEqual(self.call('GET', '/overview', Cookie=session)[0], 401)
        self.sql('UPDATE sessions SET expires=?', app.now(-1))
        self.assertEqual(self.call('GET', '/overview')[0], 401)

    def test_guessing_gets_slower(self):
        wrong, right = dict(name='Chefin', password='falsch'), dict(name='Chefin', password=self.PASSWORD)
        clock = [1000.0]
        with patch.object(konto.time, 'monotonic', lambda: clock[0]):
            self.assertEqual([self.post('/login/lokal', wrong)[0] for _ in range(6)], [401] * 5 + [429])
            self.assertEqual(self.post('/login/lokal', right)[0], 429, 'In der Pause wird gar nicht geprüft')
            self.assertNotIn(True, app.brakes, 'Der öffentliche Name wird getrennt gezählt')
            clock[0] += 3
            self.assertEqual(self.post('/login/lokal', right)[0], 200)
            self.assertEqual([self.post('/login/lokal', wrong)[0] for _ in range(6)], [401] * 5 + [429], 'Nach einem Erfolg beginnt die Zählung neu')
            for _ in range(20):
                clock[0] += konto.SLOWEST + 1
                self.assertEqual(self.post('/login/lokal', wrong)[0], 401)
            self.assertLessEqual(app.brakes[False].until - clock[0], konto.SLOWEST)

    def test_strangers_cannot_lock_out_a_known_browser(self):
        right = dict(name='Chefin', password=self.PASSWORD)
        headers = self.call('POST', '/login/lokal', json.dumps(right), Origin='http://' + self.host, Cookie='')[2]
        device = [v.split(';')[0] for v in headers.get_all('Set-Cookie') if v.startswith('lagebild_geraet')][0]
        self.assertEqual(self.call('GET', '/overview', Cookie=device)[0], 401, 'Das Kennzeichen allein öffnet nichts')
        clock = [1000.0]
        with patch.object(konto.time, 'monotonic', lambda: clock[0]):
            for _ in range(6):
                self.post('/login/lokal', dict(right, password='falsch'))
            forged = device[:-3] + ('000' if device[-3:] != '000' else '111')
            self.assertEqual([self.post('/login/lokal', right, c)[0] for c in ('', forged, device)], [429, 429, 200])
            self.assertEqual(self.post('/login/passwort', dict(old=self.PASSWORD, password='ein anderes Passwort'), self.local)[0], 200, 'Auch das Ändern bleibt möglich')
            self.assertEqual(self.post('/login/lokal', dict(right, password='ein anderes Passwort'), device)[0], 429, 'Mit dem neuen Passwort verfällt das Kennzeichen')

    def test_public_name_needs_https(self):
        name = 'lagebild.firma.example'
        self.server.allowed_hosts.add(name)
        right = dict(name='Chefin', password=self.PASSWORD)
        code, error, cookie = self.post('/login/lokal', right, Host=name, Origin='http://' + name)
        self.assertEqual((code, 'https://' + name in error, cookie), (400, True, ''))
        code, _, cookie = self.post('/login/lokal', right, Host=name, Origin='https://' + name)
        self.assertEqual((code, cookie.split('=')[0]), (200, '__Host-lagebild_session'))

    def test_changing_the_password(self):
        other = self.post('/login/lokal', dict(name='Chefin', password=self.PASSWORD))[2]
        new = dict(old=self.PASSWORD, password='ein anderes Passwort')
        self.assertEqual(self.post('/login/passwort', new)[0], 401)
        self.assertEqual([self.post('/login/passwort', dict(new, **c), self.local)[0] for c in (dict(old='falsch'), dict(password='kurz'))], [400, 400])
        code, _, session = self.post('/login/passwort', new, self.local)
        self.assertEqual((code, [self.call('GET', '/overview', Cookie=c)[0] for c in (session, self.local, other)]), (200, [200, 401, 401]))
        self.assertEqual([self.post('/login/lokal', dict(name='Chefin', password=p))[0] for p in (self.PASSWORD, new['password'])], [401, 200])

    def test_reset(self):
        with patch.object(app.getpass, 'getpass', side_effect=['ein drittes Passwort'] * 2), patch('builtins.print'):
            app.account_reset()
        self.assertEqual(self.call('GET', '/overview')[0], 401)
        self.assertEqual(self.post('/login/lokal', dict(name='Chefin', password='ein drittes Passwort'))[0], 200)
        with patch.object(app.getpass, 'getpass', side_effect=['ein drittes Passwort', 'verschieden']), self.assertRaises(SystemExit):
            app.account_reset()

    def test_strength(self):
        self.assertEqual(konto.matches('Größe e\u0301', konto.digest('Größe é')), True)
        with patch.object(konto, 'ROUNDS', 600000):
            stored = konto.digest('x')
        self.assertTrue(konto.matches('x', stored) and not konto.matches('y', stored))


class StoreTest(Base):
    WORD = 'streng-vertraulich'

    def plain(self, path):
        """Eine Datenbank, wie sie frühere Fassungen angelegt haben, mit Einträgen in der Nebendatei."""
        with app.database() as db:
            schema = [r[0] for r in db.execute("SELECT sql FROM sqlite_master WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_%' AND name NOT IN ('account','settings') ORDER BY type='view'")]
        db = sqlite3.connect(str(path))
        db.execute('PRAGMA journal_mode=WAL')
        for sql in schema:
            db.execute(sql)
        db.executemany('INSERT INTO watch(vendor,product,version,created) VALUES(?,?,?,?)', [(self.WORD, str(i), '', '') for i in range(500)])
        db.commit()
        return db

    def test_nothing_readable_on_disk(self):
        app.watch_add(dict(vendor=self.WORD))
        app.index_wanted.set()
        with patch.object(app, 'shipped_awards', lambda: ('2025-01-20', [], frozenset())), patch.object(app, 'catalogue', lambda: ('x', [])):
            app.index_run()
        files = [f for f in app.DB.parent.rglob('*') if f.is_file()]
        self.assertIn('suche.sqlite', {f.name for f in files})
        for file in files:
            raw = file.read_bytes()
            self.assertFalse(self.WORD.encode() in raw or b'SQLite format' in raw or b'CREATE TABLE' in raw, file.name)
        self.assertEqual((datenbank.KEY.stat().st_mode & 0o777, datenbank.KEY.parent.stat().st_mode & 0o777), (0o600, 0o700))

    def test_open_database_is_taken_over(self):
        path = app.DB.with_name('alt.db')
        self.plain(path).close()
        (path.with_name('ki.json')).write_text(json.dumps(dict(ki.DEFAULTS, key='geheim-123')))
        (path.with_name('.ki.json-rest')).write_text('geheim-123')
        app.index_file().write_bytes(b'SQLite format 3\0' + self.WORD.encode())
        with patch.object(app, 'DB', path), patch('builtins.print'):
            app.init()
            self.assertEqual(self.sql('SELECT count(*),count(DISTINCT product) FROM watch'), [(500, 500)])
            self.assertEqual(ki.load(path)['key'], 'geheim-123')
            app.init()
            self.assertEqual(self.sql('SELECT count(*) FROM watch'), [(500,)], 'Ein zweiter Start ändert nichts')
        self.assertEqual(datenbank.state(path), 'zu')
        for file in path.parent.rglob('*'):
            self.assertFalse(file.is_file() and (self.WORD.encode() in file.read_bytes() or b'geheim-123' in file.read_bytes()), file.name)

    def test_failed_takeover_changes_nothing(self):
        path = app.DB.with_name('alt.db')
        self.plain(path).close()
        before = path.read_bytes()
        real = datenbank.contents
        with patch.object(datenbank, 'contents', lambda db: (real(db), id(db))), self.assertRaises(datenbank.StoreError):
            datenbank.prepare(path)
        self.assertEqual(datenbank.state(path), 'offen')
        self.assertEqual(len(path.read_bytes()), len(before))
        # Eine ältere Fassung schreibt noch. Dateisperren wirken nur zwischen Prozessen, deshalb ein eigener.
        busy = app.DB.with_name('belegt.db')
        self.plain(busy).close()
        code = "import sqlite3,sys;d=sqlite3.connect(sys.argv[1],isolation_level=None);d.execute('BEGIN IMMEDIATE');print('bereit',flush=True);sys.stdin.read()"
        other = subprocess.Popen([sys.executable, '-c', code, str(busy)], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        other.stdout.readline()
        real = datenbank.sqlite3.connect
        with patch.object(datenbank.sqlite3, 'connect', lambda p, timeout=0: real(p, timeout=.2)), self.assertRaises(datenbank.StoreError):
            datenbank.prepare(busy)
        self.assertEqual(datenbank.state(busy), 'offen')
        other.communicate()
        with patch('builtins.print'):
            datenbank.prepare(busy)
        self.assertEqual(datenbank.state(busy), 'zu')
        with patch('builtins.print'):
            datenbank.prepare(path)
        self.assertEqual(datenbank.state(path), 'zu')

    def start(self, folder):
        """Ein eigener Prozess, der die Datenbank vorbereitet wie beim Start."""
        code = 'import sys,pathlib,datenbank;datenbank.prepare(pathlib.Path(sys.argv[1]))'
        return subprocess.Popen([sys.executable, '-B', '-c', code, str(folder / 'aktuell.sqlite')], cwd=str(app.ROOT), stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, env=dict(os.environ, LAGEBILD_KEY_FILE=str(folder / 'k' / 'x.key')))

    def command(self, *args, folder=None):
        """„python app.py sicherung …“ in einem eigenen Prozess, während diese Verbindung offen ist wie im laufenden Lagebild."""
        folder = folder or app.DB.parent
        done = subprocess.run([sys.executable, '-B', '-W', 'ignore', 'app.py', 'sicherung', *map(str, args)], cwd=str(app.ROOT), stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60,
                              env=dict(os.environ, LAGEBILD_DATA=str(folder), LAGEBILD_KEY_FILE=str(datenbank.KEY), LAGEBILD_BROWSER='0', LAGEBILD_PORT='0', PYTHONIOENCODING='utf-8'))
        return done.returncode, done.stdout.decode(), done.stderr.decode()

    def test_backup_while_running(self):
        path = app.DB.with_name('aktuell.sqlite')
        target = app.DB.with_name('ziel') / 'sicherung.sqlite'
        target.parent.mkdir()
        with patch.object(app, 'DB', path):
            app.init()
            with datenbank.closing(datenbank.connect(path)) as open_one:
                open_one.execute('SELECT * FROM watch').fetchall()
                app.watch_add(dict(vendor=self.WORD))
                self.assertGreater(path.with_name(path.name + '-wal').stat().st_size, 0, 'Der Eintrag steht noch in der Nebendatei')
                open_one.execute("INSERT INTO meta VALUES('offen','x')")  # Noch nicht abgeschlossen, hält die Sicherung nicht auf.
                code, out, error = self.command(target)
                self.assertEqual((code, error), (0, ''))
                self.assertIn(str(target), out)
                self.assertIn(str(datenbank.KEY), out)
                open_one.rollback()
            self.assertEqual([f.name for f in target.parent.iterdir()], [target.name])
            self.assertEqual((target.stat().st_mode & 0o777, datenbank.state(target)), (0o600, 'zu'))
            before = target.read_bytes()
            self.assertNotIn(self.WORD.encode(), before)
            code, out, error = self.command(target)
            self.assertEqual((code, out, target.read_bytes() == before), (1, '', True))
            self.assertIn('gibt es schon', error)
        # Zurückgespielt startet sie wie jede andere Datenbank.
        with patch.object(app, 'DB', target):
            app.init()
            self.assertEqual(self.sql('SELECT vendor FROM watch'), [(self.WORD,)])
            self.assertEqual(self.sql("SELECT * FROM meta WHERE key='offen'"), [])

    def test_failed_backup_leaves_nothing(self):
        folder = app.DB.with_name('ziel')
        folder.mkdir()
        target = folder / 'sicherung.sqlite'
        with patch.object(datenbank, 'contents', side_effect=[1, 2]), self.assertRaisesRegex(datenbank.StoreError, 'unvollständig'):
            datenbank.backup(app.DB, target)
        with patch.object(datenbank.os, 'replace', side_effect=OSError('voll')), self.assertRaisesRegex(datenbank.StoreError, 'voll'):
            datenbank.backup(app.DB, target)
        with patch.object(datenbank, 'contents', side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            datenbank.backup(app.DB, target)
        self.assertEqual(list(folder.iterdir()), [])
        with self.assertRaises(datenbank.StoreError):
            datenbank.backup(app.DB, folder / 'fehlt' / 'x.sqlite')
        # Was inzwischen an der Stelle liegt, bleibt.
        real = datenbank.contents
        with patch.object(datenbank, 'contents', side_effect=lambda db: target.write_text('fremd') and real(db)), self.assertRaisesRegex(datenbank.StoreError, 'gibt es schon'):
            datenbank.backup(app.DB, target)
        self.assertEqual(([f.name for f in folder.iterdir()], target.read_text()), (['sicherung.sqlite'], 'fremd'))

    def test_unusable_backup_targets(self):
        for suffix in ('-wal', '-shm', '-journal'):
            with self.assertRaisesRegex(datenbank.StoreError, 'Nebendatei'):
                datenbank.backup(app.DB, app.DB.with_name(app.DB.name + suffix))
        file = app.DB.with_name('datei')
        file.write_text('x')
        for target in (file / 'x.sqlite', app.DB.with_name('x' * 300)):
            with self.assertRaisesRegex(datenbank.StoreError, 'es wurde nichts angelegt'):
                datenbank.backup(app.DB, target)

    def test_backup_never_creates_a_database(self):
        empty = app.DB.with_name('leer')
        empty.mkdir()
        self.assertIn('Datenbank', self.command(app.DB.with_name('x.sqlite'), folder=empty)[2])
        self.assertEqual(list(empty.iterdir()), [])
        for args in ((), ('a', 'b')):
            code, out, error = self.command(*args)
            self.assertEqual((code, out), (1, ''))
            self.assertIn('sicherung ZIEL', error)
        old = app.DB.with_name('alt.db')
        self.plain(old).close()
        with self.assertRaisesRegex(datenbank.StoreError, 'unverschlüsselt'):
            datenbank.backup(old, app.DB.with_name('y.sqlite'))
        with patch.dict(datenbank.known, {datenbank.KEY: 'ab' * 32}), self.assertRaisesRegex(datenbank.StoreError, 'passt nicht'):
            datenbank.backup(app.DB, app.DB.with_name('y.sqlite'))
        self.assertFalse([f for f in app.DB.parent.iterdir() if f.name.lstrip('.')[:2] in ('x.', 'y.')])

    def test_two_starts_at_once(self):
        for turn in range(6):
            folder = app.DB.parent / str(turn)
            folder.mkdir()
            self.plain(folder / 'aktuell.sqlite').close()
            running = [self.start(folder) for _ in range(3)]
            self.assertEqual([p.communicate()[1] and p.returncode for p in running], [b''] * 3)
            with patch.object(datenbank, 'KEY', folder / 'k' / 'x.key'), datenbank.closing(datenbank.connect(folder / 'aktuell.sqlite')) as db:
                self.assertEqual(db.execute('SELECT count(*) FROM watch').fetchone(), (500,))
            self.assertEqual(sorted(f.name for f in folder.iterdir()), ['.aktuell.sqlite.sperre', 'aktuell.sqlite', 'k'])

    def test_leftover_side_file(self):
        """Nach einem Stromausfall gehört die Nebendatei dazu. Neben einer zurückgespielten Sicherung würde sie alles zerstören."""
        path, wal = app.DB.with_name('alt.db'), app.DB.with_name('alt.db-wal')
        db = self.plain(path)
        base, rest = path.read_bytes(), wal.read_bytes()
        db.close()
        for content, good in ((rest, True), (None, False)):
            path.write_bytes(base if good else path.with_name('voll.db').read_bytes())
            if not good:
                # Reste einer verschlüsselten Datenbank
                with app.database() as other:
                    other.execute('PRAGMA journal_mode=WAL')
                with datenbank.closing(datenbank.connect(app.DB)) as other:
                    other.executemany('INSERT INTO meta VALUES(?,?)', [(str(i), 'x' * 500) for i in range(2000)])
                    other.commit()
                    content = app.DB.with_name(app.DB.name + '-wal').read_bytes()
            wal.write_bytes(content)
            before = path.read_bytes()
            if good:
                with patch('builtins.print'):
                    datenbank.prepare(path)
                with datenbank.closing(datenbank.connect(path)) as new:
                    self.assertEqual(new.execute('SELECT count(*) FROM watch').fetchone(), (500,), 'Auch der Inhalt der Nebendatei zieht um')
                self.plain(path.with_name('voll.db')).close()
            else:
                with self.assertRaisesRegex(datenbank.StoreError, 'passt nicht zur Datenbank'):
                    datenbank.prepare(path)
                self.assertEqual((path.read_bytes(), wal.read_bytes()), (before, content), 'Die Sicherung bleibt unverändert')
        self.assertFalse([f for f in path.parent.iterdir() if '.probe' in f.name or '.neu' in f.name])

    def test_missing_or_wrong_key_stops_the_start(self):
        before, good = app.DB.read_bytes(), datenbank.KEY.read_text()
        for value in (None, 'ab' * 32, 'kaputt', ''):
            datenbank.known.clear()
            datenbank.KEY.unlink() if value is None else datenbank.KEY.write_text(value)
            with self.assertRaises(datenbank.StoreError):
                app.init()
            self.assertEqual((app.DB.read_bytes(), datenbank.KEY.exists()), (before, value is not None), 'Weder Daten noch Schlüssel werden ersetzt')
        datenbank.known.clear()
        datenbank.KEY.write_text(good)
        app.init()

    def test_key_is_never_replaced(self):
        before = datenbank.KEY.read_text()
        datenbank.create_key()
        self.assertEqual((datenbank.KEY.read_text(), [f.name for f in datenbank.KEY.parent.iterdir()]), (before, ['test.key']))


class ImportanceTest(Base):
    def report(self, title, day='2025-01-20', source='Zeitung', topic='Angriff', sector='Unbekannt', codes=(), origins=()):
        return dict(title=title, day=day, published=day + 'T08:00:00Z', url='https://zeitung.example/' + str(abs(hash(title))), source=source, topic=topic, sector=sector, codes=list(codes), origins=list(origins), state='')

    def rate(self, title, **extra):
        return wichtig.rate([self.report(title, **extra)])

    def test_points(self):
        strong = self.rate('Cyberangriff legt Musterklinik lahm: 120.000 Patienten betroffen', sector='Gesundheitswesen', codes=['DEU'])
        self.assertEqual((strong['area'], strong['effect'], strong['hurt'], strong['where'], strong['score'], strong['level']),
                         ('Krankenhäuser und Gesundheit', 'Betrieb gestört', 120000, 'DEU', 100, 'sehr hoch'))
        self.assertEqual(strong['parts'], dict(area=40, effect=35, size=10, near=15, proof=0))
        weak = self.rate('Musterladen meldet Hackerangriff', sector='Handel')
        self.assertEqual((weak['area'], weak['effect'], weak['score'], weak['level']), ('Wirtschaft', 'Angriff', 35, 'gering'))
        self.assertEqual(self.rate('Hacker greifen an', codes=['DEU'], origins=['DEU'])['where'], '', 'Das Land der Täter zählt nicht')

    def test_every_sector_has_an_area(self):
        self.assertEqual(set(analysis.SECTORS) - set(wichtig.AREA_OF), {'Sonstige', 'Unbekannt'})
        shown = (app.ROOT / 'symbole.js').read_text(encoding='utf-8')
        rules = (app.ROOT / 'app.js').read_text(encoding='utf-8') + (app.ROOT / 'README.md').read_text(encoding='utf-8')
        for name, points, *_ in [*wichtig.AREAS, wichtig.OTHER]:
            self.assertTrue("'{}':[".format(name) in shown or name + ':[' in shown, name)
            self.assertEqual(rules.count('{} {}'.format(name, points)), 2, 'Die Anzeige nennt dieselben Punkte: ' + name)

    def test_areas(self):
        for title, sector, expected in (('Landkreis Musterland: Datenpanne legt Rufbus-System lahm', 'Behörden', 'Verkehr'), ('Musterstadt Health restoring systems', 'Unbekannt', 'Krankenhäuser und Gesundheit'),
                                        ('Hackerangriff auf Stadtwerke Musterstadt', 'Unbekannt', 'Strom, Gas und Wasser'), ('Musterladen angegriffen', 'Unbekannt', 'Sonstiges')):
            self.assertEqual(wichtig.area(title, sector)[0], expected, title)

    def test_people(self):
        for title, expected in (('Daten von 1,7 Mio. Passagieren', 1700000), ('575 000 "Billigflieger"-Kunden', 575000), ('Breach impacts 1.1 million people', 1100000), ('240.000 Kunden', 240000),
                                ('Fast 25,000 customers', 25000), ('575,000 passengers', 575000), ("723'000 Kunden in der Schweiz", 723000), ('1 Million Email Addresses Exposed', 1000000), ('1,1 Mrd. Nutzer', 1100000000),
                                ('Office 365 400 million users affected', 400000000), ('1 200 Millionen Kunden', 200000000), ('1.000.000 Millionen Kunden', 10 ** 12), ('1,500 million customers', 1500000000), ('80 Millionen Dollar', 0), ('Am 20.01.2025 Kunden informiert', 0), ('Kunden', 0)):
            self.assertEqual(wichtig.people(title), expected, title)

    def test_no_disruption(self):
        self.assertEqual(self.rate('Angriff auf Musterwerk, keine Ausfälle')['effect'], 'Angriff')
        for title in ('Mustermarkt sperrt Kundenportal nach Cyberangriff', 'State websites down after cyberattack', 'Musterwerk stoppt nach Cyberangriff die Produktion'):
            self.assertEqual(self.rate(title)['effect'], 'Betrieb gestört', title)
        self.assertEqual(self.rate('Cyberangriff: Daten von 1.000 Kunden betroffen')['effect'], 'Daten gestohlen')
        self.assertEqual(self.rate('Angriff auf Musterwerk, bislang keine Lösegeldforderung')['effect'], 'Angriff')

    def test_one_entry_per_incident(self):
        rows = wichtig.top([self.report('Cyberangriff auf Musterwerke: Betrieb gestört', '2025-01-18', 'A', codes=['DEU']), self.report('Musterwerke bestätigt Cyberangriff', '2025-01-20', 'B', codes=['DEU']),
                            self.report('Musterwerke confirms cyberattack', '2025-01-20', 'C'), self.report('Cyberangriff auf Beispielbank: Karten gestört', '2025-01-19', 'A', sector='Finanzwesen', codes=['DEU']),
                            self.report('Wie schützt man sich nach dem Cyberangriff auf Musterwerke?', '2025-01-21', 'D', codes=['DEU'])])
        self.assertEqual([(r['de']['title'], r['en']['title'], r['papers'], r['confirmed'], len(r['reports'])) for r in rows],
                         [('Musterwerke bestätigt Cyberangriff', 'Musterwerke confirms cyberattack', 3, True, 3), ('Cyberangriff auf Beispielbank: Karten gestört',) * 2 + (1, False, 1)])

    def test_unrelated_incidents_stay_apart(self):
        titles = ('Cyberangriff auf Muster AG: Mitarbeiter betroffen', 'Cyberangriff auf Beispiel GmbH: Mitarbeiter betroffen', 'Omaha-Douglas County ransomware attack', 'Datenleck bei Douglas')
        self.assertEqual(len(wichtig.groups([self.report(t) for t in titles])), 4)
        self.assertEqual(len(wichtig.groups([self.report('Cyberangriff auf Musterwerke', '2025-01-01'), self.report('Cyberangriff auf Musterwerke gemeldet', '2025-01-20')])), 2, 'Zu lange her')

    def test_common_words_with_umlauts_name_nobody(self):
        for word in ('Badische', 'Schwäbische'):
            titles = ('Cyberangriff auf {} Zeitung'.format(word), 'Hackerangriff auf {} Hüttenwerke'.format(word), 'Datenleck trifft {} Betriebe'.format(word.lower()))
            self.assertEqual(len(wichtig.groups([self.report(t) for t in titles])), 3, word)

    def test_umlaut_word_is_not_the_name_without_it(self):
        """„über“ steht in fast jeder Überschrift und sagt nichts über das Unternehmen Uber."""
        titles = ('Uber bestätigt Cyberangriff', 'Hackerangriff auf Uber: Fahrerdaten gestohlen', 'Angreifer gelangen über Lieferkette in Netzwerke')
        self.assertEqual(sorted(len(g['reports']) for g in wichtig.groups([self.report(t) for t in titles])), [1, 2])

    def test_general_words_with_umlauts_are_no_names(self):
        self.assertEqual(wichtig.names('Cyberangriff auf Behörde in Österreich', set()), wichtig.names('Cyberangriff auf Polizei in Schweiz', set()))

    def test_nameless_bodies(self):
        same = [self.report('Cyberangriff in Tschechien: Innenministerium geht vom Netz', codes=['CZE']), self.report('Cyberattack on Czech Interior Ministry disrupts services', codes=['CZE'])]
        self.assertEqual(len(wichtig.groups(same)), 1)
        self.assertEqual(len(wichtig.groups([*same, self.report('Hackerangriff auf Innenministerium', codes=['FRA'])])), 2)

    def test_guides_are_left_out(self):
        for title in ('Warum werden Krankenhäuser zu Zielen von Hackern?', 'Rekordjahr 2025: Hacker erbeuten Milliarden', 'Datenleck: 10 Praxisfälle zu Schadenersatz', 'Five things to do before the next cyberattack', 'Weekly Recap: Breaches'):
            self.assertTrue(wichtig.guide(title), title)
        for title in ('Cyberangriff legt Musterklinik lahm', 'Musterwerke confirms cyberattack', 'Der Tag: Musterbahn meldet Datenleck', 'Chaos nach Cyberangriff auf Verkehrsbehörde: Wann geht es weiter?', 'Musterbank Datenleck: Wie gelangten die Daten nach außen?'):
            self.assertFalse(wichtig.guide(title), title)

    def test_overview(self):
        items = ''.join('<item><title>Cyberangriff legt Klinik {} lahm</title><link>https://borncity.com/{}</link><pubDate>{:02d} Jan 2025 08:00:00 GMT</pubDate></item>'.format(n, n, i + 1)
                        for i, n in enumerate(('Adorf', 'Bdorf', 'Cdorf', 'Ddorf', 'Edorf', 'Fdorf', 'Gdorf', 'Hdorf', 'Idorf', 'Jdorf', 'Kdorf', 'Ldorf')))
        app.reports('BornCity', '<rss><channel>' + items + '</channel></rss>')
        rows = app.overview({})['top']
        self.assertEqual((len(rows), rows[0]['de']['title'], rows[0]['day']), (10, 'Cyberangriff legt Klinik Ldorf lahm', '2025-01-12'))
        self.assertEqual([r['at'] for r in rows], sorted((r['at'] for r in rows), reverse=True))

    def test_hostile_titles_stay_fast(self):
        started = time.process_time()
        for part in ('a ', 'Aa ', '1.000 ', 'daten greifen ', 'schaltet ', '"-', 'Health ', '1 200 millionen ', 'datenleck: ', 'daten betroffen '):
            title = (part * 300)[:300]
            wichtig.rate([self.report(title)])
            wichtig.groups([self.report(title + str(i)) for i in range(20)])
            wichtig.guide(title)
        self.assertLess(time.process_time() - started, 5)


class LayoutTest(unittest.TestCase):
    def test_dialog_tables_keep_words_whole(self):
        """„anywhere“ in Tabellenzellen ließe Spalten auf einen Buchstaben schrumpfen und risse Wörter auseinander."""
        style = (app.ROOT / 'style.css').read_text(encoding='utf-8')
        self.assertIn('dialog th,dialog td{overflow-wrap:break-word', style)
        self.assertIsNone(re.search(r'\bt[hd]\s*\{[^}]*overflow-wrap:anywhere', style))


class PageTest(unittest.TestCase):
    """Verhalten der Seiten im Browser."""
    WATCH = """
     const card=(id,version='')=>({id,vendor:'Cisco',product:'ASA',version,confirmed:0,possible:0,excluded:0,mentions:0,known:true}),none={total:0,confirmed:0,no_version:0}
     state={watch:[card(1),card(2)],metrics:{critical:none,kev:none,updates:none,new:none}};page='watchlist'
     const input=id=>$('watchRows').querySelector('[data-key="Version'+id+'"]')
    """

    def test_late_overview_does_not_replace_newer(self):
        found = browser("""
         const open=[],seen=[];render=()=>seen.push(state.n);kioskStamp=()=>{}
         answer=()=>new Promise((done,lost)=>open.push({done,lost}))
         const all=[refreshOverview(),refreshOverview(),refreshOverview()]
         await rest()
         open[2].done({data:{n:3}});await rest()
         open[0].done({data:{n:1}});open[1].lost(Error('zu spät'))
         await Promise.all(all)
         show([state.n,stale,seen,$('notice').textContent])""")
        self.assertEqual(found, [3, False, [3], ''])

    def test_started_version_survives_refresh(self):
        found = browser(self.WATCH + """
         watchPage(state);input(1).focus();input(1).value='9.16'
         const before=input(1);watchPage(state)
         const seen=[before===input(1),input(1).value,input(2).value,document.activeElement===input(1)]
         state.watch=[card(2),card(3)];watchPage(state)
         show([...seen,input(2).value,input(3).value])""")
        self.assertEqual(found, [False, '9.16', '', True, '', ''])

    def test_card_says_when_a_version_cannot_be_compared(self):
        found = browser(self.WATCH + """
         state.watch=[{...card(1,'8.0 U3'),checkable:false},{...card(2,'8.0.3'),checkable:true}];watchPage(state)
         show([!!input(1),!!input(2),$('watchRows').textContent.includes('lässt sich nicht vergleichen')])""")
        self.assertEqual(found, [True, False, True])

    def test_saved_version_leaves_the_field(self):
        """Nach „2022“ fragt die Karte nach der Buildnummer. Stünde 2022 noch im Feld, geriete es beim nächsten Klick in den Produktnamen."""
        found = browser(self.WATCH + """
         state.watch=[{...card(1),product:'Windows Server'}];render=()=>watchPage(state);render()
         const sent=[],send=async value=>{input(1).value=value;await input(1).closest('form').onsubmit({preventDefault(){}});await rest()}
         let works=false
         answer=(path,o)=>{if(path!=='/watch')return {data:state};sent.push(JSON.parse(o.body));if(!works)return {status:400,data:{error:'Grund'}};state={...state,watch:[{...state.watch[0],...sent.at(-1)}]};return {data:{ok:true}}}
         await send('2022');const kept=input(1).value
         works=true;await send('2022');const empty=input(1).value
         await send('2022');show([kept,empty,input(1).value,sent.map(s=>s.product+'/'+s.version)])""")
        self.assertEqual(found, ['2022', '', '', ['Windows Server/2022', 'Windows Server/2022', 'Windows Server 2022/2022']])

    def test_refresh_keeps_only_started_entries(self):
        """Vorgegebene Werte kommen weiter aus den Daten, sonst bliebe nach „Verwerfen“ das Verworfene stehen."""
        found = browser("""
         const draw=(value,checked)=>fill('x',h('input',{value,data:{key:'a'}}),h('input',{type:'checkbox',checked,data:{key:'b'}})),field=()=>$('x').children[0]
         draw('alt',true);field().value='getippt';draw('alt',false)
         const seen=[field().value,$('x').children[1].getAttribute('value')]
         draw('');field().value='getippt';draw('vom Server')
         show([...seen,field().value,$('x').children[1].typed??null])""")
        self.assertEqual(found, ['alt', None, 'vom Server', None])

    def test_week_compares_only_complete_days(self):
        """Der angebrochene Tag zählt in der großen Zahl mit, im Vergleich nicht. Sonst sänke jede Zahl morgens ohne Grund."""
        found = browser("""
         const days=(...last)=>[...Array(30-last.length).fill(10),...last]
         show([trendOf(days(0)),trendOf(days(3)),trendOf(days(20,20,20,20,20,20,20,0)),trendOf(days(5,5,5,5,5,5,5,99)),trendOf([...Array(29).fill(0),4]),trendOf([])])""")
        self.assertEqual([(t['now'], t['trend'], t['text']) for t in found], [(60, '', 'wie in der Vorwoche'), (63, '', 'wie in der Vorwoche'), (120, 'steigt', '▲ 100 % zur Vorwoche'), (129, 'sinkt', '▼ 50 % zur Vorwoche'), (4, '', 'in 7 Tagen'), (0, '', 'in 7 Tagen')])
        # Zahl und Vergleich meinen verschiedene Tage. Das steht an der Karte, sobald sie vergleicht.
        self.assertEqual([bool(t.get('title')) for t in found], [True, True, True, True, False, False])
        self.assertIn('die 7 vollen Tage bis gestern', found[0]['title'])
        self.assertIn('7 complete days up to yesterday', sprache.english(found[0]['title']))

    def test_countries_are_listed_next_to_the_start_map(self):
        """Die Karte selbst reagiert nur auf den Zeiger. Tastatur und Vorleseprogramm brauchen die Liste, auch ohne Auswahl."""
        page = (app.ROOT / 'index.html').read_text(encoding='utf-8')
        self.assertLess(page.index('id="aMap"'), page.index('id="aRank"'))
        self.assertLess(page.index('id="aRank"'), page.index('id="aDetail"'))
        found = browser("""
         const names=['BEL','CHE','DEU','ESP','FRA','GBR','ITA','NLD','POL','USA'],asked=[]
         world=Object.fromEntries(names.map(c=>[c,['Land '+c,'Land '+c,1,1,'M0 0']]));page='uebersicht'
         const data={total:55,statuses:{},around:Object.fromEntries(names.map((c,i)=>[c,i+1])),start:'2026-12-01',end:'2026-12-30',daily:{},daily_reported:{},groups:[],sectors:[],rows:[]}
         answer=path=>{asked.push(path);return {data}}
         await loadAttacks()
         const list=()=>$('aRank').children,seen=[$('aDetail').hidden,list().length,list()[0].tagName,list()[0].textContent,$('aRankTitle').textContent]
         list()[0].focus();list()[0].onclick();await rest()
         seen.push(asked[1].includes('country=USA'),$('aDetail').hidden,list()[0].getAttribute('aria-pressed'),document.activeElement===list()[0])
         data.around={};await loadAttacks();show([...seen,$('aRank').textContent])""")
        self.assertEqual(found, [True, 10, 'BUTTON', '01Land USA10', 'Vorfälle nach Land', True, False, 'true', True, 'Keine Länder in dieser Auswahl.'])


class FlagTest(unittest.TestCase):
    def test_codes(self):
        codes = {code: data[5] for code, data in app.WORLD.items()}
        self.assertEqual([c for c, two in codes.items() if not re.fullmatch('[A-Z]{2}', two)], ['CYN', 'SOL'], 'Nordzypern und Somaliland haben keinen Ländercode')
        self.assertEqual(len(set(codes.values())), len(codes)-1)
        self.assertEqual([codes[c] for c in ('DEU', 'AUT', 'CHE', 'CHN', 'UKR', 'KOS')], ['DE', 'AT', 'CH', 'CN', 'UA', 'XK'])

    def test_flags(self):
        """In Listen steht die Flagge vor dem Namen, in Auswahlfeldern dahinter. Ohne Ländercode bleibt der Name allein. Malta fehlt auf der Karte und kommt zweistellig an."""
        found = browser("""
         world=%s
         ranking('x',{DEU:3,SOL:1},'',()=>{})
         show([...$('x').children.map(b=>b.textContent),flagged('MLT'),flagged('MT'),countryChoice('CHE'),countryChoice('CYN'),country('DEU')])""" % json.dumps({c: app.WORLD[c] for c in ('DEU', 'CHE', 'SOL', 'CYN')}))
        self.assertEqual(found, ['01\U0001f1e9\U0001f1ea\u00a0Deutschland3', '02Somaliland1', 'MLT', '\U0001f1f2\U0001f1f9\u00a0Malta', 'Schweiz \U0001f1e8\U0001f1ed', 'Türkische Republik Nordzypern', 'Deutschland'])


class LanguageTest(unittest.TestCase):
    # Namen und technische Wörter, die im Englischen gleich bleiben oder nie auf der Seite stehen
    SAME = {'CVE Monitor', 'Natural Earth', 'Access Key', 'Secret Key', 'KonBriefing', 'Shadowserver', 'Cloudflare Radar', 'WerkWorks', 'Content-Type', 'Enter', 'Escape', 'Workaround', 'Auto', 'noch nie', 'über 99', 'Google News', 'Microsoft Teams'}
    GERMAN = re.compile(r'[äöüßÄÖÜ]|\b(und|oder|der|die|das|den|dem|ist|sind|nicht|von|vom|mit|aus|bei|zum|zur|für|auf|keine?n?|noch|nur|wird|werden|seit|bis|als|eine?[nmr]?|alle|laut)\b|^[A-ZÄÖÜ][a-zäöüß]{3,}', re.M)

    def missing(self, texts):
        keys = '\n'.join(sprache.dictionary())
        parts = {' '.join(p.split()).strip(' .,:;()–-+„“"!?…↗▶❚↻✓✕›%') for t in texts for p in re.split(r' · |\n|(?<=[a-zäöüß)][.:]) (?=[A-ZÄÖÜ])', t.replace('\\u00a0', ' '))}
        return sorted(p for p in parts if len(p) > 3 and self.GERMAN.search(p) and p not in keys and p not in self.SAME)

    def test_every_text_has_a_translation(self):
        """Neue Texte in der Oberfläche brauchen einen Eintrag in englisch.js, siehe README."""
        for name in ('index.html', 'login.html'):
            page = (app.ROOT / name).read_text(encoding='utf-8').split('<body')[1]
            page = re.sub(r'<select class="langSelect".*?</select>', '', page, flags=re.S)
            self.assertEqual(self.missing(html.unescape(a or b) for a, b in re.findall(r'>([^<]+)<|(?:placeholder|aria-label|title|alt)="([^"]+)"', page)), [], name)
        self.assertEqual(self.missing(t for w in tafeln.WIDGETS.values() for t in (w['name'], w['text'], w['gruppe'])), [], 'widgets.json')
        self.assertEqual(self.missing([*(f[k] for part in ('funktionen', 'profile') for f in funktionen.REGISTER[part].values() for k in ('name', 'text', 'gruppe') if k in f), *funktionen.REGISTER['bereiche'].values(), *funktionen.REGISTER['bedingungen'].values(), *(p['name'] for p in funktionen.PAGES.values())]), [], 'funktionen.json')
        self.assertEqual(self.missing(t for name, text, _ in tafeln.TEMPLATES.values() for t in (name, text)), [], 'Vorlagen')
        self.assertEqual(self.missing([*profil.BRANCH_NAMES, *profil.KINDS, *profil.STEPS, *(t[k] for t in profil.templates() for k in ('name', 'text')), *(v[0] for v in regeln.FIELDS.values()), *(t['name'] for t in regeln.templates()), *(n for f in regeln.FIELDS.values() if f[1] == 'wahl' for n in f[2].values())]), [], 'Auswahllisten')
        self.assertEqual(self.missing([*(t for e in empfehlungen.ENTRIES for t in (e['titel'], e['kurz'], e['grenzen'], e['fuer'], e['fristart'], *e['tun'], *(q['text'] for q in e['quellen']))), *empfehlungen.USES.values()]), [], 'empfehlungen.json')
        for name in ('app.js', 'login.js', 'raster.js', 'widgets.js', 'profil.js', 'radar.js', 'empfehlungen.js', 'hinweise.js', 'verlauf.js', 'massnahmen.js', 'aufgabe.js', 'funktionen.js', 'leiste.js', 'einstellungen.js', 'theme.js'):
            lines = [l for l in (app.ROOT / name).read_text(encoding='utf-8').split('\n') if not l.lstrip().startswith('//') and "mailto:" not in l]
            code = re.sub(r'const SUGGEST=\{.*?\n\}', '', '\n'.join(lines), flags=re.S)
            # Nur Texte mit Leerzeichen oder Umlaut, einzelne Wörter sind im Programm oft Schlüssel.
            self.assertEqual(self.missing(t.replace("\\'", "'") for t in re.findall(r"'((?:[^'\\\n]|\\.)*)'", code) if re.search(r'[a-zäöüß] [A-Za-zÄÖÜäöü]|[äöüß]', t)), [], name)

    def test_dictionary(self):
        hole = r'\{[ndv=]?\}'
        for key, value in sprache.dictionary().items():
            self.assertTrue(value.strip() and key == ' '.join(key.split()), key)
            self.assertLessEqual(len(re.findall(hole, value)), len(re.findall(hole, key)), key)
            if '{}' in key and key not in ('• {}', '✓ {}'):
                self.assertGreater(len(re.sub(r'\{[^}]*\}|\W', '', key)), 2, 'Zu allgemein, träfe auch fremde Texte: ' + key)

    def test_rules(self):
        for german, wanted in {'12 Vorfälle': '12 incidents', '1 Vorfall': '1 incident', '1.234 Vorfälle': '1,234 incidents', 'Stand 28.12.2026, 10:05 Uhr UTC': 'As of 28 Dec 2026, 10:05 UTC',
                               'ab 7.0 vor 7.4.5; vor 6.4': 'from 7.0 before 7.4.5; before 6.4', 'FortiOS (ab 7.0 vor 7.4; bis 6.2)': 'FortiOS (from 7.0 before 7.4; up to 6.2)', 'vor Yokohama Patch 13 Hot Fix 5a': 'before Yokohama Patch 13 Hot Fix 5a',
                               'Hoch': 'High', '28.12.2026': '28 Dec 2026', 'noch nie': 'never'}.items():
            self.assertEqual(sprache.english(german), wanted)
        for foreign in ('Cyberangriff auf Stadtwerke von Musterstadt', 'Neu: Firefox 150 ist da', 'Mehrere Schwachstellen in Cisco IOS', 'Rahmenvertrag inkl. Wartung und Support', '10.0.20348.2966', 'CVE-2026-1234', ''):
            self.assertEqual(sprache.english(foreign), foreign)

    def test_only_real_months_are_dates(self):
        for foreign in ('Fortinet FortiOS Pufferfehler (12.31.2024)', 'Foo (10.20.1000)', '10.15.2025', '10.00.2025'):
            self.assertEqual(sprache.english(foreign), foreign)
        self.assertEqual(sprache.english('Stand 12.31.2024'), 'As of 12.31.2024')
        self.assertEqual(sprache.english('Stand 31.12.2024'), 'As of 31 Dec 2024')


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
