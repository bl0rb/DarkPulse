"""Englische Fassung der Texte für PDF-Berichte. Dieselben Regeln und dasselbe Wörterbuch wie im Browser, siehe sprache.js."""
import json
import re
from functools import lru_cache
from pathlib import Path

MONTHS = 'Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec'.split()
HOLES = {'{n}': '(\\d+(?:[.,]\\d+)*(?:[ \u00a0]?%)?|–)', '{=}': '(.+?)', '{}': '(.+?)', '{v}': r'((?:[^\s;]*\d[^\s;]*|[A-Z][^\s;]*(?= [^;]*\d))(?: [^a-zäöüß\s;][^\s;]*){0,8})',
         '{d}': r'((?:\d\d\.\d\d\.(?:\d{4})?|\d\d? (?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sept?|Oct|Nov|Dec)(?: \d{4})?)(?:, \d\d:\d\d(?: Uhr)?)?(?: UTC)?|\d\d:\d\d(?: Uhr)?(?: UTC)?|–|noch nie|never)'}


def local_number(value):
    value = value.replace('.', ',') if re.match('[1-9]\\d{0,2}(\\.\\d{3})+(?=$|[ \u00a0]?%)', value) else re.sub(r'^(\d+),(\d{1,2})(?!\d)', r'\1.\2', value)
    return re.sub('[ \u00a0]%', '%', value)


def local_date(value):
    if value == 'noch nie':
        return 'never'
    return re.sub(r'(\d\d)\.(\d\d)\.(\d{4})?', lambda m: '{} {}{}'.format(int(m[1]), MONTHS[int(m[2]) - 1], ' ' + m[3] if m[3] else '') if 1 <= int(m[2]) <= 12 else m[0], value).replace(' Uhr', '')


@lru_cache(maxsize=1)
def dictionary():
    text = Path(__file__).with_name('englisch.js').read_text(encoding='utf-8')
    return json.loads(text[text.index('{'):])


@lru_cache(maxsize=1)
def rules():
    found = []
    for key, value in dictionary().items():
        parts = re.split(r'(\{[ndv=]?\})', key)
        kinds, fixed = [p for p in parts if p in HOLES], [p for p in parts if p not in HOLES]
        if kinds:
            found.append((-len(''.join(fixed)), kinds.count('{}'), re.compile(''.join(HOLES.get(p) or re.escape(p) for p in parts), re.S), kinds, value))
    return sorted(found, key=lambda r: r[:2])


def insert(kinds, value, found):
    texts = [local_number(v) if k == '{n}' else local_date(v) if k == '{d}' else english(v) if k == '{}' else v for k, v in zip(kinds, found)]
    state = dict(next=0, last='')

    def put(m):
        if m[4] is not None:
            return m[3] if state['last'] == '1' else m[4]
        place = int(m[2]) - 1 if m[2] else state['next']
        if not m[2]:
            state['next'] += 1
        text = texts[place] if place < len(texts) else ''
        if m[1] == 'n' or m[2] and kinds[place] == '{n}':
            state['last'] = text
        return text
    return re.sub(r'\{(?:([ndv=]?)|(\d)|([^{}|]*)\|([^{}|]*))\}', put, value)


def lookup(text):
    if text in dictionary():
        return dictionary()[text]
    if re.fullmatch(HOLES['{d}'], text):
        return local_date(text)
    if ' · ' in text:
        return ' · '.join(map(english, text.split(' · ')))
    for _, _, rule, kinds, value in rules():
        m = rule.fullmatch(text)
        if m:
            return insert(kinds, value, m.groups())
    parts = re.split(r'; (?![^(]*\))', text)
    if len(parts) > 1:
        return '; '.join(map(english, parts))
    m = re.fullmatch(r'([^(]+) \((.+)\)', text, re.S)
    if m and english(m[2]) != m[2]:
        return '{} ({})'.format(english(m[1]), english(m[2]))
    if re.search(r'[^.]\.$', text):
        hit = lookup(text[:-1])
        if hit != text[:-1]:
            return hit + '.'
    sentences = re.split(r'(?<=[.!?…:]) (?=[A-ZÄÖÜ„\d])', text)
    return ' '.join(map(english, sentences)) if len(sentences) > 1 and english(sentences[0]) != sentences[0] else text


@lru_cache(maxsize=4096)
def english(text):
    if not re.search(r'[^\W\d_]|\d\.\d', text):
        return text
    before, core, after = re.fullmatch(r'(\s*)(.*?)(\s*)', text, re.S).groups()
    plain = ' '.join(core.split())
    hit = lookup(plain)
    return text if hit == plain else before + hit + after
