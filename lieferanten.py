#!/usr/bin/env python3
"""Einmaliges Auswerten der EU-Vergaben zur Liste der Lieferbeziehungen (lieferketten.json.gz).

Lagebild braucht dieses Skript nicht, die Liste liegt bei und wird im Betrieb täglich ergänzt. Zum Neuerzeugen:
    python3 lieferanten.py ORDNER
Im Ordner müssen die Jahresarchive von TED liegen (ted-contract-award-notices-JAHR.zip, Verzeichnis: https://data.europa.eu/data/datasets/ted-csv).
Sie reichen bis 2023, alles Neuere holt das Skript über die Schnittstelle von TED.
"""
import csv
import gzip
import io
import json
import re
import sys
import time
import zipfile
from pathlib import Path

import app
import ketten


def archive(path):
    """Jahresarchiv zeilenweise lesen, entpackt sind es mehrere Gigabyte. Eine Bekanntmachung hat eine Zeile je Los."""
    found = {}
    with zipfile.ZipFile(path) as packed:
        for entry in packed.namelist():
            if not entry.lower().endswith('.csv'):
                continue
            with packed.open(entry) as stream:
                for r in csv.DictReader(io.TextIOWrapper(stream, 'utf-8', errors='replace')):
                    # Derselbe Ausschnitt wie in ketten.QUERY.
                    wanted = r.get('ISO_COUNTRY_CODE') in ('DE', 'AT', 'CH') or 'Health' in (r.get('MAIN_ACTIVITY') or '')
                    if not wanted or not re.match('48|72|302|33195', r.get('CPV') or '') or not r.get('WIN_NAME'):
                        continue
                    number = re.search(r'(\d+-\d{4})', r['TED_NOTICE_URL'])
                    if number:
                        found.setdefault(number[1], []).append(r)
    return found


def date(value):
    """30/12/22 oder 30-DEC-22 in ISO."""
    months = dict(JAN=1, FEB=2, MAR=3, APR=4, MAY=5, JUN=6, JUL=7, AUG=8, SEP=9, OCT=10, NOV=11, DEC=12)
    hit = re.fullmatch(r'(\d\d)[/-](\w{2,3})[/-](?:20)?(\d\d)', (value or '').strip())
    month = hit and (months.get(hit[2].upper()) or (int(hit[2]) if hit[2].isdigit() else 0))
    return '20{}-{:02}-{}'.format(hit[3], month, hit[1]) if month else ''


COUNTRIES = dict(DE='DEU', AT='AUT', CH='CHE', FR='FRA', PL='POL', ES='ESP', CZ='CZE', RO='ROU', PT='PRT', HR='HRV', FI='FIN', SE='SWE', SI='SVN', LT='LTU', IT='ITA', NL='NLD', BE='BEL', DK='DNK', IE='IRL', HU='HUN', SK='SVK',
                 BG='BGR', GR='GRC', EE='EST', LV='LVA', LU='LUX', MT='MLT', CY='CYP', NO='NOR', UK='GBR', GB='GBR', IS='ISL', LI='LIE', MK='MKD')


def old_notice(number, rows):
    first = rows[0]
    split = lambda field: [n for r in rows for n in (r.get(field) or '').split('---')]
    return ketten.notice(number, date(first['DT_DISPATCH']) or number[-4:] + '-12-31', max((date(r['DT_AWARD']) for r in rows), default=''), COUNTRIES.get(first['ISO_COUNTRY_CODE'], ''),
                         next((r['TITLE'] for r in rows if r.get('TITLE')), ''), [r['CPV'] for r in rows], split('CAE_NAME'), split('WIN_NAME'), activity=re.split(r',(?! )', first['MAIN_ACTIVITY'].replace('\\', ' ')))


def page(body):
    """Eine Seite holen. TED bremst nach vielen Seiten, dann hilft eine Pause."""
    for wait in (60, 120, 300, 0):
        try:
            return app.fetch(ketten.TED, body=body)
        except app.FetchError as exc:
            if exc.code != 429 or not wait:
                raise
            print('TED bremst, weiter in {} Sekunden'.format(wait), flush=True)
            time.sleep(wait)


def current():
    token, found, last = None, [], 0
    while True:
        rows, token, count = ketten.ted(page(ketten.request(token=token)))
        found += rows
        last += count
        if not count or not token:
            return found
        print('TED', last, flush=True)
        time.sleep(.3)


def main(folder):
    paths = sorted(Path(folder).glob('ted-contract-award-notices-*.zip'))
    if not paths:
        sys.exit('In {} liegt kein Jahresarchiv'.format(folder))
    found = {}
    for path in paths:
        rows = archive(path)
        found.update({n: entry for n, r in rows.items() for entry in [old_notice(n, r)] if entry})
        print(path.name, len(rows), flush=True)
    found.update({n['id']: n for n in current()})
    # Überholte Fassungen fehlen in der Liste. Ihre Nummern bleiben vermerkt, weil sie in einer laufenden Datenbank noch stehen können.
    gone = ketten.outdated(found.values())
    rows = sorted((n for n in found.values() if n['id'] not in gone), key=lambda n: (n['day'], n['id']))
    target = Path(__file__).with_name('lieferketten.json.gz')
    target.write_bytes(gzip.compress(json.dumps(dict(stand=app.window()[1], ersetzt=sorted(gone), vergaben=[[v for k, v in n.items() if k != 'replaces'] for n in rows]), ensure_ascii=False, separators=(',', ':')).encode(), 9, mtime=0))
    print('{} Vergaben, {} überholte Fassungen, {} Einrichtungen, {} Lieferanten, {} KB'.format(len(rows), len(gone), len({ketten.house(b)[0] for n in rows for b in n['buyers']}), len({ketten.firm(w)[0] for n in rows for w in n['winners']}), target.stat().st_size // 1024))


if __name__ == '__main__':
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])
