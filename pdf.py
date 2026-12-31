"""Kleiner PDF-Erzeuger für das Briefing. Nutzt die in jedem PDF-Programm vorhandene Schrift Helvetica."""
import unicodedata
from datetime import datetime, timedelta, timezone

import analysis
import sprache

# Zeichenbreiten von Helvetica in Tausendstel, Zeichen 32 bis 126.
WIDTHS = [278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278] + [556] * 10 + [
    278, 278, 584, 584, 584, 556, 1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778, 667, 778, 722,
    667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556, 333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500,
    222, 833, 556, 556, 556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584]
W, H, MARGIN = 595, 842, 52
INK, MUTED, LINK = (.1, .13, .19), (.38, .43, .5), (.1, .33, .65)
LEVEL_COLORS = {1: (.04, .55, .3), 2: (.72, .5, 0), 3: (.8, .35, .1), 4: (.75, .15, .16), 0: (.4, .44, .5)}


def encode(value):
    """In den westeuropäischen Zeichensatz der Standardschrift übertragen. Andere Schriftzeichen werden zu „?“."""
    out = b''
    for char in str(value):
        try:
            out += char.encode('cp1252')
        except UnicodeEncodeError:
            out += unicodedata.normalize('NFKD', char).encode('ascii', 'ignore') or b'?'
    return bytes(c if c >= 32 else 32 for c in out)


def width(raw, size, bold=False):
    units = 0
    for c in raw:
        if 32 <= c <= 126:
            units += WIDTHS[c - 32]
        else:
            base = unicodedata.normalize('NFKD', bytes([c]).decode('cp1252', 'replace'))[0]
            units += WIDTHS[ord(base) - 32] if ' ' <= base <= '~' else 1000 if c in (0x85, 0x97, 0x89) else 611
    return units * size / 1000 * (1.07 if bold else 1)


class Document:
    def __init__(self, title, footer, english=False):
        self.english, self.pages = english, []
        self.title, self.footer = self.say(title), self.say(footer)
        self.page()

    def say(self, value):
        return sprache.english(str(value)) if self.english else value

    def page(self):
        self.ops, self.links = [], []
        self.pages.append((self.ops, self.links))
        self.y = H - MARGIN

    def need(self, height):
        if self.y - height < MARGIN + 18:
            self.page()

    def rect(self, x, y, w, h, color):
        self.ops.append('{:.3f} {:.3f} {:.3f} rg {:.1f} {:.1f} {:.1f} {:.1f} re f'.format(*color, x, y, w, h).encode())

    def put(self, x, y, raw, size, bold, color):
        safe = raw.replace(b'\\', b'\\\\').replace(b'(', b'\\(').replace(b')', b'\\)')
        self.ops.append('BT /{} {:.1f} Tf {:.3f} {:.3f} {:.3f} rg {:.1f} {:.1f} Td ('.format('B' if bold else 'R', size, *color, x, y).encode()
                        + safe + b') Tj ET')

    def wrap(self, value, size, bold, space):
        lines, line = [], b''
        for word in encode(value).split():
            while width(word, size, bold) > space:
                used, cut = 0, 0
                while used + width(word[cut:cut + 1], size, bold) <= space:
                    used += width(word[cut:cut + 1], size, bold)
                    cut += 1
                cut = max(cut, 1)
                if line:
                    lines.append(line)
                    line = b''
                lines.append(word[:cut])
                word = word[cut:]
            trial = line + b' ' + word if line else word
            if width(trial, size, bold) > space:
                lines.append(line)
                line = word
            else:
                line = trial
        return lines + [line] if line else lines or [b'']

    def text(self, value, size=10, bold=False, color=INK, indent=0, after=4, url=''):
        lead = size * 1.38
        for line in self.wrap(self.say(value), size, bold, W - 2 * MARGIN - indent):
            self.need(lead)
            self.y -= lead
            self.put(MARGIN + indent, self.y, line, size, bold, color)
            if url:
                self.links.append((MARGIN + indent, self.y - 2, MARGIN + indent + width(line, size, bold), self.y + size, url))
        self.y -= after

    def heading(self, value):
        self.need(110)  # Überschrift nie allein ans Seitenende setzen.
        self.y -= 8
        self.text(value, 13, True, after=3)
        self.rect(MARGIN, self.y, W - 2 * MARGIN, .6, (.8, .83, .87))
        self.y -= 6

    def output(self):
        objects = ['<< /Type /Catalog /Pages 2 0 R /Lang ({}) >>'.format('en-GB' if self.english else 'de-DE').encode(), b'',
                   b'<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>',
                   b'<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>']
        objects.append(b'<< /Title <' + (b'\xfe\xff' + self.title.encode('utf-16-be')).hex().encode() + b'> /Producer (Lagebild) /CreationDate (D:' +
                       datetime.now(timezone.utc).strftime('%Y%m%d%H%M%SZ').encode() + b') >>')
        kids = []
        for number, (ops, links) in enumerate(self.pages, 1):
            self.ops = ops
            self.put(MARGIN, 30, encode(self.footer), 8, False, MUTED)
            mark = encode(self.say('Seite {} von {}'.format(number, len(self.pages))))
            self.put(W - MARGIN - width(mark, 8), 30, mark, 8, False, MUTED)
            notes = []
            for x1, y1, x2, y2, url in links:
                # URI-Ziele sind reines ASCII. Klammern und Rückstriche werden maskiert.
                target = url.encode('ascii', 'ignore').replace(b'\\', b'%5C').replace(b'(', b'%28').replace(b')', b'%29')
                objects.append('<< /Type /Annot /Subtype /Link /Border [0 0 0] /Rect [{:.1f} {:.1f} {:.1f} {:.1f}] /A << /S /URI /URI ('
                               .format(x1, y1, x2, y2).encode() + target + b') >> >>')
                notes.append('{} 0 R'.format(len(objects)))
            stream = b'\n'.join(ops)
            objects.append('<< /Length {} >>\nstream\n'.format(len(stream)).encode() + stream + b'\nendstream')
            objects.append('<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {} {}] /Resources << /Font << /R 3 0 R /B 4 0 R >> >> /Contents {} 0 R /Annots [{}] >>'
                           .format(W, H, len(objects), ' '.join(notes)).encode())
            kids.append('{} 0 R'.format(len(objects)))
        objects[1] = '<< /Type /Pages /Kids [{}] /Count {} >>'.format(' '.join(kids), len(kids)).encode()
        out, offsets = b'%PDF-1.4\n%\xe2\xe3\xcf\xd3\n', []
        for i, body in enumerate(objects, 1):
            offsets.append(len(out))
            out += '{} 0 obj\n'.format(i).encode() + body + b'\nendobj\n'
        start = len(out)
        out += 'xref\n0 {}\n0000000000 65535 f \n'.format(len(objects) + 1).encode()
        out += b''.join('{:010} 00000 n \n'.format(o).encode() for o in offsets)
        return out + 'trailer\n<< /Size {} /Root 1 0 R /Info 5 0 R >>\nstartxref\n{}\n%%EOF\n'.format(len(objects) + 1, start).encode()


def day(value):
    return '.'.join(reversed(value[:10].split('-'))) if value else '–'


def moment(value):
    return day(value) + ', ' + value[11:16] + ' Uhr UTC' if value else 'noch nie'


def number(value, digits=1):
    return '–' if value is None else '{:.{}f}'.format(value, digits).replace('.', ',')


def _updates(doc, rows, full):
    if not rows:
        doc.text('Im Zeitraum gibt es keine Einträge mit erhöhter Priorität.', color=MUTED)
    for i, r in enumerate(rows, 1):
        doc.need(70)
        doc.text('{}. {}'.format(i, r['title']), 10.5, True, after=1)
        doc.text('{} · {}'.format(r['id'], r['why']), 9, color=MUTED, indent=14, after=1)
        if full and r['products']:
            doc.text('Betrifft unter anderem: ' + ', '.join(r['products']) + (' (' + r['versions'] + ')' if r['versions'] else ''), 9, indent=14, after=1)
        if r.get('hosts'):
            doc.text('Tenable: gefunden auf '+('einem eigenen System' if r['hosts'] == 1 else '{} eigenen Systemen'.format(r['hosts'])), 9, indent=14, after=1)
        if full and r['finding']:
            doc.text('Watchlist: ' + r['finding'], 9, indent=14, after=1)
        doc.text('Empfehlung: ' + r['advice'] + ('. ' + r['note'] if full and r['note'] else ''), 9.5, indent=14, after=1)
        doc.text('Quelle: ' + r['url'], 8.5, color=LINK, indent=14, url=r['url'], after=7)


def report(title, organisation, sections, created, english=False):
    """Bericht aus den Abschnitten von berichte.py."""
    doc = Document('Lagebild – '+title, 'Lagebild · nach festen Regeln erstellt · erzeugt '+moment(created), english)
    doc.text('Lagebild'+(' · '+organisation if organisation else ''), 10, True, MUTED, after=0)
    doc.text(title, 19, True, after=2)
    doc.text('Stand '+moment(created), 9.5, color=MUTED, after=8)
    for s in sections:
        doc.heading(s['title'])
        if s['empty']:
            doc.text(s['empty'], color=MUTED)
        for i in s['items']:
            doc.need(32)
            doc.text(i['text'], 10, i['bold'], after=1)
            if i['detail']:
                doc.text(i['detail'], 9, color=MUTED, indent=14, after=1)
            if i['url']:
                doc.text((i['source'] or 'Quelle')+': '+i['url'], 8.5, color=LINK, indent=14, url=i['url'], after=1)
            doc.y -= 4
    return doc.output()


def briefing(data, overview, kind, english=False):
    """„leitung“ ist die Kurzfassung für die Geschäftsführung, „technik“ die Übersicht für die IT-Leitung."""
    full, level = kind == 'technik', data['threat']
    title = 'Lagebild – ' + ('Technische Übersicht für die IT-Leitung' if full else 'Kurzfassung für die Geschäftsführung')
    doc = Document(title, 'Lagebild · automatisch aus öffentlichen Quellen '+('und eigenen Scans ' if overview['scan']['ok'] else '')+'erstellt · erzeugt ' + moment(data['created']), english)
    doc.text('Lagebild', 10, True, MUTED, after=0)
    doc.text(title.split(' – ')[1], 19, True, after=2)
    fetched = sorted(f['ok'] for f in overview['fetches'] if f['ok'])
    doc.text('Zeitraum {} bis {} · Datenabruf {}'.format(day(data['start']), day(data['end']), moment(fetched[-1])), 9.5, color=MUTED, after=8)

    doc.need(60)
    top = doc.y
    doc.y -= 2
    doc.text('Bedrohungsstufe: ' + level['level'] + (' ({} von 100 Punkten)'.format(level['score']) if level['score'] is not None else ''), 14, True, indent=16, after=1)
    doc.text(level['reason'], 9.5, indent=16, after=8)
    doc.rect(MARGIN, doc.y + 4, 5, top - doc.y - 8, LEVEL_COLORS[level['step']])
    own = data.get('own')  # fehlt in Briefings aus älteren Fassungen
    if own:
        doc.need(50)
        top = doc.y
        doc.y -= 2
        doc.text('Eigene Betroffenheit: ' + own['level'], 14, True, indent=16, after=1)
        for part in own['parts']:
            doc.text(part, 9.5, indent=16, after=1)
        doc.y -= 7
        doc.rect(MARGIN, doc.y + 4, 5, top - doc.y - 8, LEVEL_COLORS[(0, 1, 2, 4)[own['step']]])

    metrics = data['metrics']
    doc.heading('Eigene Watchlist')
    if data['watch_entries']:
        for key, name in (('critical', 'Kritische Schwachstellen (CVSS ab 9,0)'), ('kev', 'Bestätigte Ausnutzung (CISA KEV)'),
                          ('updates', 'Verfügbare Sicherheitsupdates'), ('new', 'Neue Meldungen in 24 Stunden')):
            m = metrics[key]
            extra = ' – {} bestätigt, {} möglich'.format(m['confirmed'], m['total'] - m['confirmed']) if m['total'] else ''
            extra += ', bei {} fehlt die Version'.format(m['no_version']) if m['no_version'] else ''
            doc.text('{}: {}{}'.format(name, m['total'], extra), after=2)
        if full:
            for p in data['products']:
                doc.text('{}: {} bestätigt, {} möglich, {} im KEV-Katalog, {} kritisch'.format(
                    p['name'], p['confirmed'], p['possible'], p['kev'], p['critical']), 9, color=MUTED, indent=14, after=1)
    else:
        doc.text('Es sind keine Produkte hinterlegt.' + ('' if overview['scan']['ok'] else ' Die Prioritäten gelten daher allgemein und nicht für die eigene Umgebung.'), color=MUTED)

    scan = overview['scan']
    if scan['ok']:
        doc.heading('Eigene Systeme laut Tenable')
        planned, urgent, now = scan['levels']
        gap = analysis.scan_gap(scan)
        if gap:
            doc.text(gap, after=2)
        else:
            doc.text('Mit bestätigt ausgenutzten Schwachstellen: {}, davon mit Ransomware-Bezug: {}'.format(now, scan['hit_ransom']), after=2)
            doc.text('Weitere mit dringenden Funden: {}, einzuplanen: {}'.format(urgent, planned), after=2)
        if scan['note']:
            doc.text('Unvollständig: ' + scan['note'] + '.', after=2)
        if scan['error']:
            doc.text('Der letzte Abgleich ist gescheitert, neuere Funde fehlen: ' + scan['error'], after=2)
        doc.text('Stand der Abfrage: ' + moment(scan['ok']) + '. Ohne akzeptierte Risiken und Funde ohne CVE.', 9, color=MUTED)
        for s in scan['top'] if full else []:
            worst = s['worst']
            doc.need(50)
            doc.text('{} · {}'.format(s['name'] or s['ip'], analysis.URGENCY[s['level']]), 10, True, after=1)
            doc.text(' · '.join(filter(None, (s['ip'] if s['name'] else '', s['os'], '{} dringende oder schwere Funde'.format(s['total'])))), 9, color=MUTED, indent=14, after=1)
            doc.text('{}: {}{}'.format(worst['cve'], worst['title'], '. Möglich: ' + worst['effect'] + ' (' + worst['how'] + ')' if worst['how'] else ''), 9, indent=14, after=5)

    doc.heading('Wichtige Entwicklungen')
    for p in data['points'] if full else data['points'][:3]:
        doc.text('• ' + p['text'], after=1 if p['url'] and full else 4)
        if p['url'] and full:
            doc.text(p['source'] + ': ' + p['url'], 8.5, color=LINK, indent=10, url=p['url'], after=4)
    doc.heading('Priorisierte Updates' if full else 'Die drei wichtigsten Maßnahmen')
    _updates(doc, data['updates'] if full else data['updates'][:3], full)

    if full:
        doc.heading('Unter Beobachtung')
        if not data['observe']:
            doc.text('Keine besonderen Beobachtungspunkte.', color=MUTED)
        for p in data['observe']:
            doc.text('• ' + p['text'], after=1)
            doc.text(p['source'] + ': ' + p['url'], 8.5, color=LINK, indent=10, url=p['url'], after=4)
        doc.heading('Dokumentierte Zero-Day-Fälle')
        cases = overview['zero_days']
        if not cases:
            doc.text('Im Zeitraum sind keine Fälle dokumentiert.', color=MUTED)
        for c in cases[:12]:
            doc.need(40)
            doc.text('{} · {}'.format(c['id'], c['title']), 9.5, True, after=1)
            doc.text('Veröffentlicht {} · CVSS {} · Update: {}'.format(day(c['pub']), number(c['score']), c['patch']['text'] if c['patch'] else 'nicht dokumentiert'),
                     9, indent=14, after=1)
            doc.text(c['evidence'][0]['text'] + ' – ' + c['evidence'][0]['url'], 8.5, color=LINK, indent=14, url=c['evidence'][0]['url'], after=5)
        if len(cases) > 12:
            doc.text('Weitere {} Fälle stehen in der Anwendung.'.format(len(cases) - 12), 9, color=MUTED)
        doc.heading('Berechnung der Bedrohungsstufe')
        for f in level['factors']:
            doc.text('{} (Gewicht {}): {}'.format(f['name'], f['weight'], '{} Punkte'.format(f['score']) if f['score'] is not None else 'nicht bewertet'), 9.5, True, after=0)
            doc.text(f['value'] + ' · ' + f['rule'], 9, color=MUTED, indent=14, after=4)
        doc.heading('Datenstand je Quelle')
        for s in overview['fetches']:
            doc.text('{}: {}'.format('NVD' if s['source'] == 'modified' else s['source'], moment(s['ok'])) +
                     (' – letzter Versuch fehlgeschlagen: ' + s['error'] if s['error'] else ''), 9, after=1)

    doc.heading('Hinweise zu den Daten')
    limit = (datetime.now(timezone.utc) - timedelta(days=1)).strftime('%Y-%m-%dT%H:%M:%SZ')
    missing = [('NVD' if s['source'] == 'modified' else s['source']) for s in overview['fetches'] if s['error'] or not s['ok'] or s['ok'] < limit]
    if missing:
        doc.text('Älter als 24 Stunden oder zuletzt fehlgeschlagen: ' + ', '.join(map(doc.say, missing)) + '.', 9, True)
    doc.text('CVSS beschreibt die technische Schwere, EPSS die geschätzte Wahrscheinlichkeit einer Ausnutzung in den nächsten 30 Tagen und der '
             'KEV-Katalog bestätigte Ausnutzung. Ransomware-Meldungen stammen überwiegend von den Tätern und sind unbestätigt. „Möglich“ heißt, dass '
             'das Produkt passt, die Version aber fehlt oder nicht vergleichbar ist. Fehlende Einträge belegen keine Sicherheit.', 9, color=MUTED)
    doc.text('Quellen: CISA KEV, NVD, CVE List (CVE ist eine Marke der MITRE Corporation), FIRST.org / Empirical Security (EPSS), BSI / CERT-Bund, '
             'CERT-EU, Microsoft, Cisco, Fortinet, GitHub Advisory Database (CC BY 4.0), Ransomware.live, RansomLook (CC BY 4.0) und die genannten Medien.'
             if full else 'Quellen: CISA, NVD, CVE List, FIRST EPSS, BSI, CERT-EU, Hersteller, GitHub, Ransomware.live, RansomLook, Medien. '
             'Einzelbelege stehen in der technischen Übersicht.', 8.5 if full else 8, color=MUTED)
    return doc.output()
