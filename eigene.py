"""Regeln für die eigene Lieferantenliste: Eingaben prüfen, Tabellen lesen und schreiben, Vorfälle zuordnen. Ohne Datenbank und Netz."""
import csv
import datetime as dt
import io
import re

import analysis
import ketten

MOST = 1000  # Lieferanten in der Liste
# Freie Angaben: Feld -> (Spaltenname, größte Länge)
TEXTS = {'number': ('Lieferantennummer', 40), 'parent': ('Konzern', 120), 'service': ('Leistung', 200), 'products': ('Produkte', 400), 'contact': ('Zuständig bei uns', 80), 'instead': ('Ersatz', 120)}
# Angaben zur Auswahl: Feld -> (Spaltenname, {gespeicherter Wert: Wort}). Leer heißt immer „weiß ich nicht“.
CHOICES = {'weight': ('Wichtigkeit', {'hoch': 'hoch', 'mittel': 'mittel', 'gering': 'gering'}),
           'access': ('Fernzugang', {'keiner': 'nein', 'anfrage': 'auf Anfrage', 'dauernd': 'dauernd'}),
           'data': ('Vertrauliche Daten', {'ja': 'ja', 'nein': 'nein'})}
FIELDS = ('domain', *TEXTS, *CHOICES, 'until')
COLUMNS = ['Lieferant', 'Webseite', *(TEXTS[f][0] for f in TEXTS), *(CHOICES[f][0] for f in CHOICES), 'Vertrag bis']
KEYS = ['name', 'domain', *TEXTS, *CHOICES, 'until']
# So heißen die Spalten in anderen Listen. Verglichen wird ohne Groß- und Kleinschreibung, Umlaute und Satzzeichen.
ALSO = {'name': 'name 1|name1|name des lieferanten|firmenbezeichnung|lieferant|lieferantenname|firma|firmenname|name|unternehmen|kreditor|kreditorname|dienstleister|anbieter|hersteller|vendor|supplier|company',
        'domain': 'webseite|website|web|domain|internet|homepage|url|internetadresse', 'number': 'lieferantennummer|lieferantennr|lieferanten nr|kreditorennummer|kreditorennr|kreditor nr|supplier id|vendor id',
        'parent': 'konzern|konzernzugehorigkeit|muttergesellschaft|mutter|gehort zu|gruppe|parent', 'service': 'leistung|leistungen|dienstleistung|dienstleistungen|beschreibung|was liefert sie|service|services',
        'products': 'produkte|produkt|software|systeme|products|product', 'contact': 'zustandig bei uns|zustandig|verantwortlich|ansprechpartner|ansprechpartner intern|interner ansprechpartner|owner',
        'instead': 'ersatz|alternative|alternativen|alternativer anbieter|alternative anbieter', 'weight': 'wichtigkeit|kritikalitat|einstufung|prioritat|criticality|relevanz',
        'access': 'fernzugang|fernwartung|fernzugriff|remote access|remotezugang', 'data': 'vertrauliche daten|sensible daten|personenbezogene daten|zugriff auf daten|sensitive data',
        'until': 'vertrag bis|vertragsende|laufzeit bis|vertragslaufzeit|ende|contract end'}
WORDS = {'weight': {'hoch': 'hoch|sehr hoch|kritisch|high|critical|a', 'mittel': 'mittel|normal|medium|b', 'gering': 'gering|niedrig|unkritisch|low|c'},
         'access': {'keiner': 'nein|keiner|kein|no|none', 'anfrage': 'auf anfrage|nur auf anfrage|anfrage|bei bedarf|on request', 'dauernd': 'dauernd|ja|standig|permanent|yes'},
         'data': {'ja': 'ja|yes|x', 'nein': 'nein|no'}}


def text(value, limit, name):
    value = ' '.join(str(value or '').split())
    if len(value) > limit:
        raise ValueError('„{}“ ist zu lang, möglich sind {} Zeichen'.format(name, limit))
    if re.search(r'[\x00-\x1f\x7f]', value):
        raise ValueError('„{}“ enthält unerlaubte Zeichen'.format(name))
    return value


def domain(value):
    """Nur der Name der Webseite, etwa „muster.de“. Nachgeschlagen wird nichts, sonst verriete die Abfrage die eigene Lieferantenliste."""
    value = re.split(r'[/?#]', re.sub(r'^[a-z][a-z0-9+.-]*://', '', str(value or '').strip().lower()))[0].rsplit('@', 1)[-1].split(':')[0].rstrip('.')
    value = value[4:] if value.startswith('www.') else value
    if not value:
        return ''
    try:
        name = value.encode('idna').decode()
    except UnicodeError:
        name = ''
    if len(name) > 253 or not re.fullmatch(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})', name):
        raise ValueError('Die Webseite ist nicht lesbar. Gemeint ist etwas wie „muster.de“')
    return name


def until(value):
    value = str(value or '').strip()
    if not value or value.casefold() in ('unbefristet', 'unbegrenzt', 'offen'):
        return 'unbefristet' if value else ''
    for form in ('%d.%m.%Y', '%Y-%m-%d', '%d.%m.%y'):
        try:
            return dt.datetime.strptime(value, form).date().isoformat()
        except ValueError:
            pass
    raise ValueError('Das Vertragsende ist nicht lesbar. Möglich sind „31.12.2027“ oder „unbefristet“')


def check(data):
    """Geprüfte Angaben als (Name, Felder). Fehlende Felder sind leer, unbekannte werden abgelehnt."""
    if not isinstance(data, dict) or any(not isinstance(v, str) for v in data.values()) or set(data) - {'name', *FIELDS}:
        raise ValueError('Ungültige Eingabe')
    name = text(data.get('name'), 120, 'Lieferant')
    if not ketten.plain(name):
        raise ValueError('Bitte einen Namen angeben')
    fields = {f: text(data.get(f), limit, title) for f, (title, limit) in TEXTS.items()}
    for f, (title, words) in CHOICES.items():
        fields[f] = data.get(f, '')
        if fields[f] and fields[f] not in words:
            raise ValueError('„{}“ hat einen unbekannten Wert'.format(title))
    return name, dict(fields, domain=domain(data.get('domain')), until=until(data.get('until')))


def dependency(fields):
    """Wie abhängig sind wir von diesem Lieferanten? (Punkte bis 100, Gründe, Lücken). Unbekanntes zählt mit der Hälfte, nie mit null."""
    parts, gaps = [], []

    def add(field, points, text, missing):
        if field:
            parts.append((points, text))
        else:
            gaps.append(missing)

    weight = {'hoch': (40, 'Wichtigkeit hoch'), 'mittel': (24, 'Wichtigkeit mittel'), 'gering': (10, 'Wichtigkeit gering')}.get(fields['weight'], (30, ''))
    access = {'dauernd': (20, 'Dauernder Fernzugang'), 'anfrage': (10, 'Fernzugang auf Anfrage'), 'keiner': (0, '')}.get(fields['access'], (10, ''))
    secret = {'ja': (20, 'Zugriff auf vertrauliche Daten'), 'nein': (0, '')}.get(fields['data'], (10, ''))
    add(fields['weight'], *weight, 'Wichtigkeit nicht angegeben')
    add(fields['access'], *access, 'Fernzugang nicht angegeben')
    add(fields['data'], *secret, 'Umgang mit vertraulichen Daten nicht angegeben')
    if not blank('instead', fields['instead']):
        parts.append((0, ''))
        spare = 0
    else:
        spare = 20
        parts.append((20, 'Kein Ersatz hinterlegt'))
    return weight[0]+access[0]+secret[0]+spare, [text for _, text in sorted(parts, key=lambda p: -p[0]) if text], gaps


# --- Tabellen -------------------------------------------------------------

RISKY = re.compile(r"'*[=+\-@\t\r＝＋－＠]")


def safe(value):
    """Excel führt Zellen aus, die mit = oder + beginnen. Ein Hochkomma davor macht sie zu Text."""
    return "'" + value if RISKY.match(value) else value


def back(value):
    return value[1:] if value.startswith("'") and RISKY.match(value[1:]) else value


def shown(field, value):
    if field in CHOICES:
        return CHOICES[field][1].get(value, '')
    return '.'.join(reversed(value.split('-'))) if field == 'until' and '-' in value else value


def export(rows):
    """Die Liste als CSV-Datei, wie deutsches Excel sie erwartet. rows sind Angaben mit name."""
    out = io.StringIO()
    table = csv.writer(out, delimiter=';', quoting=csv.QUOTE_ALL, lineterminator='\r\n')
    table.writerow(COLUMNS)
    table.writerows([safe(shown(k, r.get(k, ''))) for k in KEYS] for r in rows)
    return ('\ufeff' + out.getvalue()).encode()


def sheet(head, rows):
    """Beliebige Tabelle als CSV-Datei für Excel."""
    out = io.StringIO()
    writer = csv.writer(out, delimiter=';', quoting=csv.QUOTE_ALL, lineterminator='\r\n')
    writer.writerow(head)
    writer.writerows([safe('' if v is None else str(v)) for v in r] for r in rows)
    return ('\ufeff' + out.getvalue()).encode()


def table(raw):
    """Aus Excel eingefügter Text oder der Inhalt einer CSV-Datei als Zeilen."""
    if not isinstance(raw, str) or not raw.strip('\ufeff \r\n\t'):
        raise ValueError('Es ist nichts eingefügt')
    if raw.startswith('PK\x03\x04') or '\0' in raw:
        raise ValueError('Das ist keine Texttabelle. Bitte die Zellen in Excel markieren, kopieren und hier einfügen')
    raw = raw.lstrip('\ufeff')
    hint = re.match(r'sep=(.)\r?\n', raw)
    raw = raw[hint.end():] if hint else raw
    # Eine Titelzeile über der Tabelle enthält noch keine Trennzeichen.
    lines = [line for line in raw.split('\n', 20)[:20] if line.strip()][:10]
    first = next((line for line in lines if ';' in line or '\t' in line), lines[0])
    mark = hint[1] if hint else max('\t;,', key=first.count)
    # Eine reine Namensliste ohne Spalten: Ein Komma im Firmennamen trennt dann nichts.
    if not hint and mark == ',' and not any(column(c) for c in first.split(',')):
        mark = '\t'
    # Excel kopiert „"Muster" GmbH“ unverändert. Dann gehören die Anführungszeichen zum Text, sofern keine Zelle offen bleibt.
    plain = mark == '\t' and not any(c.startswith('"') and c.count('"') % 2 for line in raw.splitlines() for c in line.split('\t'))
    for quoting in (csv.QUOTE_MINIMAL, csv.QUOTE_NONE)[:1+plain]:
        rows = []
        try:
            for row in csv.reader(io.StringIO(raw, newline=''), delimiter=mark, strict=True, quoting=quoting):
                if len(row) > 60 or any(len(c) > 2000 for c in row):
                    raise ValueError('Die Tabelle hat zu viele Spalten oder zu lange Zellen')
                if any(c.strip() for c in row):
                    rows.append([back(c.strip()) for c in row])
                if len(rows) > MOST + 1:
                    raise ValueError('Die Tabelle hat mehr als {} Zeilen'.format(MOST))
            return rows
        except csv.Error:
            pass
    raise ValueError('Die Tabelle ist nicht lesbar. Oft fehlt ein schließendes Anführungszeichen')


def column(title):
    """Feld zu einer Spaltenüberschrift, None wenn sie unbekannt ist."""
    title = analysis.norm(title)
    return next((field for field, names in ALSO.items() if title and title in names.split('|')), None)


def word(field, value):
    if field not in WORDS or not value:
        return value
    found = next((key for key, names in WORDS[field].items() if analysis.norm(value) in names.split('|')), None)
    if not found:
        raise ValueError('„{}“ unter „{}“ ist unbekannt. Möglich sind {}'.format(value[:40], CHOICES[field][0], ', '.join(CHOICES[field][1].values())))
    return found


def blank(field, value):
    """In gepflegten Listen steht für „weiß ich nicht“ oft ein Strich oder „k. A.“, für „gibt es nicht“ ein „keiner“. Beim Fernzugang ist das dagegen eine Angabe."""
    return not re.search(r'\w', value) or analysis.norm(value) in ('n a', 'na', 'k a', 'keine angabe', 'unbekannt') or field in ('domain', 'instead', 'parent') and analysis.norm(value) in ('keine', 'keiner', 'kein', 'keinen', 'nein', 'none', 'nicht vorhanden')


def compare(raw, known):
    """Vorschau vor dem Übernehmen. known sind die vorhandenen Lieferanten mit id, name und Feldern.

    Jede Zeile ist neu, geaendert, gleich, aehnlich oder fehler. Leere Zellen löschen nichts, und wer in der Tabelle fehlt, bleibt erhalten.
    """
    rows = table(raw)
    # Über der Überschrift steht oft noch ein Titel der Liste, erkennbar an einer einzigen gefüllten Zelle.
    top = next((i for i, row in enumerate(rows[:10]) if sum(map(bool, row)) > 1 or column(max(row, key=len)) == 'name'), 0)
    head = [column(c) for c in rows[top]]
    if 'name' not in head:
        spare = next((i for i, c in enumerate(rows[top]) if analysis.norm(c) in ('bezeichnung', 'geschaftspartner')), None)
        if spare is not None:
            head[spare] = 'name'
    if 'name' in head:
        titles, body = rows[top], rows[top+1:]
    elif any(head):
        raise ValueError('Eine Spalte „Lieferant“ oder „Firma“ fehlt')
    elif any(sum(map(bool, row)) > 1 for row in rows):
        raise ValueError('Die Überschriften fehlen. Eine Spalte muss „Lieferant“ oder „Firma“ heißen')
    else:
        rows = [[''.join(row)] for row in rows]
        head, titles, body, top = ['name'], ['Lieferant'], rows, -1  # nur Namen, ohne Überschrift
    # SAP nennt die Nummer „Kreditor“ und den Namen „Name 1“.
    names = [i for i, f in enumerate(head) if f == 'name']
    while len(names) > 1 and body and all(re.fullmatch(r'[A-Za-z]{0,3}[\d ./-]+', row[names[0]] or '0') for row in body if len(row) > names[0]):
        head[names.pop(0)] = None if 'number' in head else 'number'
    used, unknown = {}, [t for t, f in zip(titles, head) if t and not f]
    for place, field in enumerate(head):
        if field and field not in used:
            used[field] = place
        elif field:
            unknown.append(titles[place])
    numbers = {k['number']: k for k in known if k.get('number')}
    # Excel streicht führende Nullen.
    short = lambda n: n.lstrip('0') if n.isdigit() else n
    shorts = {}
    for k in numbers.values():
        shorts.setdefault(short(k['number']), []).append(k)
    met = {}
    plains, bares, seen, result = {ketten.plain(k['name']): k for k in known}, {}, {}, []
    for k in known:
        bares.setdefault(ketten.bare(k['name']), k)
    for place, cells in enumerate(body, top+2):
        values = {f: cells[i] if i < len(cells) and (f == 'name' or not blank(f, cells[i])) else '' for f, i in used.items()}
        line = dict(row=place, name=values.get('name', '')[:120], state='fehler', note='')
        result.append(line)
        try:
            if values.get('name') and re.fullmatch(r'[\d\s]+', values['name']):
                raise ValueError('Der Name besteht nur aus Ziffern')
            name, fields = check({f: word(f, v) for f, v in values.items()})
            plain = ketten.plain(name)
            if plain in seen or fields['number'] and fields['number'] in seen:
                raise ValueError('Steht schon in Zeile {}'.format(seen.get(plain) or seen[fields['number']]))
            seen[plain] = place
            if fields['number']:
                seen[fields['number']] = place
            old = numbers.get(fields['number']) if fields['number'] else None
            if not old and fields['number'] and len(shorts.get(short(fields['number']), ())) == 1:
                old = shorts[short(fields['number'])][0]
                fields['number'] = old['number']
            same = plains.get(plain)
            if old and same and old is not same:
                raise ValueError('Name und Lieferantennummer gehören zu zwei verschiedenen Einträgen')
            if same and fields['number'] and same.get('number') and same['number'] != fields['number']:
                raise ValueError('Diesen Namen gibt es schon mit einer anderen Lieferantennummer')
            old = old or same
            if old and met.setdefault(old['id'], place) != place:
                raise ValueError('Gehört zum selben Eintrag wie Zeile {}'.format(met[old['id']]))
        except ValueError as exc:
            line['note'] = str(exc)
            continue
        given = {f: v for f, v in fields.items() if v}
        line.update(name=name, fields=given)
        if old:
            changed = [f for f, v in given.items() if old.get(f) != v] + (['name'] if old['name'] != name else [])
            line.update(id=old['id'], state='geaendert' if changed else 'gleich', changed=changed)
            if 'name' in changed:
                # Gleiche Nummer, andere Firma: Zuordnung und Meldungen gingen auf sie über. Das muss jemand bestätigen.
                line.update(note='Heißt bisher „{}“'.format(old['name']), **({} if ketten.bare(old['name']) == ketten.bare(name) else dict(state='aehnlich')))
        elif ketten.bare(name) in bares:
            line.update(state='aehnlich', note='Vielleicht schon vorhanden: ' + bares[ketten.bare(name)]['name'])
        else:
            line['state'] = 'neu'
    if not result:
        raise ValueError('Unter der Überschrift stehen keine Zeilen')
    if len(known) + sum(r['state'] in ('neu', 'aehnlich') and 'id' not in r for r in result) > MOST:
        raise ValueError('Die Liste ist auf {} Lieferanten begrenzt'.format(MOST))
    return dict(rows=result, columns=[COLUMNS[KEYS.index(f)] for f in used], unknown=unknown, missing=len({k['id'] for k in known} - {r.get('id') for r in result}))


# --- Vorfälle -------------------------------------------------------------

SPAN = 21  # Tage, in denen Meldungen zum selben Vorfall gehören. So bündelt auch das Ransomware-Radar.


def comparable(name):
    """Name für den Vergleich mit Meldungen, '' wenn er zu kurz oder ein Allerweltswort ist."""
    bare = ketten.bare(name)
    return bare if len(bare) >= 5 and bare not in ketten.GENERIC and bare not in analysis.COMMON else ''


LEGAL = re.compile(r' (?:g?gmbh|mbh|ag|kg|kgaa|ohg|ug|se|ltd|limited|llc|inc|plc|s p a|spa|s r l|srl|b v|bv|n v|nv|oyj?|ab|aps|a s|s ?a|s a s|sas|sarl|sp z o o|s r o|d o o)$')


def brief(name):
    """Name für Schlagzeilen, wenn comparable() keinen liefert und die Firma zugeordnet ist: kurz wie „Hays“, bei einem Allerweltswort nur mit Rechtsform wie „Software AG“."""
    bare, full = ketten.bare(name), ketten.cut(ketten.LAND, ketten.plain(name))
    if re.fullmatch(r'(?=.*[a-z])\w{3,4}', bare) and not any(bare in words for words in (ketten.GENERIC, ketten.EVERYDAY, ketten.SHORT_WORDS, analysis.COMMON)):
        return bare
    return full if full != bare and LEGAL.search(full) else ''


def vague(name):
    """Auch mit Zuordnung in Schlagzeilen nicht verlässlich zu erkennen. Die Rechtsform schreiben sie selten aus."""
    return not comparable(name) and not re.fullmatch(r'\w+', brief(name))


def briefly(title, name):
    """Nennt die Schlagzeile einen Namen aus brief() als Betroffenen? Klein oder mit Bindestrich geschrieben ist er meist nur ein Wort: „SIP-Angriff“."""
    alone = {analysis.norm(w) for t in ketten.spellings(title) for w in re.findall(r'(?<![\w-])\w+(?![\w-])', t) if w != w.lower()}
    return (' ' in name or name in alone) and ketten.victim(title, name)


def same(a, b):
    """Meinen zwei Namen dieselbe Firma? Rechtsform, Umlaute und Leerzeichen zählen nicht."""
    a, b = ({f.replace(' ', '') for f in ketten.forms(n)} for n in (a, b))
    return bool(a & b)


def days(a, b):
    return (dt.date.fromisoformat(a[:10]) - dt.date.fromisoformat(b[:10])).days


def place(cases, item):
    """Zu welchem Fall gehört ein neuer Beleg? None eröffnet einen neuen.

    Ein geklärter Fall nimmt nur Belege auf, die vor dem Klären lagen. Sonst verschwände ein zweiter Angriff unbemerkt.
    Der Abstand zählt ab dem ersten Tag, sonst verlängerte jeder neue Artikel den Fall ohne Ende.
    """
    for case in sorted(cases, key=lambda c: abs(days(item['day'], c['first']))):
        if abs(days(item['day'], case['first'])) > SPAN:
            continue
        if case['state'] == 'geklaert' and item['day'][:10] > case['settled'][:10]:
            continue
        # „Falsche Firma“ gilt nur für Belege, die nicht stärker sind als das Abgelehnte. Ein sicherer Name oder ein Bericht statt einer Behauptung eröffnet einen neuen Fall.
        if case['state'] == 'falsch' and (item['sure'] > case['sure'] or item['level'] > case['level']):
            continue
        return case
    return None


LEVELS = {1: 'behauptet', 2: 'berichtet', 3: 'bestaetigt'}
