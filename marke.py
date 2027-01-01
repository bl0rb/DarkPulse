"""Personalisierung des Servers: Name, Begrüßung, Logo und eigene Farben. Regeln und Prüfung, ohne Datenbank und Netz.

Ein Verwalter wählt vier Farben, alle übrigen entstehen daraus. Jede abgeleitete Farbe für Schrift wird so lange zur Textfarbe hin
verschoben, bis sie lesbar ist (WCAG AA: 4,5 zu 1 für Text, 3 zu 1 für Bedienelemente).
"""
import base64
import binascii
import hashlib
import re

NAME, LOGO = 'marke', 'marke_logo'  # Zeilen in den Einstellungen. Das Logo liegt getrennt, weil es groß ist und selten gebraucht wird.
DEFAULTS = dict(name='', text='', farben={}, logo='', art='')
COLOURS = {'seite': 'Hintergrund', 'flaeche': 'Flächen', 'text': 'Text', 'akzent': 'Akzent'}
MOST_LOGO = 300_000
TEXT, PART = 4.5, 3

# Bedeutung und Kategorien, Ausgangswerte wie in Graphite und Paper
DARK = dict(critical='#e88080', serious='#e5a06a', warning='#d6b66c', low='#83a9bd', good='#76b594', info='#82a5d9')
DARK_KINDS = {'t-blue': '#82a5d9', 't-cyan': '#7db4bb', 't-violet': '#a99bd6', 't-pink': '#cf93b3'}
LIGHT = dict(critical='#b3363a', serious='#97500f', warning='#7a5b00', low='#2f6479', good='#2b6d4a', info='#35588a')
LIGHT_KINDS = {'t-blue': '#35588a', 't-cyan': '#1f6872', 't-violet': '#5f4f9b', 't-pink': '#923f6c'}


# --- Farben ---------------------------------------------------------------

def parts(colour):
    return [int(colour[i:i+2], 16) for i in (1, 3, 5)]


def mix(a, b, share):
    """So viel von b in a."""
    return '#'+''.join('%02x' % round(x*(1-share)+y*share) for x, y in zip(parts(a), parts(b)))


def brightness(colour):
    linear = (c/12.92 if c <= .03928 else ((c+.055)/1.055)**2.4 for c in (p/255 for p in parts(colour)))
    return sum(w*c for w, c in zip((.2126, .7152, .0722), linear))


def contrast(a, b):
    one, two = sorted((brightness(a), brightness(b)))
    return (two+.05)/(one+.05)


def readable(colour, ink, grounds, wanted=TEXT, tint=0):
    """Die Farbe, notfalls näher an der Textfarbe. Mit tint zählt auch ihre eigene getönte Fläche, wie bei Kennzeichen."""
    for step in range(21):
        now = mix(colour, ink, step/20)
        if all(contrast(now, g) >= wanted for g in grounds) and (not tint or contrast(now, mix(grounds[0], now, tint)) >= wanted):
            return now
    return ink


def is_light(colours):
    return contrast(colours['seite'], '#000000') > contrast(colours['seite'], '#ffffff')


def palette(colours):
    """Alle Farbwerte eines Designs aus den vier gewählten."""
    page, box, ink, accent, light = colours['seite'], colours['flaeche'], colours['text'], colours['akzent'], is_light(colours)
    side, tint = mix(page, box, .5), .09
    c = dict(page=page, side=side, head=side, box=box, raised=mix(box, ink, .04), inset=mix(box, page, .5), line=mix(box, ink, .13), edge=mix(box, ink, .26), hover=mix(box, ink, .07), active=mix(side, accent, .14), ink=ink)
    quiet = [c[k] for k in ('box', 'page', 'side', 'head', 'raised', 'inset')]
    every = [*quiet, c['hover'], c['active']]
    c.update(muted=readable(mix(ink, box, .3), ink, every, tint=tint), hint=readable(mix(ink, box, .4), ink, quiet))
    on_accent = max(('#000000', '#ffffff'), key=lambda x: contrast(x, accent))
    stronger = mix(accent, '#ffffff' if on_accent == '#000000' else '#000000', .14)
    c.update({'accent': accent, 'accent-hover': readable(stronger, ink, [box, page], PART), 'link': readable(accent, ink, quiet), 'primary': accent, 'primary-hover': stronger, 'primary-ink': on_accent, 'mention': accent, 's1': accent})
    for name, colour in (LIGHT if light else DARK).items():
        c[name] = readable(colour, ink, [box, page, c['active']], tint=tint)
    for name, colour in (LIGHT_KINDS if light else DARK_KINDS).items():
        c[name] = readable(colour, ink, [box, page], tint=tint)
    c.update({'idle': c['muted'], 'axis': readable(mix(ink, box, .5), ink, [box], PART), 'off': readable(mix(ink, box, .5), ink, [box], PART), 'gridline': mix(box, ink, .08), 'track': mix(box, ink, .11),
              'sea': side, 'coast': side, 'dot': page, 'land': mix(box, ink, .18), 'land-on': mix(box, accent, .5), 'land-hover': mix(box, accent, .8), 'kiosk': page, 'tip': ink, 'tip-ink': page, 'tag-base': box,
              'r0': mix(box, accent, .08), 'r1': mix(box, accent, .25), 'r2': mix(box, accent, .45), 'r3': mix(box, accent, .7), 'r4': accent, 'r5': mix(accent, ink, .4)})
    return c


def css(colours):
    if not colours:
        return ''
    light = is_light(colours)
    return ':root[data-theme=eigen]{{color-scheme:{};{};--tint:9%;--pick:14%;--veil:{};--shadow:0 .571rem 1.714rem -.714rem {}}}\n'.format(
        'light' if light else 'dark', ';'.join('--{}:{}'.format(k, v) for k, v in palette(colours).items()), '#20262e66' if light else '#0a0c0ecc', '#20262e4d' if light else '#000a')


# --- App-Icon --------------------------------------------------------------

# Fläche, Rand, Buchstabe und Puls. Die Form steht in icons/darkpulse.svg, dort in den Farben von Graphite.
ICON = dict(graphite=('#1b1f23', '#343a41', '#82a5d9', '#e4e7eb'), slate=('#171e28', '#33415a', '#779bcc', '#eef3fa'), sage=('#1b2220', '#35423d', '#8fb5a3', '#f0f6f3'), carbon=('#191919', '#383838', '#98a3b1', '#ffffff'),
            paper=('#ffffff', '#cdd4dc', '#5279a8', '#20262e'), strix=('#17111b', '#3a2c3a', '#f5822f', '#fff3e6'), flux=('#0e1a1e', '#1f3a3c', '#1fc79b', '#edfff8'), eclipse=('#10102a', '#2b2b55', '#f0735a', '#fffbea'),
            signal=('#0d1b2a', '#1d3a48', '#1fbf9b', '#eafff8'), prism=('#151230', '#332d5e', '#9470ff', '#f3eeff'), klassisch=('#111b29', '#283548', '#2fbfa5', '#edf4ff'))


def icon(shape, design, colours=None):
    """Das Icon in den Farben eines Designs. Unbekannte Namen bekommen Graphite."""
    wanted = ICON.get(design, ICON['graphite'])
    if design == 'eigen' and colours:
        c = palette(colours)
        wanted = (c['box'], c['edge'], c['accent'], c['ink'])
    swap = dict(zip(ICON['graphite'], wanted))
    return re.sub('|'.join(swap), lambda m: swap[m[0]], shape)


# --- Prüfen ---------------------------------------------------------------

def line(value, most, what):
    value = ' '.join(value.split()) if isinstance(value, str) else None
    if value is None or len(value) > most or not value.isprintable():
        raise ValueError('{} darf höchstens {} Zeichen haben'.format(what, most))
    return value


def check_colours(value):
    if not value:
        return {}
    if not isinstance(value, dict) or set(value) != set(COLOURS) or not all(isinstance(v, str) and re.fullmatch('#[0-9a-fA-F]{6}', v) for v in value.values()):
        raise ValueError('Eine Farbe ist ungültig')
    colours = {k: value[k].lower() for k in COLOURS}
    c = palette(colours)
    if min(contrast(c['ink'], c[g]) for g in ('page', 'box', 'side', 'raised', 'inset', 'hover', 'active')) < TEXT:
        raise ValueError('Der Text ist auf Hintergrund oder Flächen schlecht zu lesen. Bitte stärker unterscheiden')
    if min(contrast(c['accent'], c[g]) for g in ('page', 'box')) < PART:
        raise ValueError('Die Akzentfarbe hebt sich zu wenig von Hintergrund oder Flächen ab')
    return colours


def check_logo(value):
    """Art und Inhalt des Bildes. Maßgeblich ist der Inhalt, nicht der Name der Datei."""
    try:
        data = base64.b64decode(value, validate=True) if isinstance(value, str) else b''
    except (binascii.Error, ValueError):
        data = b''
    if not data:
        raise ValueError('Das Logo ließ sich nicht lesen')
    if len(data) > MOST_LOGO:
        raise ValueError('Das Logo darf höchstens {} KB groß sein'.format(MOST_LOGO//1000))
    if data.startswith(b'\x89PNG\r\n\x1a\n'):
        return 'image/png', data
    if data.startswith(b'\xff\xd8\xff'):
        return 'image/jpeg', data
    if data[:4] == b'RIFF' and data[8:12] == b'WEBP':
        return 'image/webp', data
    try:
        start = data.decode('utf-8-sig')
    except UnicodeDecodeError:
        start = ''
    if re.match(r'\s*(?:<\?xml[^>]*>\s*)?(?:<!--.*?-->\s*|<!DOCTYPE[^>\[]*>\s*)*<svg[\s>]', start, re.S):
        return 'image/svg+xml', data
    raise ValueError('Als Logo gehen PNG, JPEG, WebP und SVG')


def update(old, data):
    """Neue Einstellungen und, falls geändert, das Logo als (Art, Inhalt). Ohne „logo“ bleibt das gespeicherte, leer entfernt es."""
    if set(data)-{'name', 'text', 'farben', 'logo'}:
        raise ValueError('Ungültige Anfrage')
    new = dict(old, name=line(data.get('name', ''), 40, 'Der Name'), text=line(data.get('text', ''), 200, 'Der Text'), farben=check_colours(data.get('farben')))
    if 'logo' not in data:
        return new, None
    if not data['logo']:
        return dict(new, logo='', art=''), ('', b'')
    kind, content = check_logo(data['logo'])
    return dict(new, logo=hashlib.sha256(content).hexdigest()[:12], art=kind), (kind, content)


def shown(settings):
    """Was die Seite wissen muss. Alles davon steht ohnehin auf der Anmeldeseite."""
    colours = settings['farben']
    c = palette(colours) if colours else {}
    return dict(name=settings['name'], text=settings['text'], farben=colours, muster=[c[k] for k in ('page', 'side', 'box', 'line', 'accent', 'muted')] if c else [], hell=bool(colours) and is_light(colours), logo='/marke/logo?v='+settings['logo'] if settings['logo'] else '')
