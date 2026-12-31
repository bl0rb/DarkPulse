"""Lieferbeziehungen aus öffentlichen IT-Vergaben: Namen vereinheitlichen und Bekanntmachungen des EU-Portals TED lesen. Ohne Datenbank und Netz."""
import json
import re
import unicodedata
from functools import lru_cache

import analysis

TED = 'https://api.ted.europa.eu/v3/notices/search'
NOTICE = 'https://ted.europa.eu/de/notice/-/detail/'
# Software, IT-Dienste, Rechner und Patientenüberwachung. Alle Branchen in Deutschland, Österreich und der Schweiz, im übrigen Europa nur das
# Gesundheitswesen: Alles zusammen wären über 200.000 Vergaben und damit zu viel für den Container.
QUERY = 'form-type = result AND winner-name = * AND classification-cpv IN (48* 72* 302* 33195*) AND (main-activity = health OR buyer-country IN (DEU AUT CHE))'
FIELDS = ['publication-number', 'publication-date', 'buyer-name', 'buyer-country', 'winner-name', 'contract-conclusion-date', 'title-proc', 'classification-cpv', 'organisation-name-subcontractor', 'main-activity',
          'notice-identifier', 'notice-version', 'change-notice-version-identifier']
PAGE = 250  # Ohne „SORT BY“: Zusammen mit dem seitenweisen Abruf verschluckt die Schnittstelle sonst Einträge.
# Branche des Auftraggebers: Bezeichnung, Schlüssel der Schnittstelle, Namen im Jahresarchiv.
SECTORS = [('Gesundheitswesen', 'health', 'health'), ('Öffentliche Verwaltung', 'gen-pub', 'general public'), ('Bildung', 'education', 'education'), ('Öffentliche Sicherheit', 'pub-os', 'public order'),
           ('Verteidigung', 'defence', 'defence'), ('Sozialwesen', 'soc-pro', 'social protection'), ('Wirtschaft und Finanzen', 'econ-aff', 'economical'), ('Energie und Wasser', 'electricity|gas-heat|gas-oil|solid-fuel|water', 'electricity|production, transport|water|exploration'),
           ('Verkehr und Post', 'rail|urttr|airport|port|post', 'railway|urban railway|airport|port-related|postal'), ('Umwelt', 'env-pro', 'environment'), ('Wohnen und Kommunales', 'hc-am', 'housing'), ('Kultur und Religion', 'rcr', 'recreation')]
OTHER = 'Sonstige'


def sector(values):
    """Branche aus einer oder mehreren Angaben, das Gesundheitswesen geht vor."""
    values = [str(v).lower() for v in values]
    return next((name for name, code, old in SECTORS if any(re.fullmatch(code, v) or re.match(old, v) for v in values)), OTHER)


# Der erste passende Bereich gilt. Genannt wird nur, was die Bekanntmachung selbst als Warengruppe angibt.
KINDS = [('Medizinische Software', r'4818|48814|33195'), ('Sicherheitssoftware', r'4873'), ('Software', r'48'), ('Rechenzentrum und Betrieb', r'723|725'),
         ('Netzwerk', r'727|324'), ('Wartung und Support', r'7225|7226|501|503'), ('Hardware', r'302'), ('IT-Dienste', r'72')]
RIGHTS = re.compile(r'\s(?:ges m b h|gesellschaft m b h|gesellschaft mbh|gesmbh|g?gmbh|gemeinnutzige|mbh|ohg|e v|ev|eg|kgaa|ag|kg|co|se|inc|ltd|limited|llc|b v|n v|s a s|s a|s p a|s r l|s l u|s l|sp z o o|spolka .*|z o o|sp k|'
                    r's r o|a s|d o o|d d|a b|ab|oy|oyj|aps|sarl|sas|sa|spa|srl|sl|slu|lda|unipessoal|uab|und|and|u|i l|corporation|corp|company|gruppe|group|holding|'
                    r'gesellschaft mit beschrankter haftung|aktiengesellschaft|cokg|co k|k g|ug|haftungsbeschrankt|e k|gbr|sp ?z ?o ?o|sp o o|sp j|sp komandytowa|s k|z ograniczona odpowiedzialnoscia|nv|bv|bvba|sprl|as|aktiebolag|'
                    r'publ|spol|plc|s a u|sau|sasu|eurl|sociedad (?:limitada|anonima|unipersonal)|korlatolt felelossegu tarsasag|kft|zrt|ou|eood|ood|ead|hovedenhet)$')
LAND = re.compile(r'\s(?:deutschland|germany|osterreich|austria|schweiz|switzerland|market dach|dach|central europe|uk|ireland|poland|sweden|spain|iberia|iberica|norge|norway|denmark|belgium|netherlands|suisse|swiss|slovakia|polska|espana|france|italia|nederland|portugal|romania|ceska republika|hrvatska|danmark|sverige|suomi|finland)$')
# Konzerne mit vielen Gesellschaften. Steht der Anfang am Beginn des Namens, gilt die gemeinsame Bezeichnung.
FAMILIES = [('Dedalus', 'dedalus'), ('Bechtle', 'bechtle'), ('CANCOM', 'cancom'), ('Computacenter', 'computacenter'), ('SVA', 'sva system vertrieb|sva systemvertrieb|sva system vertriebalexander|sva vertrieb|sva gmbh'), ('Philips', 'philips|koninklijke philips'),
            ('Siemens Healthineers', 'siemens healthineers|siemens healthcare'), ('Siemens', 'siemens'), ('SAP', 'sap'), ('Deutsche Telekom', 'deutsche telekom|telekom deutschland|t systems'),
            ('CompuGroup Medical', 'cgm|compugroup|compu group'), ('NEXUS', 'nexus'), ('Dräger', 'drager|draeger|dragerwerk'), ('Dell', 'dell'), ('IBM', 'ibm|international business machines'), ('Kyndryl', 'kyndryl'),
            ('Oracle Health (Cerner)', 'cerner|oracle health'), ('Oracle', 'oracle'), ('Atos / Eviden', 'atos|eviden|unify'), ('ACP', 'acp(?! electromedicina)'), ('Microsoft', 'microsoft'), ('Cisco', 'cisco'), ('Fujitsu', 'fujitsu|fsas'),
            ('HPE / HP', 'hewlett packard|hpe|hp'), ('Agfa HealthCare', 'agfa'), ('GE HealthCare', 'ge healthcare|ge medical|general electric healthcare'), ('Meierhofer', 'meierhofer'), ('x-tention', 'x tention|xtention'),
            ('adesso', 'adesso'), ('Accenture', 'accenture'), ('Capgemini', 'capgemini'), ('KPMG', 'kpmg'), ('PwC', 'pwc|pricewaterhousecoopers'), ('EY', 'ey|ernst young'), ('Deloitte', 'deloitte'), ('Materna', 'materna'),
            ('Axians', 'axians'), ('Vodafone', 'vodafone'), ('Telefónica', 'telefonica|o2 telefonica'), ('Asseco', 'asseco'), ('Comarch', 'comarch'), ('SoftwareOne', 'softwareone|software one|comparex'), ('Crayon', 'crayon'),
            ('Samedi', 'samedi'), ('Doctolib', 'doctolib'), ('DMI', 'dmi(?! ltd)'), ('Ricoh', 'ricoh'), ('Canon', 'canon'), ('Lenovo', 'lenovo'), ('Epic', 'epic systems'), ('InterSystems', 'intersystems'), ('Elekta', 'elekta'),
            ('Varian', 'varian'), ('Brainlab', 'brainlab'), ('B. Braun', 'b braun'), ('Fresenius', 'fresenius'), ('Tietoevry', 'tietoevry|tieto'), ('CGI', 'cgi'), ('Sopra Steria', 'sopra'), ('Indra', 'indra|minsait'),
            ('NTT DATA', 'ntt data|everis|ntt germany'), ('DXC', 'dxc'), ('Arvato', 'arvato'), ('Bitmarck', 'bitmarck'), ('RISE', 'research industrial systems'), ('SPIE', 'spie'), ('TD SYNNEX', 'td synnex|tech data'),
            ('msg', 'msg systems|msg services'), ('Magentus', 'magentus'), ('Mesalvo', 'mesalvo'), ('Solventum / 3M', 'solventum|3m'), ('Visus', 'visus'), ('Sectra', 'sectra'), ('ID Berlin', 'id information und dokumentation'),
            ('Thales', 'thales'), ('Orange', 'orange(?! controls)'), ('NetApp', 'netapp'), ('Stryker', 'stryker'), ('Abbott', 'abbott'), ('Roche', 'roche'), ('Medtronic', 'medtronic'), ('Baxter', 'baxter'), ('Becton Dickinson', 'becton|bd')]
# So nennen Quellen diese Konzerne sonst noch. Verglichen wird immer der ganze Name.
ALSO = {'HPE / HP': ['hewlett packard enterprise', 'hewlett packard enterprise hpe', 'hewlett packard', 'hp inc', 'hp'], 'Philips': ['philips healthcare', 'royal philips'], 'B. Braun': ['b braun melsungen'],
        'Fresenius': ['fresenius medical care', 'fresenius kabi', 'fresenius helios'], 'Dedalus': ['dedalus healthcare', 'dedalus group'], 'SVA': ['sva', 'sva system vertrieb alexander'], 'RISE': ['rise'],
        'Deutsche Telekom': ['t systems international', 'telekom'], 'Dell': ['dell technologies', 'dell emc'], 'Atos / Eviden': ['atos it solutions and services'], 'msg': ['msg'], 'Epic': ['epic'], 'Bechtle': ['bechtle systemhaus']}
LABELS, ALIASES = {}, {}
for name, starts in FAMILIES:
    LABELS[analysis.norm(name)] = name
    ALIASES[analysis.norm(name)] = {re.sub(r'\(.*?\)', '', s) for s in starts.split('|')} | set(ALSO.get(name, ()))
FAMILIES = [(name, re.compile('(?:' + starts + r')(?: |$)')) for name, starts in FAMILIES]
# Allerweltswörter: In einer Überschrift meinen sie nie die Firma, und in jedem Land heißt eine andere Firma so.
GENERIC = set('software netfox media medical tts conet point linux telecom union creative simple winning evident integra elisa engel insel konkret marcel steiner scenario uptime freelance sas data digital '
              'system systems service services solution solutions consulting medica health care partner partners network networks security support team group global international vision connect smart'.split()) | {'public cloud', 'blic', 'init', 'alma', 'comtec', 'green it', 'ic solution', 'data experts', 'alogo'}
# Kurze gewöhnliche Wörter und Fachbegriffe, die in Schlagzeilen groß stehen: „DNS Attack“, „Data Breach at Open University“.
SHORT_WORDS = set('das der die den dem ein eine ist war wird vier drei zwei neu neue mehr alle main nutz info also all any app apps are asia big bit bits both can cast chat cook day dial early easy emea end euro exe few get god has hell '
                  'how item its join june july just last lead leak lean live lost mail many more most move much neat new next not now off old one only open oslo our out own past real scan set she some span take talk ten that the them this tons top two '
                  'usa via was web what when who why win wire with you zero api atm bios bot bots byte cms crm css dns dos ddos erp git gps html http ics ict idm imap iot isp lan ldap nas pdf pos ram rat saas sip sms soc sql ssh ssl tls usb voip vpn wan wifi xss'.split())
LETTERS = str.maketrans(dict(zip('абвгдезийклмнопрстуфхъьαβγδεζηικλμνξοπρσςτυφωάέήίόύώ', 'abvgdeziyklmnoprstufhayavgdeziiklmnxoprsstyfoaeiioyo'), ж='zh', ц='ts', ч='ch', ш='sh', щ='sht', ю='yu', я='ya', θ='th', χ='ch', ψ='ps', ł='l', đ='d', ø='o', æ='ae', œ='oe', ı='i'))
UMLAUTS = str.maketrans(dict(ä='ae', ö='oe', ü='ue', Ä='Ae', Ö='Oe', Ü='Ue'))
# Hinter der Rechtsform stehen oft Niederlassung, Anschrift, Los oder Rolle im Konsortium. Der Zusatz zählt nicht zum Namen.
EXTRA = re.compile(r'(\s(?:gmbh(?: co (?:kg|ohg|kgaa))?|mbh|ag|se|kg|sp z ?o ?o(?: sp k)?|s ?a|s ?r ?l|sarl|s ?l(?: ?u)?|s ?a ?u|s ?p ?a|ltd|s r o|d o o|lda|b ?v))\s(?:(?:zweig)?niederlassung|nl|standort|geschaftsstelle|filiale|succursale|sucursal|'
                   r'z siedziba|ul|al|cz|czesc|pakiet|zadanie|oferta|\(?lider|lider|czlonek|czonek|partner konsorcjum|mandatari[ao]|mandante|capogruppo|(?:als )?(?:federfuhrendes )?mitglied|bietergemeinschaft|firmensitz|hauptsitz)\b.*$')
NOBODY = re.compile(r'nicht zur veroffentlichung|keine angabe|^k a$|not applicable|^n a$|geheim|vertraulich|kein zuschlag|^los |^lot |^siehe |^diverse|^verschiedene|^bieter ?\d*$|^\d*$')


def plain(name):
    """Vergleichsform, auch für bulgarische und griechische Namen."""
    return analysis.norm(str(name or '').lower().translate(LETTERS))


def cut(rule, text):
    """Endungen einzeln abschneiden. Mit „+“ im Muster gäbe es bei „s a u s a u …“ so viele Zerlegungen, dass der Server steht."""
    while True:
        short = rule.sub('', text)
        if short == text:
            return text
        text = short


LANDS = {'DEU': 'deutschland|germany', 'AUT': 'osterreich|austria', 'CHE': 'schweiz|switzerland|suisse|swiss', 'GBR': 'uk', 'IRL': 'ireland', 'POL': 'poland|polska', 'SWE': 'sweden|sverige', 'ESP': 'spain|espana|iberia|iberica',
         'NOR': 'norge|norway', 'DNK': 'denmark|danmark', 'BEL': 'belgium', 'NLD': 'netherlands|nederland', 'SVK': 'slovakia', 'FRA': 'france', 'ITA': 'italia', 'PRT': 'portugal|iberia', 'ROU': 'romania', 'CZE': 'ceska republika', 'HRV': 'hrvatska', 'FIN': 'suomi|finland'}
# Hier gehört das Land zum Namen: Telekom Austria ist keine Tochter der Deutschen Telekom.
WHOLE = {'telekom austria'}
# Konzernnamen, die auch andere Firmen tragen.
EVERYDAY = {'rise', 'nexus', 'epic', 'unify', 'orange', 'visus', 'indra', 'msg'}


def bare(name, least=2):
    """Firmenname ohne Rechtsform und Land, für den Vergleich mit Opfernamen. Anders als firm() ohne Konzernregel, sonst wäre „Orange County“ die Firma Orange."""
    key = EXTRA.sub(r'\1', plain(name))
    while True:
        # Endungen einzeln abschneiden, „Telekom Austria“ bleibt ganz.
        whole = cut(RIGHTS, key)
        if whole in WHOLE:
            return whole
        short = cut(LAND, whole).strip()
        if short == key or len(short) < least:
            return key
        key = short


def forms(name):
    """Vergleichsformen eines Namens: bare() und bei ä, ö, ü auch die mit ae, oe, ue, denn viele Quellen schreiben „Mueller“ für „Müller“.

    Kurze Namen behalten nur eine Form. Die längere umginge sonst die strengeren Regeln für kurze Namen.
    """
    short, full = bare(name), unicodedata.normalize('NFC', str(name or '').lower())
    if len(short) < 5 or not re.search('[äöü]', full):
        return {short}
    # bare() schneidet nur hinten ab, und Endungen wie „beschränkter Haftung“ kennt es nur ohne Umlaut.
    return {short, ' '.join(plain(full.translate(UMLAUTS)).split()[:len(short.split())])}


def spellings(title):
    """Eine Schlagzeile und, falls sie Umlaute enthält, dieselbe mit ae, oe, ue. So passt sie zu jeder Form aus forms()."""
    full = unicodedata.normalize('NFC', str(title))
    other = full.translate(UMLAUTS)
    return [full] if other == full else [full, other]


def written(title, name):
    """So steht der Name in der Schlagzeile: „muller“ für „mueller“, wenn dort „Müller“ steht. Die Satzmuster bleiben davon unberührt."""
    words, *other = (analysis.norm(t).split() for t in spellings(title))
    size = len(name.split())
    return {name} | {' '.join(words[i:i + size]) for long in other for i in range(len(long) - size + 1) if ' '.join(long[i:i + size]) == name}


def lands(name):
    """Länder am Ende des Namens, die bare() abschneidet."""
    rest = EXTRA.sub(r'\1', plain(name))[len(bare(name)):]
    return {code for code, words in LANDS.items() if re.search(r'\b(?:' + words + r')\b', rest)}


@lru_cache(maxsize=100000)
def firm(name):
    """(Schlüssel, Name) einer Firma. Gesellschaften desselben Konzerns fallen zusammen. None, wenn kein Name genannt ist."""
    shown = ' '.join(str(name or '').split())[:120]
    # Die Schweiz stellt mehrsprachigen Bekanntmachungen die Sprache voran: „DE_Bechtle Schweiz AG“.
    shown = re.sub(r'^(?:DE|FR|IT|EN)_\s*(?=\w)', '', shown)
    shown = re.sub(r'^(?:Bietergemeinschaft|Bieter \d+|Firma|Fa\.?)\s+(?=\w)', '', shown)
    text = plain(shown)
    if not re.search('[a-z]', text) or NOBODY.search(text):
        return None
    key = next((analysis.norm(family) for family, pattern in FAMILIES if pattern.match(text)), None)
    if not key:
        key = bare(shown, 3)
        key += ' andere' if key in LABELS else ''  # „DMI Ltd“ aus England ist nicht DMI aus Münster.
    return key, shown


SPELLED = {key.replace(' ', ''): key for key in LABELS}


def spelled(key):
    """„Open Text“ und „OpenText“ sind dieselbe Firma. Es gilt der zuerst gelesene Schlüssel, bei bekannten Konzernen deren Name."""
    return SPELLED.setdefault(key.replace(' ', ''), key) if len(key) >= 5 else key


def aliases(key, names):
    """Alle Namen, unter denen ein Lieferant als Opfer oder Hersteller auftauchen kann. Bei kurzen verlangt der Abgleich zusätzlich das passende Land."""
    return {n for n in {f for n in names for f in forms(n)} | {key} if len(n) >= 3 and n not in LABELS} | ALIASES.get(key, set())


EVENT_WORD = r'(?:cyber ?(?:angriff|attacke|attack)|hacker ?angriff|(?:ransomware |hacker )?(?:angriff|attack)|sicherheitsvorfall|security incident|daten(?:abfluss|leck|panne|diebstahl)|(?:data |security )?(?:breach|leak)|data theft|it ausfall)(?:s|es)?\b'
EVENT = EVENT_WORD + r'(?!(?: \w+)? (?:report|study|studie)\b)'
SURE = r'(?:opfer|wurde gehackt|hit by|hacked|gehackt|breached|falls victim|fell victim|von \w+ angegriffen)\b'
MAYBE = r'(?:suffer(?:s|ed)|notif(?:ies|ied)|confirm(?:s|ed)|disclos(?:es|ed)|investigat(?:es|ing)|bestatigt|(?:auch )?betroffen|(?:meldet|untersucht)(?= (?:\w+ ){0,3}?' + EVENT_WORD + r')|says (?:it was|it is|cyber\w*|data)|boots up|reports (?:data|cyber\w*|security|breach))\b'
FLAW = re.compile(r'\b(?:flaws?|vulnerabilit\w+|zero days?|0 days?|patch\w*|bugs?|schwachstellen?|(?:sicherheits)?lucken?|exploit\w*)\b')
OTHERS = r'(?! (?:county|bros|mods|customers?|clients?|suppliers?|kunden|dienstleistern?|zulieferern?|lieferanten|tochter|mutter|partnern?|nutzern?|kont(?:o|en)|firewalls?|routern?|gerate?n?|cloud|software|produkte?n?|365|study|studie|reports?|flaws?|patch\w*|users?|servers?|tenants?|devices?)\b)'


# „meldet Datenleck bei Dienstleister“ nennt eine andere Stelle, „Angriff auf eigene Systeme“ und „bei 3000 Kunden“ nicht.
ELSEWHERE = r'(?! (?:meldet|untersucht) (?:\w+ ){0,3}?' + EVENT + r'(?: \w+)? (?:auf|bei|beim|gegen) (?!(?:(?:den|die|das|der) )?(?:eigene\w*|interne\w*|sich|seine\w*|ihre\w*|it|teile?n?|server\w*|system\w*|netzwerk\w*|kunden\w*|tochter\w*|\d+)\b))'


def victim(title, name):
    """Nennt die Schlagzeile diese Firma als Betroffene? Nur eindeutige Satzmuster zählen, der Name allein genügt nicht."""
    return any(_victim(title, n) for n in written(title, name))


def _victim(title, name):
    text, name = analysis.norm(title), r'\b' + re.escape(name) + r'\b(?: (?:deutschland|germany)\b)?'
    clauses = [analysis.norm(p) for p in re.split(r':\s', str(title))]
    if re.search(name + ' ' + SURE, text):
        return True
    if FLAW.search(text):
        return False  # „Fortinet confirms exploited flaw“ handelt vom Produkt.
    before, _, after = str(title).partition(':')
    return bool(re.search(name + ELSEWHERE + ' (?:' + MAYBE + '|' + EVENT + ')', text)
                or re.search(name + r' (?:raumt (?:\w+ ){1,5}ein\b|(?:\w+ ){0,3}von (?:\w+ )?' + EVENT + ' getroffen)', text)
                or any(re.search(r'\b' + EVENT + r'(?: \w+){0,4}? (?:auf|bei|beim|on|at|against|hits?|trifft|disrupts?|legt)(?: (?!kunden|nutzer|konten|says|said|laut|warn|report|researcher)\w+){0,3}? ' + name + OTHERS, c) for c in clauses)
                or re.search(r'\bransomware (?:legt|trifft) ' + name + OTHERS, text)
                or re.search(r'\bhackers? (?:breach(?:ed)?|hack(?:ed)?|hit|steal(?: \w+){1,4} from|stole(?: \w+){1,4} from) ' + name + OTHERS, text)
                or re.search(r'\bhackern? (?:greifen|erpressen|attackieren|verschlusseln|bestehlen|legen) (?:den |die |das )?(?:(?:it )?(?:\w*dienstleister|anbieter|konzern|hersteller|firma) )?' + name + OTHERS, text)
                or re.search(r'\bhacker (?:erbeuten|stehlen|kopieren|klauen)(?: \w+){1,4} (?:bei|von) ' + name + OTHERS, text)
                or after and (re.search(EVENT + '$', analysis.norm(before)) and re.match(name + OTHERS, analysis.norm(after))
                              or re.fullmatch(r'(?:\w+ ){0,2}?' + name, analysis.norm(before)) and re.match(EVENT, analysis.norm(after))))


# So geht ein Satz weiter, nicht ein Firmenname. Englische Überschriften schreiben auch diese Wörter groß.
GOES_ON = re.compile('(?:' + EVENT + '|' + SURE + '|' + MAYBE + r'|(?:in|on|at|by|as|to|via|with|after|amid|over|from|for|says?|nach|seit|im|am|bei|mit|durch|wegen|disrupts?|exposes?|affects?|impacts?|leaks?|leads?|causes?|forces?|halts?|shuts?|hits?|compromises?|reveals?|claimed|leaves?)\b)')


def sister(title, name, home):
    """Folgt dem Namen in der Schlagzeile ein fremdes Land oder ein weiterer Namensteil? „Siemens Energy“ ist nicht Siemens."""
    return any(_sister(title, n, home) for n in written(title, name))


def _sister(title, name, home):
    found = [(analysis.norm(m[0]), m) for m in re.finditer(r'\w+', str(title))]
    found, size = [f for f in found if f[0]], len(name.split())
    for i in range(len(found) - size):
        if ' '.join(f[0] for f in found[i:i + size]) != name:
            continue
        last = found[i + size - 1][1].end()
        for j in range(i + size, len(found)):
            word, m = found[j]
            if re.search(r'[^\s-]', title[last:m.start()]) or word in ('und', 'and'):
                break
            last = m.end()
            if word == 'konzern' or RIGHTS.fullmatch(' ' + word):
                continue
            code = next((c for c, words in LANDS.items() if re.fullmatch(words, word)), None)
            rest = ' '.join(f[0] for f in found[j:])
            if code and code not in home or not code and m[0][0].isupper() and not GOES_ON.match(rest):
                return True
            break
    return False


# Rechtsformen und Abteilungen öffentlicher Häuser. Ohne sie bleibt der Name des Hauses übrig.
OFFICE = re.compile(r'\s(?:gkaor|aor|kdor|kor|gku|(?:anstalt|korperschaft|stiftung) (?:des )?offentlichen rechts|vergabestelle|justiziariat|einkauf|zentraleinkauf|beschaffung und vergabe|beschaffung|vergabe)$')
# Personen, die ein Haus vertreten, sind nicht der Auftraggeber.
PERSON = re.compile(r'(?:vorstand|geschaftsfuhr|burgermeister|oberburgermeister|landrat|landratin|prasident|direktor|intendant|rektor|kanzler|minister(?:in)?\b|leiter|sprecher|magistrat$)')
HOUSES = [('beschaffungsamt des bmi', 'beschaffungsamt des (?:bmi|bundesministeriums des inner(?:e)?n)'), ('barmer', 'barmer(?: |$)'), ('aok plus', 'aok plus(?: |$)'), ('gesundheit nord', 'gesundheit nord(?: |$)')]


@lru_cache(maxsize=100000)
def house(name):
    """(Schlüssel, Anzeigename) einer Einrichtung."""
    shown = re.sub(r'^(?:Auftraggeber|Auftraggeberin) (?:sind|ist) (?:(?:die|der|das) )?', '', ' '.join(str(name or '').split()))
    # „Bundesrepublik Deutschland, vertreten durch das BMI, vertreten durch das Beschaffungsamt des BMI“: Es zählt die Stelle, die beauftragt.
    parts = [p for p in re.split(r'[\s,(/-]*\b(?:diese[rs]? )?(?:vertreten durch|vertr\. ?d\.|v\. ?d\.)\s*(?:(?:die|das|den|dem|der)\b)?\s*', shown, flags=re.I) if len(plain(p)) >= 5]
    shown = (next((p for p in reversed(parts) if not PERSON.match(plain(p))), None) or shown).strip(' ,;-')[:160]
    if shown.isupper():
        shown = ' '.join(w if len(w) < 5 and '.' in w else w.capitalize() for w in shown.split())
    key, last = plain(shown), ''
    while key != last:
        last, key = key, cut(OFFICE, cut(RIGHTS, key)).strip() or key
    key = next((k for k, start in HOUSES if re.match(start, key)), key)
    return (key, shown) if len(key) >= 3 and re.search('[a-z]{2}', key) else None


def kind(codes):
    return next((name for name, start in KINDS if any(re.match(start, str(c)) for c in codes)), 'IT-Dienste')


def words(value, languages=('deu', 'eng')):
    """Mehrsprachiges Feld lesen, Deutsch vor Englisch vor allem anderen. Je nach Feld steht dort ein Text oder eine Liste."""
    if isinstance(value, dict):
        value = next((value[k] for k in languages if value.get(k)), next(iter(value.values()), []))
    return [value] if isinstance(value, str) else list(value or [])


def unique(names, read):
    """Gleiche Namen einer Bekanntmachung nur einmal, in der ersten Schreibweise. Gespeichert wird der Name, nicht der Schlüssel, damit bessere Regeln auch für alte Einträge gelten."""
    found = {}
    for name in names:
        hit = read(name)
        if hit:
            found.setdefault(hit[0], hit[1])
    return list(found.values())


def notice(number, published, signed, country, title, codes, buyers, winners, helpers=(), activity=('health',), mark='', replaces=''):
    """Eine Vergabe: None, wenn Auftraggeber oder Lieferant fehlt. mark kennzeichnet die Fassung, replaces nennt Marke oder Nummer der berichtigten."""
    buyers, winners, helpers = unique(buyers, house), unique(winners, firm), unique(helpers, firm)
    if not buyers or not winners or not re.fullmatch(r'\d{1,8}-\d{4}', number):
        return None
    # Ein Vertragsdatum in der Zukunft oder lange vor der Bekanntmachung ist ein Tippfehler.
    day = signed if signed and '2000' < signed <= published and int(signed[:4]) >= int(published[:4]) - 3 else published
    return dict(id=number, day=day, country=country, title=' '.join(title.split())[:200], kind=kind(codes), sector=sector(activity), buyers=buyers, winners=winners, helpers=helpers, mark=mark, replaces=replaces)


def version(value):
    """Verweis auf eine Fassung in Kurzform: „d621cb50-50a0-…-0945635123ce-01“ wird „d621cb50-1“, eine Nummer wie „00539355-2023“ bleibt Nummer."""
    value = str(value or '').strip().lower()
    long = re.fullmatch(r'([0-9a-f]{8})(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}-(\d{1,4})', value)
    return '{}-{}'.format(long[1], int(long[2])) if long else value.lstrip('0') if re.fullmatch(r'\d{1,8}-\d{4}', value) else ''


def outdated(notices):
    """Nummern überholter Vergaben. Eine Berichtigung erscheint unter neuer Nummer und enthält die vollständige neue Fassung, die alte darf nicht mitzählen."""
    age = lambda number: (int(number[-4:]), int(number[:-5]))
    called = {}
    for n in notices:
        for name in (n['id'], n.get('mark')):
            if name:
                called.setdefault(name, set()).add(n['id'])
    # Gleiche Marke heißt: dieselbe Fassung wurde zweimal veröffentlicht.
    return {old for n in notices for name in (n.get('replaces'), n.get('mark')) for old in called.get(name, ()) if age(old) < age(n['id'])}


def ted(raw):
    """Seite der Suchschnittstelle: (Vergaben, Marke der nächsten Seite, Zahl der Einträge)."""
    data = json.loads(raw)
    # Bei „timedOut“ fehlen womöglich Einträge. Als Fehler bleibt der alte Stand, und der nächste Abruf holt alles nach.
    if data.get('timedOut') or not isinstance(data.get('notices'), list):
        raise ValueError('Unerwartete Antwort von TED')
    found = [notice(n['publication-number'], n['publication-date'][:10], max((d[:10] for d in words(n.get('contract-conclusion-date'))), default=''),
                    (words(n.get('buyer-country')) or [''])[0], (words(n.get('title-proc')) or [''])[0], words(n.get('classification-cpv')),
                    words(n.get('buyer-name')), words(n.get('winner-name')), words(n.get('organisation-name-subcontractor')), words(n.get('main-activity')),
                    version('{}-{}'.format(n.get('notice-identifier'), n.get('notice-version'))), version(n.get('change-notice-version-identifier'))) for n in data['notices']]
    return [f for f in found if f], data.get('iterationNextToken'), len(data['notices'])


def request(since='', token=None):
    body = dict(query=QUERY + (' AND publication-date >= ' + since.replace('-', '') if since else ''), fields=FIELDS, limit=PAGE, scope='ALL', paginationMode='ITERATION')
    return json.dumps(dict(body, iterationNextToken=token) if token else body)
