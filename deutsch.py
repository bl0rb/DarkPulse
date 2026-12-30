"""Regeln für deutsche Überschriften: Sprache, Länder, Orte, bekannte Firmen, Branchen und betroffene Stellen. Ohne Datenbank und Netz."""
import re
from functools import lru_cache

# --- Sprache --------------------------------------------------------------

# Ein solches Wort genügt. Alle kommen in englischen Überschriften nicht vor.
SURE = re.compile(r'ß|\b(?:\w*(?:angriff(?:e[ns]?|s)?|attacken?|hackern|datenlecks?|datenpannen?|datendiebst[aä]hle?|datenklau|sicherheitslücken?|schwachstellen?|sicherheitsvorf[aä]lle?)|'
                  r'cyberkriminelle\w*|cyberkriminalität|verschlüsselung\w*|knacken|attackier(?:en|t)|lahm|lahmgelegt|abgezogen|mutmassliche\w*|warnungen|unbefugte\w*|erbeute\w*|erpress(?:en|t|te|ung)|gehackt|hacken|stehlen|stiehlt|trifft|legt|legen|droht|drohen|gestohlen\w*|greifen|greift|kund(?:en|inn)\w*|\w+daten|betroffen\w*|bestätig\w*|lösegeld\w*|opfern?|minuten|stunden|stammen|millionen|milliarden|mrd|mio|gefälschte\w*)\b', re.I)
# Klein geschrieben, denn „Zürich Insurance“ und „Türkiye“ stehen auch in englischen Überschriften.
UMLAUT = re.compile(r'\b[a-z]*[äöü][a-zäöüß]*\b')
# Von diesen kurzen Wörtern braucht es zwei verschiedene: „von der Leyen“ allein macht keine deutsche Überschrift.
SMALL = re.compile(r'\b(?:der|dem|das|und|oder|nach|auf|bei|beim|von|vom|mit|für|zum|zur|ein|eine[nmrs]?|nicht|wird|werden|wurden?|sind|ist|über|gegen|durch|ohne|vor|aus|im|warum|wie|neue[nrs]?|mehr|warnt|meldet)\b')


@lru_cache(maxsize=8192)
def german(title):
    return bool(SURE.search(title) or UMLAUT.search(title)) or len(set(SMALL.findall(title.replace('von der ', 'von ')))) >= 2


# --- Länder und Orte ------------------------------------------------------

# Zusätzlich zu den deutschen Ländernamen aus world.json: weitere Namen und der Wortstamm des Adjektivs („französisch“ trifft auch „französische“).
LANDS = {
    'DEU': (['Bundesrepublik', r'Deutschland\w*'], 'deutsch'), 'AUT': ([], 'österreichisch'), 'CHE': (['Schweizer(?:in(?:nen)?|n)?'], 'schweizerisch'),
    'USA': (['US(?![- ]Dollar)', 'USA', 'U\\.S\\.', 'Amerika'], 'amerikanisch|us-amerikanisch'),
    'GBR': (['Großbritannien', 'Grossbritannien', 'England', 'Schottland', 'Wales', 'Nordirland', 'London', 'Londoner'], 'britisch|englisch|schottisch|walisisch'),
    'CHN': (['China', 'Peking', 'Hongkong'], 'chinesisch'), 'TWN': (['Taiwan'], 'taiwanesisch|taiwanisch'), 'FRA': (['Paris', 'Pariser'], 'französisch'),
    'ESP': (['Mallorca', 'Mallorcas', 'Teneriffa', 'Katalonien', 'Madrid', 'Barcelona', 'Balearen', 'Kanaren'], 'spanisch|katalanisch'), 'ITA': (['Südtirol(?:er)?', 'Mailand', 'Mailänder', 'Rom'], 'italienisch'),
    'NLD': (['Holland', 'Amsterdam'], 'niederländisch|holländisch'), 'BEL': (['Flandern', 'Wallonie', 'Brüssel', 'Ostbelgien'], 'belgisch|flämisch'), 'LUX': ([], 'luxemburgisch'),
    'DNK': (['Kopenhagen'], 'dänisch'), 'SWE': (['Stockholm'], 'schwedisch'), 'NOR': (['Oslo'], 'norwegisch'), 'FIN': (['Helsinki'], 'finnisch'), 'POL': (['Warschau'], 'polnisch'),
    'CZE': (['Tschechische Republik', 'Prag'], 'tschechisch'), 'SVK': ([], 'slowakisch'), 'HUN': (['Budapest'], 'ungarisch'), 'ROU': (['Bukarest'], 'rumänisch'), 'BGR': ([], 'bulgarisch'),
    'GRC': (['Athen'], 'griechisch'), 'TUR': (['Istanbul', 'Ankara'], 'türkisch'), 'HRV': ([], 'kroatisch'), 'SRB': ([], 'serbisch'), 'SVN': ([], 'slowenisch'), 'PRT': (['Lissabon'], 'portugiesisch'),
    'IRL': (['Dublin'], 'irisch'), 'EST': ([], 'estnisch'), 'LVA': ([], 'lettisch'), 'LTU': ([], 'litauisch'), 'CYP': (['Zypern'], 'zyprisch|zypriotisch'), 'ISL': ([], 'isländisch'),
    'MDA': (['Moldau', 'Moldawien'], 'moldauisch'), 'BLR': (['Weißrussland', 'Weissrussland'], 'belarussisch|wei(?:ß|ss)russisch'), 'UKR': (['Kiew', 'Kyjiw'], 'ukrainisch'), 'RUS': (['Moskau', 'Moskauer', 'Kreml'], 'russisch'),
    'ISR': ([], 'israelisch'), 'IRN': (['Teheran'], 'iranisch'), 'SAU': ([], 'saudisch|saudi-arabisch'), 'ARE': (['Abu Dhabi', 'Dubai', 'VAE'], 'emiratisch'), 'IND': ([], 'indisch'), 'PAK': ([], 'pakistanisch'),
    'JPN': (['Tokio', 'Tokioter'], 'japanisch'), 'KOR': (['Seoul'], 'südkoreanisch'), 'PRK': ([], 'nordkoreanisch'), 'VNM': ([], 'vietnamesisch'), 'THA': ([], 'thailändisch'), 'MYS': ([], 'malaysisch'),
    'SGP': ([], 'singapurisch'), 'IDN': ([], 'indonesisch'), 'PHL': ([], 'philippinisch'), 'AUS': (['Sydney', 'Melbourne'], 'australisch'), 'NZL': ([], 'neuseeländisch'), 'CAN': ([], 'kanadisch'),
    'MEX': ([], 'mexikanisch'), 'BRA': ([], 'brasilianisch'), 'ARG': ([], 'argentinisch'), 'CHL': ([], 'chilenisch'), 'COL': ([], 'kolumbianisch'), 'VEN': ([], 'venezolanisch'), 'ZAF': ([], 'südafrikanisch'),
    'EGY': ([], 'ägyptisch'), 'MAR': ([], 'marokkanisch'), 'NGA': ([], 'nigerianisch'), 'KEN': ([], 'kenianisch'), 'COD': (['Kongo'], 'kongolesisch'), 'ALB': ([], 'albanisch'), 'MKD': ([], 'nordmazedonisch'),
}
# Bundesländer, Kantone und größere Städte. Deutsche Medien nennen den Ort und lassen das eigene Land weg.
# Städte, deren Name auch ein Wort oder Nachname ist (Essen, Halle, Hagen, Siegen, Hamm), zählen nur mit „in“ oder „Stadt“ davor.
PLACES = {
    'DEU': r'Baden-Württembergs?|Bayerns?|Berlin(?:s|er)?|Brandenburg(?:s|er)?|Bremens?|Bremer|Bremerhaven|Hamburg(?:s|er)?|Hessens?|Mecklenburg-Vorpommerns?|Vorpommern\w*|Niedersachsens?|'
           r'Nordrhein-Westfalens?|NRW|Rheinland-Pfalz|Saarlands?|Sachsens?|Sachsen-Anhalts?|Schleswig-Holsteins?|Thüringens?|Aachen(?:er)?|Augsburg(?:er)?|Bielefeld(?:er)?|Bochum(?:er)?|Bonn(?:er)?|'
           r'Bottrop(?:er)?|Braunschweig(?:er)?|Chemnitz(?:er)?|Cottbus(?:er)?|Darmstadt|Darmstädter|Dortmund(?:er)?|Dresden|Dresdn?er|Duisburg(?:er)?|Düsseldorf(?:er)?|Ebersberg(?:er)?|Eberswalde|Erfurt(?:er)?|Erlangen|'
           r'Flensburg(?:er)?|Frankfurt(?:er)?|Freiburg(?:er(?! Kantons))?|Furth im Wald|Fürth(?:er)?|Gelsenkirchen(?:er)?|Göttingen|Göttinger|Greifswald(?:er)?|Hannover(?:s|sche\w*)?|Hannoveraner|Heidelberg(?:er)?|Heiligendamm|'
           r'Heilbronn(?:er)?|Ingolstadt|Ingolstädter|Jena(?:er)?|Kaiserslautern|Karlsruhe|Karlsruher|Kassel(?:er)?|Kiel(?:er)?|Koblenz(?:er)?|Köln(?:er)?|Krefeld(?:er)?|Leipzig(?:er)?|Leverkusen(?:er)?|Lübeck(?:er)?|'
           r'Ludwigshafen(?:er)?|Magdeburg(?:er)?|Mainz(?:er)?|Mannheim(?:er)?|Marburg(?:er)?|Minden(?:er)?|Mönchengladbach(?:er)?|München(?:s|er)?|Münchn?er|Nürnberg(?:er)?|Oldenburg(?:er)?|Osnabrück(?:er)?|Östringen|'
           r'Paderborn(?:er)?|Passau(?:er)?|Pforzheim(?:er)?|Potsdam(?:er)?|Ratingen|Ratinger|Regensburg(?:er)?|Reutlingen|Reutlinger|Rostock(?:er)?|Saarbrücken|Saarbrücker|Schwerin(?:er)?|Solingen|Solinger|Stuttgart(?:er)?|'
           r'Trier(?:er)?|Tübingen|Tübinger|Ulm(?:er)?|Wiesbaden(?:er)?|Wolfsburg(?:er)?|Wuppertal(?:er)?|Würzburg(?:er)?|Zwickau(?:er)?|Ruhrgebiets?|(?<!österreichische )(?<!österreichischen )(?<!österreichischer )Bundesregierung|Bundestags?|Bundeswehr|Bundeskriminalamts?|BKA|BSI|'
           r'CDU|CSU|SPD|AfD\w*|FDP(?! Schweiz)|(?:in|Stadt|Uniklinik|Universität) (?:Essen|Halle|Hagen|Siegen|Hamm|Münster)',
    'AUT': r'Wien(?:s|er)?|Graz(?:er)?|Linz(?:er)?|Salzburg(?:s|er)?|Innsbruck(?:er)?|Klagenfurt(?:er)?|Villach(?:er)?|Kärntens?|Kärntner|Tirols?|Tiroler|Steiermark|steirische\w*|Vorarlbergs?|Vorarlberger|'
           r'Burgenlands?|Oberösterreichs?|Niederösterreichs?|ÖVP|SPÖ|FPÖ|ÖBB',
    'CHE': r'Zürich(?:s|er)?|Zürcher|Bern(?:s|er)?|Basel(?:s|er)?|Basler|Genf(?:s|er)?|Lausanne|Luzern(?:er)?|Winterthur(?:er)?|St\. ?Gallen|St\. ?Galler|SVP|in Zug|Kantons?|Kantonen?|Kantons\w+|Wallis(?:er)?|Aargau(?:er)?|'
           r'Tessin(?:er)?|Graubündens?|Bündner|Thurgau(?:er)?|Solothurn(?:er)?|Schaffhausen|Schaffhauser|Zug(?:er) \w+|Freiburger Kantons\w*',
}
# Bekannte Firmen mit Sitz und Branche. Sie zählen nur in Meldungen über Angriffe und nur, wenn kein Land und kein Ort genannt ist.
FIRMS = [
    ('DEU', 'Finanzwesen', r'Munich Re|Münchener Rück|Ergo|ERGO|DKV|Allianz(?! (?:gegen|für|aus|zwischen|von)\b)|Talanx|HDI|Hannover Rück|Signal Iduna|Debeka|HUK-Coburg|R\+V|Gothaer|Barmenia|LVM|Provinzial|VHV|Verivox|Check24|Clark|Deutsche Bank|Hanseatic Bank|'
                           r'Commerzbank|KfW|DZ Bank|DKB|ING-DiBa|Sparda-Bank\w*|Postbank|Consorsbank|comdirect|N26|Trade Republic|Union Investment|Hansainvest|Deka(?:bank)?|Apobank|ApoBank|Paycenter|PayCenter|Schufa|SCHUFA'),
    ('DEU', 'Gesundheitswesen', r'AOK|Barmer|BARMER|DAK|Charité|Helios|Asklepios|Sana Kliniken|Fresenius|Bayer|Merck KGaA|Boehringer|BioNTech|Doctolib|gematik|Noventi|NOVENTI|DZR|AÄA|Güldener|Phoenix Pharma\w*'),
    ('DEU', 'IT und Telekommunikation', r'Adesso|adesso|SAP|Software AG|Bechtle|Cancom|CANCOM|Ionos|IONOS|1&1|Strato|STRATO|Hetzner|Deutsche Telekom|Telekom|Freenet|TeamViewer|Teamviewer|Datev|DATEV|CleverReach|Cleverreach|'
                                        r'Materna|msg systems|Nextcloud|Siewert & Kau|Afterbuy|Südwestfalen-IT|Chaos Computer Clubs?|40C3'),
    ('DEU', 'Industrie', r'Siemens|Bosch|BASF|Thyssenkrupp|ThyssenKrupp|Volkswagen|VW|BMW|Mercedes(?:-Benz)?|Audi|Porsche|Continental|ZF Friedrichshafen|Schaeffler|Infineon|Henkel|Beiersdorf|Rheinmetall|Airbus Defence|'
                         r'Phoenix Contact|Festo|Trumpf(?! (?:gegen|für|im|in|bei)\b)|TRUMPF|Varta|VARTA|Miele|Heidelberg Materials|Covestro|Evonik|Lanxess|Birkenstock|Adidas|adidas|Puma'),
    ('DEU', 'Handel', r'Aldi|ALDI|Lidl|Schwarz-Gruppe|Kaufland|Edeka|EDEKA|Rewe|REWE|dm|Rossmann|ROSSMANN|Otto|OTTO|Zalando|MediaMarkt\w*|Ceconomy|Obi|OBI|Toom|toom|Hornbach|Bauhaus|Hugendubel|Thalia|Douglas|Intersport|'
                      r'Euronics|Flaconi|Roller|ROLLER|Caseking|[Mm]ydealz|HelloFresh|Modepark Röther|Delivery Hero|Metro AG|Tchibo'),
    ('DEU', 'Verkehr und Logistik', r'Deutsche Bahn|Lufthansa|Eurowings|Condor|DHL|Deutsche Post|Hermes|DPD|Fraport|Hapag-Lloyd|DB Schenker|Dachser|Hellmann|Flixbus|FlixBus|HVV|BVG|MVG|TUI'),
    ('DEU', 'Energie', r'E\.ON|Eon|RWE|EnBW|Vattenfall Deutschland|Uniper|50Hertz|TenneT Deutschland|Amprion|Enercity'),
    ('DEU', 'Medien', r'Springer Nature|Axel Springer|Bertelsmann|ZDF|ARD|NDR|WDR|SWR|Funke Mediengruppe|Madsack|ProSiebenSat\.1'),
    ('DEU', 'Bildung', r'DAAD|Fraunhofer\w*|Max-Planck-\w+|Helmholtz\w*|LMU|RWTH'),
    ('DEU', 'Gastgewerbe', r'Jugendherbergen?|Deutsches Jugendherbergswerk'),
    ('AUT', 'Energie', r'Kelag|KELAG|OMV|Verbund AG|EVN'),
    ('AUT', 'Handel', r'Spar Österreich|Billa|Jö|XXXLutz'),
    ('AUT', 'Finanzwesen', r'Erste Group|Raiffeisen Bank International|Uniqa|UNIQA|Wiener Städtische|Bawag|BAWAG'),
    ('AUT', 'Industrie', r'Voestalpine|voestalpine|Doppelmayr|KTM|Red Bull|Swarovski'),
    ('CHE', 'Industrie', r'Nestlé|Nestle|ABB|Schindler|Sika|Rolex|Swatch|Stadler Rail|Givaudan|Feldschlösschen'),
    ('CHE', 'Gesundheitswesen', r'Roche|Novartis|Lonza|Sandoz|Benu'),
    ('CHE', 'Finanzwesen', r'UBS|Mobiliar|Zurich Insurance|Swiss Life|Swiss Re|Helvetia|Baloise|PostFinance|Maerki Baumann'),
    ('CHE', 'Handel', r'Migros|Coop|Galaxus|Digitec|Volg|Landi'),
    ('CHE', 'IT und Telekommunikation', r'Swisscom|Sunrise|Abacus|Datasport|Xplain'),
    ('CHE', 'Energie', r'Axpo|Alpiq|BKW'),
    ('CHE', 'Verkehr und Logistik', r'SBB|Swissport'),
    ('AUT', 'IT und Telekommunikation', r'A1 Telekom|Telekom Austria|Magenta Telekom'),
    # Bekannte Firmen aus anderen Ländern, soweit der Sitz eindeutig ist
    ('GBR', 'IT und Telekommunikation', r'Vodafone(?! (?:Deutschland|Ziggo))'), ('NLD', 'IT und Telekommunikation', r'Vodafone ?Ziggo'), ('TUR', 'IT und Telekommunikation', r'Türk Telekom'),
    ('FRA', 'IT und Telekommunikation', r'Mistral'), ('IRL', 'Verkehr und Logistik', r'Ryanair'), ('HUN', 'Verkehr und Logistik', r'Wizz Air'), ('USA', 'Finanzwesen', r'Coinbase|Allianz Life'),
    ('KOR', 'Industrie', r'Samsung(?! Galaxy)'), ('SWE', 'Handel', r'Ikea|IKEA'), ('NLD', 'Gastgewerbe', r'Booking\.com'),
]
FIRMS = [(land, sector, re.compile(r'(?<![\w&-])(?:' + names + r')(?![\w&])')) for land, sector, names in FIRMS]
# Diese Namen tragen im Ausland auch Orte, Personen und andere Firmen („Douglas County“). Sie zählen nur in deutschen Überschriften.
COMMON = re.compile(r'(?:Douglas|Otto|OTTO|Clark|Bauhaus|Continental|Puma|Coop|Condor|Hermes|Sunrise|Helios|Helvetia|Metro AG|Roller|ROLLER|Obi|OBI|Thalia|Audi|Bosch|Bayer|Ergo|Deka|Festo|Abacus|Landi|Volg|Benu|Mobiliar|Provinzial|'
                    r'Strato|STRATO|Eon|Phoenix Pharma\w*|dm|toom|Toom|HDI|DAK|DKB|EVN|OMV|KTM|ARD|NDR|SWR|WDR|BKW|SBB|ABB|LMU|LVM|VHV|MVG|HVV|BVG|DPD|TUI|DZR|Billa|Jö|Spar Österreich|Red Bull|Sika|Schindler)$')
# Ein Angriff oder Datenabfluss, keine Produktlücke und keine Werbung.
EVENT = re.compile(r'angriff|attack|hack|datenleck|datenpanne|datendieb|datenklau|datenabfluss|sicherheitsvorfall|ransomware|erpress|erbeut|unbefugte|breach|\bleak|stolen|theft|offline|lahm', re.I)
FLAW = re.compile(r'\b(?:flaws?|vulnerabilit\w+|zero.days?|patch\w*|bugs?|\w*schwachstellen?|\w*lücken?|exploit\w*|update für)\b', re.I)


# Bei diesen Herstellern steht der Name oft nur für das Produkt: „Hackers target SAP NetWeaver servers“.
MAKERS = re.compile(r'(?:SAP|Siemens|Hetzner|Team[Vv]iewer|Nextcloud|Samsung|Booking\.com)$')
PRODUCT = re.compile(r'[ -](?:netweaver|s/4hana|simatic|scalance|systeme?n?|systems|servern?|servers|steuerung\w*|controllers?|instan\w+|(?:is |was |wird |wurde )?(?:abused|missbraucht))(?!\w)', re.I)
ABUSE = re.compile(r'\b(?:abus(?:e[sd]?|ing)|us(?:e[sd]?|ing)|via|missbrauch(?:en|t)|nutz(?:en|t)|über)\s+$', re.I)
# „Otto-von-Guericke-Universität“ ist kein Versandhaus.
NAMESAKE = re.compile(r'\w-(?:universität|hochschule|schule|gymnasium|krankenhaus|klinik)\w*|\bBayer (?:Leverkusen|04)\b', re.I)


def firm(title):
    """(Land, Branche) der zuerst genannten bekannten Firma in einer Meldung über einen Angriff, sonst None."""
    if not EVENT.search(title) or FLAW.search(title):
        return None
    foreign = not german(title)
    product = lambda m: MAKERS.match(m[0]) and (PRODUCT.match(title, m.end()) or ABUSE.search(title, 0, m.start()))
    # An derselben Stelle gilt der längere Name: „Telekom Austria“ vor „Telekom“.
    hits = [(m.start(), -m.end(), land, sector) for land, sector, pattern in FIRMS for m in pattern.finditer(title) if not (foreign and COMMON.match(m[0])) and not product(m)]
    return min(hits)[2:] if hits else None


# Bekannte Marken ohne eindeutigen Sitz des Vorfalls. Sie liefern nur die Branche, und nur wenn kein Schlagwort passt.
BRANDS = [(sector, re.compile(r'(?<![\w&])(?:' + names + r')(?![\w&])', re.I)) for sector, names in (
    ('IT und Telekommunikation', r'Google|Citrix|Apple|Nvidia'), ('Handel', r'Netto|Salling(?: Group)?|Woolworths'), ('Verkehr und Logistik', r'Jet2|KLM|Iberia|Eurostar|USPS'),
    ('Finanzwesen', r'American Express|Nexi'), ('Industrie', r'Foxconn'), ('Energie', r'Endesa'))]


def brand(title):
    """Branche einer bekannten Marke in einer Meldung über einen Angriff, sonst None."""
    if not EVENT.search(title) or FLAW.search(title):
        return None
    hits = [(m.start(), sector) for sector, pattern in BRANDS for m in pattern.finditer(title)]
    return min(hits)[1] if hits else None


def land_patterns(world):
    """Je Land ein Suchmuster für deutsche Überschriften. world sind die Ländernamen aus world.json."""
    result = {}
    for code, names in world.items():
        more, stem = LANDS.get(code, ([], ''))
        # Ein Genitiv-s gehört dazu: „Zyperns größte Bank“.
        name = re.sub(r'^(Vereinigte)[rs]?(?= )', r'\1[nrs]?', re.escape(names[0]).replace('\\ ', ' ')).replace('Arabische ', 'Arabischen? ')
        words = [name + ('[ns]?' if name.endswith('e') else 's?'), *(w if '?' in w or '*' in w or w.endswith('s') else w + 's?' for w in more)]
        if stem:
            words.append('(?i:(?:pro)?(?:' + stem + r')(?:e[rnms]?)?)')
        if code in PLACES:
            words.append(PLACES[code])
        result[code] = re.compile(r'(?<!\w)(?:' + '|'.join(words) + r')(?![\w$])')
    return result


# Täterherkunft: Was direkt nach der Nennung steht, etwa „russische Hacker“ oder „Russland-nahe Gruppe“, und was davor steht.
ORIGIN_AFTER = re.compile(r'(?:er|en|e|s)?(?: und \w+ische[nr]?)?[ -]?(?:nahe[nrs]?|gestützte[nrs]?|gesteuerte[nrs]?|staatliche[nrs]?|staatsnahe[nrs]?|unterstützte[nrs]?|mutmaßliche[nrs]?|KI)?[ -]?'
                          r'(?:(?:staats)?hacker(?:n|gruppen?|kollektiv|banden?)?|hacktivist\w*|tätern?|(?:ransomware|cyber|hacker|erpresser)-?(?:gruppen?|gangs?|banden?)|erbeute(?:n|t|te|ten)|cyberkriminelle[nr]?|cyberspion\w*|angreifern?|spionagegruppen?|cyberbanden?|kryptoraub)(?![\w-])', re.I)
ORIGIN_BEFORE = re.compile(r'(?:(?:hackern?|angreifern?|angriffe?|attacken?|cyberkriminellen?|gruppen?|tätern?|spur(?:en)?)\s+(?:(?:kommen|kommt|stammen|stammt)\s+)?(?:(?:vermutlich|mutmaßlich|offenbar|wohl)\s+)?aus|spur(?:en)?\s+(?:führt\s+|führen\s+)?nach|beschuldigt|beschuldigen|verdächtigt|verantwortlich machen)\s+(?:de[nmr]\s+|die\s+)?$', re.I)


# „Russischer Cyberangriff auf …“
ATTACK_AFTER = re.compile(r' (?:cyber|hacker)-?(?:angriffe?|attacken?) (?:auf|gegen|trifft|legt)(?!\w)', re.I)


def origins(title, patterns):
    """Zugeschriebene Herkunft der Täter. Bloße Ländernennungen zählen nicht."""
    return [code for code, pattern in patterns.items()
            if any(ORIGIN_AFTER.match(title, m.end()) or 'isch' in m[0] and ATTACK_AFTER.match(title, m.end()) or ORIGIN_BEFORE.search(title, 0, m.start()) for m in pattern.finditer(title))]


# --- Branchen -------------------------------------------------------------

SECTOR_WORDS = [
    ('Gesundheitswesen', r'krankenhaus\w*|krankenhäuser\w*|\w*klinik\w*|patient\w*|gesundheits\w*|\w*arztprax\w*|praxisportal|\w*apotheke[nr]?\w*|krankenkassen?|krankenversicher\w*|zahnarzt\w*|zahnärzt\w*|ärzt\w*|pharma\w*|medizin\w*|blutspende\w*|pflege(?:heim|dienst)\w*|labore?'),
    ('Bildung', r'\w*schulen?|\w*hochschul\w*|\w*universität\w*|uni|unis|studierende\w*|studenten|\w*gymnasi\w*|akademisch\w*|bildungs\w*|kitas?|bibliothek\w*'),
    ('Energie', r'stadtwerke\w*|energie\w*|strom\w*|kläranlage\w*|wasserwerk\w*|wasserversorg\w*|gasversorg\w*|gas-tanker|netzbetreiber\w*|kraftwerk\w*|atomenergie\w*|windpark\w*|solar\w*|ladeinfrastruktur'),
    ('Finanzwesen', r'\w*(?<!daten)(?<!blut)bank(?:en)?|sparkasse\w*|volksbank\w*|\w*versicher(?:er|ung|ungen|ungs\w+|te|ten)|kryptobörsen?|krypto(?!-?trojaner)\w*|finanz(?!amt|ämter|minist|iell|daten)\w*|börsen?|zahlungs(?:dienst|anbieter|abwickl|verkehr|system)\w*|debitkarten?|kreditkarten?'),
    ('Behörden', r'\w*behörden?|\w*verwaltung\w*|stadt|stadtverwaltung|landkreis\w*|landrats\w*|landrat|\w*ministeri\w*|finanz(?:amt|ämter|minister)\w*|jobcenter\w*|bürger(?:amt|ämter|büro)\w*|bundes(?:amt|wehr|tag|regierung|länder)\w*|\w*gemeinden?|rathaus\w*|kommunen?|senats?\w*|\w*gerichte?|'
                 r'staatsbedienstete\w*|kantonsangestellte\w*|kantonen|regierungs\w*|geheimdienst\w*|zoll\w*|kataster|parlament\w*|militär\w*|armee|fraktion|partei\w*'),
    ('Verkehr und Logistik', r'bahn\w*|fluggesellschaft\w*|flughafen\w*|flughäfen|\w*airlines?|billigflieger\w*|passagier\w*|reederei\w*|spedition\w*|rufbus\w*|verkehrs\w*|logistik\w*|versanddienst\w*|paketdienst\w*|yachten|\w*jachten|schiff\w*'),
    ('Handel', r'\w*handel|\w*handels\w*|\w*händler\w*|autohaus\w*|autohäuser|supermärkte?|supermarkt\w*|baumarkt\w*|baumärkte|drogerie\w*|online-?shops?|onlineshops|möbel\w*|modehaus|schnäppchen\w*|kundenkarten\w*'),
    ('Gastgewerbe', r'\w*hotels?|hotel\w*|gastronomie|gastro|restaurants?\w*|gaststätte\w*|buchungsportal\w*|reservierungssystem\w*'),
    ('Landwirtschaft und Lebensmittel', r'geflügel\w*|landwirt\w*|lebensmittel\w*|molkerei\w*|bäckerei\w*|brauerei\w*|bierriesen?|agrar\w*'),
    ('Industrie', r'\w*hersteller\w*|chemie\w*|maschinenbau\w*|autobauer\w*|autozulieferer\w*|\w*produktion|fabrik\w*|industrie\w*|rüstungs\w*|stahl\w*'),
    ('IT und Telekommunikation', r'\w*it-dienstleister\w*|\w*it-riesen?|software\w*|\w*cloud\w*|provider\w*|mobilfunk\w*|telekommunikations\w*|internetanbieter\w*|rechenzentr\w*|hosting\w*|ki-modellen?'),
    ('Medien', r'\w*verlag\w*|\w*zeitung\w*|rundfunk\w*|fernsehsender\w*|\w*journalist\w*|redaktion\w*'),
    ('Behörden', r'(?:polizei|staatsanwalt)(?!\w*(?: und \w+)? (?:ermittel|warn|eingeschaltet|sucht|übernimmt|rät|fahndet|nimmt))\w*|polizist\w*'),
]
# Diese Wörter nennen nur die Art einer Stelle oder ihr Land, nicht die Stelle selbst.
KIND = re.compile(r'(?:deutsch|schweizer|österreichisch|europäisch)\w*|stadt|stadtwerke?|(?:land)?kreis\w*|bezirk|\w*(?:firma|firmen|unternehmen|konzern|dienstleister|zulieferer|anbieter|betreiber|kette|gruppe|händler|haus|amt)', re.I)
SECTOR_WORDS = [(name, re.compile(r'(?<![\w-])(?:[\w]+-)*(?:' + words + r')(?!\w)', re.I)) for name, words in SECTOR_WORDS]


def sector(title):
    """Branche aus deutschen Schlagwörtern, sonst None."""
    return next((name for name, pattern in SECTOR_WORDS if pattern.search(title)), None)


# --- Wer ist betroffen? ---------------------------------------------------

HEAD = r"(?:[A-ZÄÖÜ0-9][\w&.'’+-]*|[a-z]+[A-Z]\w*)"
NAME = '(?P<name>' + HEAD + r'(?: (?:&|und|of|de|la|der) ' + HEAD + '| ' + HEAD + '){0,3})'
HIT = r'(?:angriff\w*|attacken?|vorfall|(?:datenleck|datenpanne|datendiebstahl|datenabfluss|datenklau)\w*|einbruch)'
SUBJECTS = [re.compile(p) for p in (
    r'(?i:' + HIT + r') (?i:auf|bei|beim|gegen|trifft|legt) (?:(?:das|dem|[a-zäöüß]+(?:en|er|e)) )*' + NAME,
    r'(?i:hacker|cyberkriminelle|gang|gruppe|bande)(?: [A-Z]\w+)? (?i:erpressen|erpresst|greifen|greift|attackieren|attackiert|verschlüsseln|verschlüsselt|legen|legt) (?:(?:den|die|das) )?' + NAME,
    r'^' + NAME + r' (?i:bestätigt|meldet|räumt|wird|wurde|nach|von|fährt|nimmt|schaltet|sperrt|kämpft)\b',
    r'^' + NAME + r':',
)]
# Großgeschriebene Wörter, die keine Firma und keine Stelle benennen. Verglichen wird das erste Wort des Fundes.
NOBODY = re.compile(r'(?:.*(?:angriffe?|attacken?|ransomware|malware|lücken?|leck|panne|sicherheit|kriminalität|security|kommentar|hacker\w*|daten|vorfall|system)|rekord\w*|gross?e|große|der tag|weihnachts\S*|update|studie|analyse|bericht|interview|ratgeber|hinweis|warnung|vorsicht|achtung|experten?|'
                    r'daten|kunden|kundendaten|nutzer|unternehmen|firmen?|konzerne?|dienstleister|zulieferer|systeme?|server|netzwerke?|millionen|tausende|hunderte|mehr|viele|immer|neue[rs]?|wie|was|warum|wer|so|der|die|das|ein|eine|'
                    r'nach|bei|zwei|drei|mutmaßliche\w*|möglicher|massiver|weltweit|weihnachten|silvester|\d.*)$', re.I)


def subject(title, lands=()):
    """Name der betroffenen Stelle, soweit die Überschrift ihn eindeutig nennt, sonst ''. lands sind Ländermuster, ein Land allein ist kein Opfer."""
    for pattern in SUBJECTS:
        for m in pattern.finditer(title):
            name = m['name'].strip(" .,'’-")
            if name.endswith(' Ransomware'):
                continue  # „Wasp Ransomware“ ist die Schadsoftware, nicht das Opfer.
            name = re.sub(' (?i:' + HIT + ')$', '', name)
            if name and not NOBODY.match(name.split()[0]) and not any(p.fullmatch(name) for p in lands):
                return name
    return ''
