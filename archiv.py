"""Auswertungen über die 30 Tage hinaus: Branchenradar und Vergleich von Zeiträumen. Ohne Datenbank und Netz.

Das Archiv wächst mit jedem Abruf. Ausgewertet wird nur, was es wirklich enthält: Jede Antwort nennt den Zeitraum mit Daten, und verglichen wird nur mit einem vollständigen Zeitraum davor.
"""
from collections import Counter
from datetime import date, timedelta

import profil
import risiko

SPANS = (7, 30, 90, 365)
KEEP = {90: '3 Monate', 180: '6 Monate', 400: '13 Monate', 800: '26 Monate', 1830: '5 Jahre'}
DEFAULT_KEEP = 400
REACH = 30  # So viele Tage reicht jeder Abruf zurück, den laufenden mitgezählt.
LEAKS = 'https://www.ransomware.live/'  # Verweis für Vorfälle ohne Pressebericht


def shift(day, days):
    return (date.fromisoformat(day)+timedelta(days=days)).isoformat()


def between(rows, start, end):
    return [r for r in rows if start <= r['day'] <= end]


def update(old, new, lost):
    """Einen Eintrag fortschreiben. Bekanntes weicht nur neuen Angaben, nie einer Lücke: Nach 30 Tagen fehlen die älteren Belege, und der Rest weiß oft weniger.

    lost heißt, dass ein früherer Beleg nicht mehr gespeichert ist. Dann bleibt der stärkste Belegstatus, und die Listen ergänzen sich. Sonst gilt das Neue als Korrektur.
    """
    row = dict(new)
    if lost and risiko.PROOF[new['status']] < risiko.PROOF[old['status']] or new['status'] == old['status'] and new['url'] == LEAKS:
        row.update(status=old['status'], url=old['url'])
    if new['sector'] == 'Unbekannt' or lost and new['sector'] == old['sector'] and old['exact'] and not new['exact']:
        row.update({k: old[k] for k in ('sector', 'branches', 'exact')})
    for field in ('countries', 'groups', 'kinds'):
        if lost or not new[field]:
            row[field] = list({plain(v): v for v in (*old[field], *new[field])}.values())
    return row


def fits(row, chosen):
    """Gehört der Vorfall zur Auswahl? Bei ungenauer Angabe zählt er zur ganzen Familie."""
    return not chosen or bool(set(row['branches']) & set(chosen)) or profil.CRITICAL in chosen and row['sector'] in profil.SUPPLY


def change(now, before):
    return dict(now=now, before=before, percent=round(100*(now/before-1)) if before else None)


def gaps(days, end):
    """Tage ohne Daten. days sind die Tage mit Tageswert, jeder deckt auch die 29 Tage davor ab.

    Vor dem ersten Tageswert ist keine Lücke bekannt. Der laufende Tag zählt nicht, sonst fehlte jeden Morgen bis zum ersten Abruf der Vergleich."""
    days, found = sorted(days), set()
    for before, after in zip(days, [*(shift(d, 1-REACH) for d in days[1:]), end]):
        day = shift(before, 1)
        while day < after:
            found.add(day)
            day = shift(day, 1)
    return found


def sparse(missing, start, end):
    """Fehlen Daten für mehr als jeden zehnten Tag, sagt ein Vergleich mehr über die Lücke als über die Lage."""
    return 10*sum(start <= d <= end for d in missing) > (date.fromisoformat(end)-date.fromisoformat(start)).days+1


def activity(rows, end, since, missing=()):
    """Die letzten sieben Tage gegen den Wochenschnitt davor. Ohne zwei Wochen Vergleich, mit weniger als fünf Vorfällen oder zu vielen Tagen ohne Daten gibt es keine Aussage."""
    week = shift(end, -6)
    start = max(since, shift(end, -90))
    days = (date.fromisoformat(week)-date.fromisoformat(start)).days
    now, before = len(between(rows, week, end)), len(between(rows, start, shift(week, -1)))
    patchy = days >= 14 and (sparse(missing, week, end) or sparse(missing, start, shift(week, -1)))
    if days < 14 or now+before < 5 or patchy:
        return dict(step=0, level='Zu wenige Daten', now=now, usual=None, days=max(0, days), sparse=patchy)
    usual = before*7/days
    ratio = now/usual if usual else 9
    step, level = (4, 'Stark erhöht') if ratio >= 2 else (3, 'Erhöht') if ratio >= 1.3 else (1, 'Ruhiger als üblich') if ratio <= .7 else (2, 'Wie üblich')
    return dict(step=step, level=level, now=now, usual=round(usual, 1), days=days, sparse=False)


def radar(rows, chosen, span, since, end, days=()):
    """rows: Vorfälle aus dem Archiv. since ist der erste Tag, für den es Daten gibt, days sind die Tage mit Tageswert."""
    wanted = shift(end, 1-span)
    start = max(wanted, since)
    length = (date.fromisoformat(end)-date.fromisoformat(start)).days+1
    earlier = shift(start, -length)
    missing, comparable = gaps(days, end), start == wanted and earlier >= since
    patchy = comparable and (sparse(missing, start, end) or sparse(missing, earlier, shift(start, -1)))
    comparable = comparable and not patchy
    mine = [r for r in rows if fits(r, chosen)]
    now, before = between(mine, start, end), between(mine, earlier, shift(start, -1)) if comparable else []
    count = lambda rows, field: Counter(v for r in rows for v in r[field] if v)
    groups, kinds, old_groups, old_kinds = count(now, 'groups'), count(now, 'kinds'), count(before, 'groups'), count(before, 'kinds')
    table = lambda new, old, most: [dict(name=n, **change(c, old[n] if comparable else None)) for n, c in new.most_common(most)]
    notable = []
    if comparable:
        for what, new, old in (('Angriffsart', kinds, old_kinds), ('Gruppe', groups, old_groups)):
            notable += [dict(what=what, name=n, now=c, before=old[n]) for n, c in new.items() if c >= 5 and c >= 2*max(1, old[n])]
    compared = []
    for name, (sector, _) in profil.BRANCHES.items():
        part = [r for r in rows if name in r['branches'] and (r['exact'] or profil.BRANCHES[name][1] is None)]
        compared.append(dict(name=name, **change(len(between(part, start, end)), len(between(part, earlier, shift(start, -1))) if comparable else None)))
    # Lange Zeiträume je Woche, sonst je Tag.
    step = 7 if length > 92 else 1
    marks = [shift(end, -step*n) for n in range((length-1)//step, -1, -1)]
    series = [dict(day=m, sure=sum(r['status'] != 'behauptet' for r in part), claimed=sum(r['status'] == 'behauptet' for r in part)) for m in marks for part in [between(now, shift(m, 1-step), m)]]
    states = Counter(r['status'] for r in now)
    return dict(span=span, start=start, end=end, since=since, complete=start == wanted, comparable=comparable, sparse=patchy, total=change(len(now), len(before) if comparable else None), states=states, activity=activity(mine, end, since, missing),
                groups=table(groups, old_groups, 10), kinds=table(kinds, old_kinds, 10), countries=Counter(c for r in now for c in r['countries']).most_common(12), unknown=sum(not r['countries'] for r in now),
                victims=[{k: r[k] for k in ('key', 'title', 'day', 'status', 'groups', 'countries', 'branches', 'url', 'headline')} for r in sorted(now, key=lambda r: (r['day'], r['key']), reverse=True)[:30]],
                notable=sorted(notable, key=lambda n: -n['now'])[:6], sectors=sorted(compared, key=lambda c: -c['now']), series=series, step=step)


# --- Angreifergruppen -----------------------------------------------------

def plain(name):
    """Schreibweisen derselben Gruppe: „Black Basta“ und „blackbasta“."""
    return ''.join(c for c in name.casefold() if c.isalnum())


def merged(rows, aliases):
    """{Schlüssel: Vorfälle}. aliases ordnet eine Schreibweise einer anderen zu, das ist eine Entscheidung der Nutzer und kein Befund der Quellen."""
    found = {}
    for r in rows:
        for key in {aliases.get(plain(g), plain(g)) for g in r['groups'] if plain(g)}:
            found.setdefault(key, []).append(r)
    return found


def actors(rows, aliases, end):
    month, result = shift(end, -29), []
    for key, mine in merged(rows, aliases).items():
        names = Counter(g for r in mine for g in r['groups'] if aliases.get(plain(g), plain(g)) == key)
        result.append(dict(key=key, name=names.most_common(1)[0][0], month=len(between(mine, month, end)), total=len(mine), sure=sum(r['status'] != 'behauptet' for r in mine), last=max(r['day'] for r in mine)))
    return sorted(result, key=lambda a: (-a['month'], -a['total'], a['name']))


def actor(rows, aliases, key, since, end):
    """Profil einer Gruppe aus dem Archiv. Jede Verteilung nennt, wie viele Fälle belegt sind."""
    mine = merged(rows, aliases).get(key)
    if not mine:
        raise LookupError('Zu dieser Gruppe liegen keine Vorfälle vor')
    names = Counter(g for r in mine for g in r['groups'] if aliases.get(plain(g), plain(g)) == key)
    share = lambda field: [dict(name=n, now=c, sure=sum(n in r[field] and r['status'] != 'behauptet' for r in mine)) for n, c in Counter(v for r in mine for v in set(r[field])).most_common(8)]
    length = (date.fromisoformat(end)-date.fromisoformat(since)).days+1
    step = 7 if length > 92 else 1
    marks = [shift(end, -step*n) for n in range((length-1)//step, -1, -1)]
    # Bei ungenauer Branche zählt die grobe, sonst stünden Banken und Versicherungen gleich oft da, obwohl nichts davon belegt ist.
    sectors = Counter(b for r in mine for b in (r['branches'] if r['exact'] else [r['sector']]))
    return dict(key=key, name=names.most_common(1)[0][0], names=[n for n, _ in names.most_common()], since=since, end=end, first=min(r['day'] for r in mine), last=max(r['day'] for r in mine), total=len(mine), states=Counter(r['status'] for r in mine),
                sectors=[dict(name=n, now=c) for n, c in sectors.most_common(8)], countries=Counter(c for r in mine for c in r['countries']).most_common(12), kinds=share('kinds'), step=step,
                series=[dict(day=m, sure=sum(r['status'] != 'behauptet' for r in part), claimed=sum(r['status'] == 'behauptet' for r in part)) for m in marks for part in [between(mine, shift(m, 1-step), m)]],
                cases=[{k: r[k] for k in ('key', 'title', 'day', 'status', 'countries', 'branches', 'sector', 'exact', 'url')} for r in sorted(mine, key=lambda r: (r['day'], r['key']), reverse=True)[:60]])
