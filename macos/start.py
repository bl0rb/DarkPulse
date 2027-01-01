"""Start von Lagebild in der macOS-App. Legt fest, wo Daten und Schlüssel liegen, und übergibt an app.py.

Ohne Angabe startet der Server für das Fenster der App. „passwort“ und „sicherung ZIEL“ arbeiten wie bei app.py.
Läuft mit dem Python aus der App, unter Resources/python.
"""
import errno
import os
import signal
import socket
import sys
import threading
from pathlib import Path

# Eigener Bereich, damit die App neben Docker oder Start.command läuft. Der Port bleibt möglichst gleich,
# denn das Fenster merkt sich Design und Sprache je Adresse.
PORTS = range(64412, 64422)


def usable(family, address, port):
    try:
        with socket.socket(family) as probe:
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)  # Wie der Server selbst, sonst stört ein eben beendeter.
            probe.bind((address, port))
    except OSError as exc:
        return exc.errno in (errno.EADDRNOTAVAIL, errno.EAFNOSUPPORT)  # Ohne IPv6 kann dort auch niemand lauschen.
    return True


def free_port():
    for port in PORTS:
        # Das Fenster fragt „localhost“, deshalb darf auch unter ::1 niemand anderes antworten.
        if usable(socket.AF_INET, '127.0.0.1', port) and (not socket.has_ipv6 or usable(socket.AF_INET6, '::1', port)):
            return port
    sys.exit('Alle Ports von {} bis {} sind belegt'.format(PORTS[0], PORTS[-1]))


def end_with_window():
    """Die App hält die Standardeingabe offen. Endet sie, auch durch einen Absturz, endet der Server mit."""
    try:
        while os.read(0, 4096):
            pass
    except OSError:
        pass
    os.kill(os.getpid(), signal.SIGTERM)


def main(args):
    data = Path(os.environ.setdefault('LAGEBILD_DATA', str(Path.home() / 'Library' / 'Application Support' / 'DarkPulse')))
    data.mkdir(mode=0o700, parents=True, exist_ok=True)
    here = Path(__file__).resolve().parent
    sys.path.insert(0, str(here / 'lagebild' if (here / 'lagebild').is_dir() else here.parent))
    if not args:
        os.environ.update(LAGEBILD_HOST='127.0.0.1', LAGEBILD_PORT=str(free_port()), LAGEBILD_BROWSER='0', LAGEBILD_ALLOWED_HOSTS='',
                          LAGEBILD_VERSIONSCHECK='0')  # Das übernimmt die App selbst, siehe Update.swift.
        threading.Thread(target=end_with_window, daemon=True).start()
    import app
    # Mit diesem Schlüssel weist sich das Fenster der App aus. Er verlässt die Umgebung sofort, damit ihn kein weiteres Programm erbt.
    app.APP_KEY = os.environ.pop('LAGEBILD_APP_SCHLUESSEL', '') if not args else ''
    app.COOKIE = 'darkpulse_'  # Im selben Browser bleibt so auch ein Lagebild aus Docker angemeldet.
    app.run(args)


if __name__ == '__main__':
    main(sys.argv[1:])
