#!/bin/bash
# Prüft ein fertiges DMG: macos/pruefen.sh DATEI.dmg
# Signatur, Start des Servers aus der App ohne Schreibrecht, Antwort, Sicherung und Ende mit der App. Eigene Daten bleiben unberührt.
set -euo pipefail

ORT=$(mktemp -d) DATEN=$(mktemp -d)
hdiutil attach -quiet -readonly -nobrowse -mountpoint "$ORT" "$1"
# Kurz nach dem Ende der App hält macOS das Image manchmal noch fest. Das Ergebnis der Prüfung bleibt davon unberührt, in beide Richtungen.
auswerfen() {
  local ergebnis=$?
  for _ in $(seq 10); do hdiutil detach -quiet "$ORT" && return "$ergebnis"; sleep 1; done
  hdiutil detach -quiet -force "$ORT" || echo "Das Disk-Image ließ sich nicht auswerfen: $ORT"
  return "$ergebnis"
}
trap 'auswerfen' EXIT
APP="$ORT/DarkPulse.app" INNEN="$ORT/DarkPulse.app/Contents/Resources"
codesign --verify --deep --strict "$APP"
for datei in "$APP/Contents/MacOS/DarkPulse" "$INNEN/python/bin/python3" "$INNEN"/python/lib/python*/site-packages/sqlcipher3/*.so; do
  [ "$(lipo -archs "$datei" | tr ' ' '\n' | sort | xargs)" = "arm64 x86_64" ] || { echo "Nicht für beide Prozessoren: $datei"; exit 1; }
done

export LAGEBILD_DATA="$DATEN/daten" LAGEBILD_KEY_FILE="$DATEN/schluessel/datenbank.key" LAGEBILD_INTERVAL=0
lagebild() { "$INNEN/python/bin/python3" -E -s -B -u "$INNEN/start.py" "$@"; }

# Wie die App: Die Standardeingabe bleibt offen, solange der Server laufen soll.
mkfifo "$DATEN/eingabe"
lagebild < "$DATEN/eingabe" > "$DATEN/protokoll" 2>&1 & SERVER=$!
exec 3> "$DATEN/eingabe"
for _ in $(seq 60); do grep -q '^http://' "$DATEN/protokoll" && break; sleep 0.5; done
ADRESSE=$(grep -m1 '^http://' "$DATEN/protokoll") || { cat "$DATEN/protokoll"; exit 1; }
curl -fsS "$ADRESSE/health"
curl -fsS "$ADRESSE/" | grep -q 'login.js'
lagebild sicherung "$DATEN/sicherung.sqlite"
exec 3>&-
for _ in $(seq 20); do kill -0 "$SERVER" 2>/dev/null || break; sleep 0.5; done
if kill -0 "$SERVER" 2>/dev/null; then echo "Der Server läuft nach dem Ende der App weiter"; kill -9 "$SERVER"; exit 1; fi

# Das Fenster selbst: Die App muss starten, ihren Server mitbringen und sich beenden lassen.
"$APP/Contents/MacOS/DarkPulse" & FENSTER=$!
for _ in $(seq 60); do pgrep -P "$FENSTER" > /dev/null && break; sleep 0.5; done
KIND=$(pgrep -P "$FENSTER") || { echo "Die App hat keinen Server gestartet"; exit 1; }
sleep 3
kill -9 "$FENSTER"  # Der härteste Fall, ein Absturz
for _ in $(seq 20); do kill -0 "$KIND" 2>/dev/null || break; sleep 0.5; done
if kill -0 "$KIND" 2>/dev/null; then echo "Der Server überlebt einen Absturz der App"; exit 1; fi
echo "In Ordnung: $(basename "$1") auf $(uname -m)"
