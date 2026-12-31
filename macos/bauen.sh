#!/bin/bash
# Baut DarkPulse.app und das DMG für Apple-Chips und Intel: macos/bauen.sh [VERSION]
#
# Nötig sind nur die Command Line Tools (xcode-select --install) und Internet. Python und SQLCipher kommen fertig aus dem Netz,
# beide mit festgelegter Prüfsumme. Ergebnis: dist/DarkPulse-VERSION-macos.dmg
#
# Ohne Angabe wird nur für diesen Rechner signiert (ad hoc). SIGN_IDENTITY="Developer ID Application: …" signiert für andere.
set -euo pipefail
cd "$(dirname "$0")/.."

PYTHON=3.15.3 STAND=20261215 MINDESTENS=13.0
SUMME_arm64=84b278fa787bc1df60ca98b94e717170ac663718e63e0babaa5777d152578646
SUMME_x86_64=db6b7cd50c3ef04829f2d188d1ca78c4c3a5779f3dc9818229d83d08686ad198
VERSION="${1:-$(cat VERSION)}"
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] || { echo "Ungültige Version: $VERSION"; exit 1; }
SIGN_IDENTITY="${SIGN_IDENTITY:--}"
KURZ="${PYTHON%.*}" LADEN="${DARKPULSE_DOWNLOADS:-dist/downloads}"

BAU=$(mktemp -d)  # Bleibt zum Ausprobieren liegen, macOS räumt den Ordner selbst auf.
APP="$BAU/DarkPulse.app" INHALT="$BAU/DarkPulse.app/Contents"
mkdir -p "$LADEN" "$INHALT/MacOS" "$INHALT/Resources/lagebild"

echo "== Python $PYTHON"
hole() { # Architektur, Bezeichnung in der Datei
  local datei="$LADEN/cpython-$PYTHON+$STAND-$2-apple-darwin-install_only_stripped.tar.gz" summe="SUMME_$1"
  # Erst unter anderem Namen, sonst bliebe nach einem Abbruch eine halbe Datei liegen.
  [ -f "$datei" ] || { curl -fsSL --retry 3 -o "$datei.teil" "https://github.com/astral-sh/python-build-standalone/releases/download/$STAND/$(basename "${datei/+/%2B}")" && mv "$datei.teil" "$datei"; }
  echo "${!summe}  $datei" | shasum -a 256 -c -
  mkdir "$BAU/$1"
  # Nur, was der Server braucht: ohne Tk, Paketverwaltung, Übungsdateien und die Bibliothek zum Einbetten.
  tar -xzf "$datei" -C "$BAU/$1" --exclude '*/lib-dynload/_tkinter*' --exclude '*/lib-dynload/_xx*' --exclude '*/lib-dynload/xx*' \
    --exclude '*/ensurepip' --exclude '*/idlelib' --exclude '*/tkinter' --exclude '*/turtle*' --exclude '*/pydoc_data' --exclude '*/config-*' \
    --exclude '*/site-packages' "python/bin/python$KURZ" "python/lib/python$KURZ"
}
hole arm64 aarch64
hole x86_64 x86_64
# Ein Programm für beide: Python-Dateien sind gleich, nur ausführbare Dateien werden zusammengefügt.
ZIEL="$INHALT/Resources/python" LIB="$INHALT/Resources/python/lib/python$KURZ"
mkdir -p "$ZIEL/bin" "$ZIEL/lib"
lipo -create "$BAU/arm64/python/bin/python$KURZ" "$BAU/x86_64/python/bin/python$KURZ" -output "$ZIEL/bin/python3"
cp -R "$BAU/arm64/python/lib/python$KURZ" "$LIB"
for datei in "$LIB"/lib-dynload/*.so; do
  lipo -create "$datei" "$BAU/x86_64/python/lib/python$KURZ/lib-dynload/$(basename "$datei")" -output "$BAU/beide.so"
  mv "$BAU/beide.so" "$datei"
done

echo "== SQLCipher"
python3 -m pip download --quiet --disable-pip-version-check --no-deps --only-binary :all: --require-hashes --implementation cp \
  --python-version "$KURZ" --abi "cp${KURZ/./}" --platform macosx_10_15_universal2 -d "$BAU/rad" -r requirements.txt
unzip -q "$BAU"/rad/*.whl -d "$LIB/site-packages"

echo "== Lagebild $VERSION"
# Dieselbe Liste wie für das Image: .dockerignore nennt alle Programmdateien.
sed -n 's/^!//p' .dockerignore | while read -r datei; do cp -R "$datei" "$INHALT/Resources/lagebild/"; done
echo "$VERSION" > "$INHALT/Resources/lagebild/VERSION"
cp macos/start.py macos/LIZENZEN.txt "$INHALT/Resources/"
cp LICENSE "$INHALT/Resources/LICENSE.txt"
cp macos/DarkPulse.icns "$INHALT/Resources/"
# Vorab übersetzt, weil die App sich nicht selbst verändern darf. Die Fassung hängt nicht an Zeitstempeln, die beim Kopieren wechseln.
"$ZIEL/bin/python3" -I -m compileall -q -j 0 --invalidation-mode unchecked-hash "$LIB" "$INHALT/Resources/lagebild"
sed "s/__VERSION__/$VERSION/" macos/Info.plist > "$INHALT/Info.plist"

echo "== Programm"
mkdir "$BAU/quelle"
cp macos/DarkPulse.swift "$BAU/quelle/main.swift"
cp macos/Update.swift "$BAU/quelle/"
uebersetze() { swiftc -O -swift-version 5 -target "$1-apple-macos$MINDESTENS" -o "$BAU/programm-$1" "$BAU"/quelle/*.swift; }
uebersetze x86_64 & NEBENBEI=$!
uebersetze arm64
wait "$NEBENBEI"
lipo -create "$BAU"/programm-* -output "$INHALT/MacOS/DarkPulse"

echo "== Signatur"
ART=(--force --sign "$SIGN_IDENTITY")
[ "$SIGN_IDENTITY" = - ] || ART+=(--options runtime --timestamp)
# Von innen nach außen, zuletzt die App als Ganzes.
find "$INHALT/Resources" -name '*.so' -print0 | xargs -0 codesign "${ART[@]}"
codesign "${ART[@]}" "$ZIEL/bin/python3"
codesign "${ART[@]}" "$APP"
codesign --verify --deep --strict "$APP"

echo "== DMG"
mkdir -p dist "$BAU/dmg"
ditto "$APP" "$BAU/dmg/DarkPulse.app"
ln -s /Applications "$BAU/dmg/Applications"
hdiutil create -quiet -volname DarkPulse -srcfolder "$BAU/dmg" -ov -format ULFO "dist/DarkPulse-$VERSION-macos.dmg"
[ "$SIGN_IDENTITY" = - ] || codesign --force --sign "$SIGN_IDENTITY" --timestamp "dist/DarkPulse-$VERSION-macos.dmg"
(cd dist && shasum -a 256 "DarkPulse-$VERSION-macos.dmg" | tee "DarkPulse-$VERSION-macos.dmg.sha256")
du -sh "$APP" "dist/DarkPulse-$VERSION-macos.dmg"
echo "Zum Ausprobieren: open $APP"
