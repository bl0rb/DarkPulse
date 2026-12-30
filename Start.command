#!/bin/zsh
cd "$(dirname "$0")" || exit 1
# Beim ersten Start, nach einer Änderung von requirements.txt und nach einem Wechsel der Python-Version wird das Paket für die Verschlüsselung eingerichtet.
if ! cmp -s requirements.txt .venv/fertig.txt || ! .venv/bin/python -c 'import sqlcipher3' 2>/dev/null; then
  python3 -m venv --clear .venv || exit 1
  .venv/bin/python -m pip install --quiet --disable-pip-version-check --only-binary :all: --require-hashes -r requirements.txt || exit 1
  cp requirements.txt .venv/fertig.txt
fi
exec .venv/bin/python -B app.py "$@"
