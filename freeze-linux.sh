#!/bin/sh
set -eu
base="$(pwd)"
out="$1"
stage="$(mktemp -d)"
trap 'rm -r -- "$stage"' EXIT HUP INT TERM
python -c 'from PIL import Image; Image.open("pdf-ukep.ico").save("pdf-ukep.png")'
python -m PyInstaller --noconfirm --onedir --windowed --name pdf-ukep \
  --add-data "$base/pdf-ukep.png:." --distpath "$out" --workpath "$stage/work" \
  --specpath "$stage" "$base/app.py"

