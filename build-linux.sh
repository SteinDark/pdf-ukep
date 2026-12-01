#!/bin/sh
set -eu
cd "$(dirname "$0")"
version=$(python -c 'import updates; print(updates.VERSION)')
case "$version" in *[!0-9.]*|'') exit 2;; esac
base="$PWD"
output="$base/dist-linux"
package="$output/pdf-ukep_${version}_amd64.deb"
stage=$(mktemp -d)
trap 'rm -r -- "$stage"' EXIT HUP INT TERM
test "$(dpkg --print-architecture)" = amd64
mkdir -p "$output"
python -c 'from PIL import Image; Image.open("pdf-ukep.ico").save("pdf-ukep.png")'
python -m PyInstaller --noconfirm --onedir --windowed --name pdf-ukep \
  --add-data "$base/pdf-ukep.png:." --distpath "$stage/compiled" --workpath "$stage/work" \
  --specpath "$stage" "$base/app.py"
target="$stage/pkg"
install -d "$target/DEBIAN" "$target/opt/pdf-ukep" "$target/usr/bin" \
  "$target/usr/share/applications" "$target/usr/share/icons/hicolor/256x256/apps" \
  "$target/usr/share/doc/pdf-ukep"
cp -a "$stage/compiled/pdf-ukep/." "$target/opt/pdf-ukep/"
# Embedded libraries are built on Ubuntu 22.04; use distro X11/Tk runtime deps.
cat >"$target/DEBIAN/control" <<EOF
Package: pdf-ukep
Version: $version
Architecture: amd64
Maintainer: SteinDark
Section: utils
Priority: optional
Depends: libc6 (>= 2.35), libx11-6, libxext6, libxft2, libxrender1, libxss1, libxau6, libxdmcp6, libfontconfig1, fonts-dejavu-core, xdg-utils
Homepage: https://github.com/SteinDark/pdf-ukep
Description: Sign PDF documents and verify detached electronic signatures
 Keeps embedded signatures where allowed and verifies using CryptoPro CSP.
 CryptoPro is installed separately and is not distributed with this package.
EOF
cat >"$target/usr/bin/pdf-ukep" <<'EOF'
#!/bin/sh
exec /opt/pdf-ukep/pdf-ukep "$@"
EOF
chmod 0755 "$target/usr/bin/pdf-ukep"
cat >"$target/usr/share/applications/pdf-ukep.desktop" <<'EOF'
[Desktop Entry]
Type=Application
Name=PDF-УКЭП
Comment=Подписание и проверка PDF
Exec=/usr/bin/pdf-ukep
Icon=pdf-ukep
Terminal=false
Categories=Office;Utility;
EOF
install -m 0644 pdf-ukep.png "$target/usr/share/icons/hicolor/256x256/apps/pdf-ukep.png"
install -m 0644 README-LINUX.md "$target/usr/share/doc/pdf-ukep/README.md"
dpkg-deb --root-owner-group -Zxz --build "$target" "$package"
receipt="$stage/window.txt"
xvfb-run -a "$stage/compiled/pdf-ukep/pdf-ukep" --update-self-check "$receipt"
test "$(cat "$receipt")" = "$version"
dpkg-deb --info "$package"
sha256sum "$package"

