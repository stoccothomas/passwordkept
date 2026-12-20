#!/bin/bash
# Passwordkept - password manager
# Original project by Thomas Stocco
# SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)
#
# Builds the downloadable packages in dist/: self-contained, nothing else to install.
#   Windows: one .exe   macOS: a .app in a zip (Apple Silicon and Intel)   Linux: a tar.gz
# Run on a Mac (the macOS bundle is ad-hoc signed with codesign).
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$(pwd)
VERSION=$(sed -n 's#.*<Version>\(.*\)</Version>.*#\1#p' src/Vault.App/Vault.App.csproj)
DIST="$ROOT/dist"
WORK="$DIST/work"
rm -rf "$DIST"; mkdir -p "$WORK"

if [ -n "$(git status --porcelain -- src)" ]; then
  echo "Uncommitted changes in src/: commit them before packaging." >&2
  exit 1
fi

publish() { # rid, output
  dotnet publish src/Vault.App/Vault.App.csproj -c Release -r "$1" --self-contained true \
    -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true \
    -p:DebugType=none -p:GenerateDocumentationFile=false -o "$2" --nologo -v quiet
}

# Windows
publish win-x64 "$WORK/win"
cp "$WORK/win/Passwordkept.exe" "$DIST/Passwordkept-Windows.exe"

# macOS
ICONSET="$WORK/Passwordkept.iconset"; mkdir -p "$ICONSET"
for s in 16 32 128 256 512; do
  sips -z $s $s src/Vault.App/Assets/passwordkept.png --out "$ICONSET/icon_${s}x${s}.png" >/dev/null
  d=$((s*2)); sips -z $d $d src/Vault.App/Assets/passwordkept.png --out "$ICONSET/icon_${s}x${s}@2x.png" >/dev/null
done
iconutil -c icns "$ICONSET" -o "$WORK/Passwordkept.icns"
for arch in arm64 x64; do
  label=$([ $arch = arm64 ] && echo "AppleSilicon" || echo "Intel")
  publish osx-$arch "$WORK/osx-$arch"
  BUNDLE="$WORK/mac-$arch/Passwordkept.app"
  mkdir -p "$BUNDLE/Contents/MacOS" "$BUNDLE/Contents/Resources"
  cp -R "$WORK/osx-$arch/." "$BUNDLE/Contents/MacOS/"
  cp "$WORK/Passwordkept.icns" "$BUNDLE/Contents/Resources/"
  cat > "$BUNDLE/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleName</key><string>Passwordkept</string>
  <key>CFBundleDisplayName</key><string>Passwordkept</string>
  <key>CFBundleIdentifier</key><string>it.techteam.passwordkept</string>
  <key>CFBundleVersion</key><string>$VERSION</string>
  <key>CFBundleShortVersionString</key><string>$VERSION</string>
  <key>CFBundleExecutable</key><string>Passwordkept</string>
  <key>CFBundleIconFile</key><string>Passwordkept</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>LSMinimumSystemVersion</key><string>12.0</string>
  <key>NSHighResolutionCapable</key><true/>
  <key>CFBundleDocumentTypes</key><array><dict>
    <key>CFBundleTypeName</key><string>KeePass database</string>
    <key>CFBundleTypeExtensions</key><array><string>kdbx</string></array>
    <key>CFBundleTypeRole</key><string>Editor</string>
  </dict></array>
</dict></plist>
PLIST
  # The licence and the notices of the components travel with every copy (GPL section 4, and the components' licences).
  cp LICENSE LICENSE-ADDITIONAL-TERMS.md THIRD-PARTY-NOTICES.md "$BUNDLE/Contents/Resources/"
  codesign --force --deep -s - "$BUNDLE"
  (cd "$WORK/mac-$arch" && ditto -c -k --keepParent Passwordkept.app "$DIST/Passwordkept-macOS-$label.zip")
done

# Linux
publish linux-x64 "$WORK/linux"
cp LICENSE LICENSE-ADDITIONAL-TERMS.md THIRD-PARTY-NOTICES.md "$WORK/linux/"
tar -czf "$DIST/Passwordkept-Linux.tar.gz" -C "$WORK/linux" Passwordkept LICENSE LICENSE-ADDITIONAL-TERMS.md THIRD-PARTY-NOTICES.md

# Server for Windows (small offices and tests; elsewhere the Docker image): one .exe, data where PK_DATA says.
dotnet publish src/Vault.Server/Vault.Server.csproj -c Release -r win-x64 --self-contained true \
  -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true \
  -p:DebugType=none -p:GenerateDocumentationFile=false -o "$WORK/server-win" --nologo -v quiet
mv "$WORK/server-win/Vault.Server.exe" "$WORK/server-win/Passwordkept-Server.exe"
cp LICENSE LICENSE-ADDITIONAL-TERMS.md THIRD-PARTY-NOTICES.md "$WORK/server-win/"
(cd "$WORK/server-win" && zip -q -r "$DIST/Passwordkept-Server-Windows.zip" .)

rm -rf "$WORK"
(cd "$DIST" && shasum -a 256 * > SHA256SUMS.txt)
# The version goes into the signed list: an older signed release cannot be passed off as a newer one.
echo "# Passwordkept $VERSION" >> "$DIST/SHA256SUMS.txt"
# The signature the program checks before updating itself (src/Vault.Core/Updates/SelfUpdate.cs). The key stays outside
# the repository; without it the packages are made anyway, but Aggiorna refuses them (they can be downloaded by hand).
SIGNING_KEY="${PK_SIGNING_KEY:-$HOME/.config/passwordkept-firma/release.key}"
if [ -f "$SIGNING_KEY" ]; then
  dotnet run packaging/sign-release.cs -- sign "$SIGNING_KEY" "$DIST/SHA256SUMS.txt"
else
  echo "WARNING: no signing key ($SIGNING_KEY): SHA256SUMS.txt not signed, Aggiorna will refuse this release" >&2
fi
ls -lh "$DIST"
