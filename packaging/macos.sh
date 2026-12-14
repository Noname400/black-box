#!/bin/bash
set -euo pipefail
version=${1:?version}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
app="$work/image/Black Box.app"
res="$app/Contents/Resources"
mkdir -p "$work/image" "$work/BlackBox.iconset" dist
osacompile -o "$app" -e 'set binary to POSIX path of (path to resource "blackbox")' -e 'do shell script "/usr/bin/open -a Terminal " & quoted form of binary'
lipo -create target/{,x86_64-apple-darwin/}release/blackbox -output "$res/blackbox"
for arch in arm64 x86_64; do
  lipo "$res/blackbox" -verify_arch "$arch"
  lipo "$app/Contents/MacOS/applet" -verify_arch "$arch"
done
for size in 16 32 128 256 512; do
  for scale in 1 2; do
    suffix=''; if [[ $scale == 2 ]]; then suffix=@2x; fi
    sips -Z $((size*scale)) packaging/blackbox.png --out "$work/BlackBox.iconset/icon_${size}x${size}${suffix}.png" >/dev/null
  done
done
iconutil -c icns "$work/BlackBox.iconset" -o "$res/BlackBox.icns"
plist="$app/Contents/Info.plist"
plutil -replace CFBundleIconFile -string BlackBox.icns "$plist"
plutil -replace CFBundleIdentifier -string com.github.noname400.blackbox "$plist"
plutil -replace CFBundleShortVersionString -string "$version" "$plist"
plutil -replace CFBundleVersion -string "$version" "$plist"
codesign --force -s - "$res/blackbox"
codesign --force -s - "$app"
codesign --verify --deep --strict "$app"
ln -s /Applications "$work/image/Applications"
hdiutil create -ov -volname 'Black Box' -srcfolder "$work/image" -format UDZO dist/BlackBox.dmg
hdiutil verify dist/BlackBox.dmg
hdiutil attach -readonly -nobrowse -mountpoint "$work/mount" dist/BlackBox.dmg
trap 'hdiutil detach "$work/mount" && rm -rf "$work"' EXIT
test "$("$work/mount/Black Box.app/Contents/Resources/blackbox" --version)" = "blackbox $version"
tar czf dist/blackbox-macos-universal.tar.gz -C "$res" blackbox
