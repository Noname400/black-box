#!/bin/bash
set -euo pipefail
version=${1:?version}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
root="$work/root"
mkdir -p dist
install -Dm755 target/release/blackbox "$root/usr/bin/blackbox-vault"
install -Dm644 packaging/blackbox.desktop "$root/usr/share/applications/blackbox-vault.desktop"
install -Dm644 packaging/blackbox.png "$root/usr/share/icons/hicolor/1024x1024/apps/blackbox-vault.png"
install -Dm644 LICENSE "$root/usr/share/doc/blackbox-vault/copyright"
tar czf dist/blackbox-linux-x86_64.tar.gz -C target/release blackbox
mkdir "$root/DEBIAN"
cat > "$root/DEBIAN/control" <<EOF
Package: blackbox-vault
Version: $version
Architecture: amd64
Maintainer: Noname400 <Noname400@users.noreply.github.com>
Description: Black Box encrypted terminal vault
Depends: libc6 (>= 2.35), libgcc-s1
EOF
dpkg-deb --root-owner-group --build "$root" dist/blackbox-amd64.deb
dpkg-deb -x dist/blackbox-amd64.deb "$work/deb"
test "$("$work/deb/usr/bin/blackbox-vault" --version)" = "blackbox $version"
cat > "$work/blackbox-vault.spec" <<EOF
Name: blackbox-vault
Version: $version
Release: 1
Summary: Black Box encrypted terminal vault
License: MIT
%description
Encrypted terminal vault and password generator.
%install
mkdir -p %{buildroot}
cp -a "$root/usr" %{buildroot}/usr
%files
/usr/bin/blackbox-vault
/usr/share/applications/blackbox-vault.desktop
/usr/share/icons/hicolor/1024x1024/apps/blackbox-vault.png
/usr/share/doc/blackbox-vault/copyright
EOF
rpmbuild --define "_topdir $work/rpm" --define 'debug_package %{nil}' -bb "$work/blackbox-vault.spec"
cp "$work"/rpm/RPMS/x86_64/blackbox-vault-*.rpm dist/blackbox-x86_64.rpm
rpm -K dist/blackbox-x86_64.rpm
mkdir "$work/check"
(cd "$work/check" && rpm2cpio "$OLDPWD/dist/blackbox-x86_64.rpm" | cpio -id)
test "$("$work/check/usr/bin/blackbox-vault" --version)" = "blackbox $version"
mkdir "$work/app"
cp "$root/usr/share/applications/blackbox-vault.desktop" "$work/app/"
cp "$root/usr/share/icons/hicolor/1024x1024/apps/blackbox-vault.png" "$work/app/"
cp -a "$root/usr" "$work/app/"
ln -s usr/bin/blackbox-vault "$work/app/AppRun"
curl -fsSL --retry 3 https://github.com/AppImage/type2-runtime/releases/download/20251108/runtime-x86_64 -o "$work/runtime"
echo "2fca8b443c92510f1483a883f60061ad09b46b978b2631c807cd873a47ec260d  $work/runtime" | sha256sum -c -
mksquashfs "$work/app" "$work/image" -root-owned -noappend -comp gzip
image=dist/blackbox-x86_64.AppImage
cat "$work/runtime" "$work/image" > "$image"
chmod +x "$image"
test "$("$image" --appimage-extract-and-run --version)" = "blackbox $version"
