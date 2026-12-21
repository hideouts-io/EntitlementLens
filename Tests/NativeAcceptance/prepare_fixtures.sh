#!/bin/bash
# The caller provides an empty private run directory. Never use installed apps as fixtures.
set -euo pipefail
umask 077
cd "$1"
mkdir Fixtures
mkdir -p Fixtures/Selected Fixtures/Apps/Malformed.app/Contents

# Build and sign our own harmless two-architecture test binary. The test only reads it.
printf 'int main(void) { return 0; }\n' > fixture.c
/usr/bin/xcrun --sdk macosx clang -arch arm64 -arch x86_64 -mmacosx-version-min=14.0 fixture.c -o Fixture
/usr/bin/plutil -create xml1 fixture.entitlements
/usr/bin/plutil -insert 'com\.apple\.security\.app-sandbox' -bool YES fixture.entitlements
/usr/bin/codesign --force --sign - --timestamp=none --identifier io.hideouts.fixture \
    --entitlements fixture.entitlements Fixture
/usr/bin/codesign --verify --strict --all-architectures Fixture

cp Fixture Fixtures/Selected/SelectedExecutable.universal
cp Fixture Fixtures/Selected/UnselectedSibling.universal
cp Fixture Fixtures/Apps/UnselectedSibling.universal
ln -s "$PWD/Fixtures/Selected/SelectedExecutable.universal" Fixtures/selected-symlink
printf 'Unsupported controlled input.\n' > Fixtures/unsupported.txt
malformed=Fixtures/Apps/Malformed.app/Contents/Info.plist
/usr/bin/plutil -create xml1 "$malformed"
/usr/bin/plutil -insert CFBundlePackageType -string APPL "$malformed"
/usr/bin/plutil -insert CFBundleExecutable -string MissingExecutable "$malformed"

resources=Fixtures/Apps/StopFixture.app/Contents/Resources
mkdir -p "$resources"
for ((i = 0; i < 4000; i++)); do
    printf -v label 'item-%04d' "$i"
    printf '%s\n' '<?xml version="1.0" encoding="UTF-8"?>' \
        '<plist version="1.0"><dict><key>ControlledFixture</key><true/>' \
        "<key>Label</key><string>io.hideouts.fixture.$label</string></dict></plist>" \
        > "$resources/$label.plist"
done

for name in SelectedFixture StopFixture; do
    bundle="Fixtures/Apps/$name.app"
    mkdir -p "$bundle/Contents/MacOS"
    cp Fixture "$bundle/Contents/MacOS/Fixture"
    info="$bundle/Contents/Info.plist"
    /usr/bin/plutil -create xml1 "$info"
    /usr/bin/plutil -insert CFBundleName -string "$name" "$info"
    /usr/bin/plutil -insert CFBundleIdentifier -string "io.hideouts.fixture.$name" "$info"
    /usr/bin/plutil -insert CFBundleExecutable -string Fixture "$info"
    /usr/bin/plutil -insert CFBundlePackageType -string APPL "$info"
    /usr/bin/plutil -insert CFBundleVersion -string 1 "$info"
    /usr/bin/codesign --force --sign - --timestamp=none --entitlements fixture.entitlements "$bundle"
    /usr/bin/codesign --verify --deep --strict --all-architectures "$bundle"
done

# The second version declares one additional capability on both architectures.
cp fixture.entitlements updated.entitlements
/usr/bin/plutil -insert 'com\.apple\.security\.network\.client' -bool YES updated.entitlements
updated=Fixtures/Selected/Updated.universal
cp Fixture "$updated"
/usr/bin/codesign --force --sign - --timestamp=none --identifier io.hideouts.fixture \
    --entitlements updated.entitlements "$updated"
/usr/bin/codesign --verify --strict --all-architectures "$updated"

# Change only the nested helper's declarations. Sign each enclosing bundle after adding its helper.
for version in Before After; do
    app="Fixtures/Apps/$version.app"
    cp -R Fixtures/Apps/SelectedFixture.app "$app"
    mkdir "$app/Contents/Helpers"
    if [[ "$version" == Before ]]; then
        cp Fixture "$app/Contents/Helpers/Sync"
    else
        cp Fixtures/Selected/Updated.universal "$app/Contents/Helpers/Sync"
    fi
    /usr/bin/codesign --force --sign - --timestamp=none --entitlements fixture.entitlements "$app"
    /usr/bin/codesign --verify --strict --deep --all-architectures "$app"
done
