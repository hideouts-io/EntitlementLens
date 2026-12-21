#!/bin/bash
# From a clean checkout on a Mac with full Xcode, reserve the unlocked desktop, then run:
#   /bin/bash script/build_app.sh
#   /bin/bash script/run_native_acceptance.sh
# For harness compilation and fixture checks only, use --preflight. It never launches the app.
# The test copy uses a separate local identity. No helper registration or distribution signing.
set -euo pipefail
umask 077
export LC_ALL=C

fail() {
    printf 'Native acceptance failed. %s\n' "$1" >&2
    exit 1
}

if [[ $# -gt 1 || ( $# -eq 1 && "$1" != --preflight ) ]]; then
    fail "Usage: $0 [--preflight]"
fi

root="$(cd -P "$(dirname "$0")/.." && pwd -P)"
source_dir="$root/Tests/NativeAcceptance"
candidate="$root/dist/EntitlementLens.app"
project=NativeScopedIntake.xcodeproj
scheme=NativeScopedIntake
test_source=NativeScopedIntakeUITests.swift

mkdir -p "$root/.build"
run="$(mktemp -d "$root/.build/native-acceptance.XXXXXXXX")"
printf 'Private test files and results in %s\n' "$run"
printf 'Incomplete\n' > "$run/status"
cd "$run"

if [[ $# -eq 0 ]]; then
    info="$candidate/Contents/Info.plist"
    [[ -f "$info" && ! -L "$candidate" ]] || fail "Package this checkout with script/build_app.sh first."
    /usr/bin/codesign --verify --deep --strict "$candidate"
    revision="$(/usr/bin/plutil -extract EntitlementLensCollectorBuild.source_commit raw -o - "$info")"
    state="$(/usr/bin/plutil -extract EntitlementLensCollectorBuild.state raw -o - "$info")"
    source_state="$(/usr/bin/swift "$root/script/collector_build_snapshot.swift" "$root")"
    [[ "$state" == clean && "$source_state" == "clean|$revision|"* ]] ||
        fail "Build the candidate from the current clean revision before testing."
    printf '%s\n' "$revision" > source-commit

    mkdir Apps
    app=Apps/EntitlementLens.app
    /usr/bin/ditto "$candidate" "$app"
    identity="io.hideouts.EntitlementLens.NativeScopedIntake.$(/usr/bin/uuidgen)"
    /usr/bin/plutil -replace CFBundleIdentifier -string "$identity" "$app/Contents/Info.plist"
    /usr/bin/plutil -replace CFBundleName -string EntitlementLensNativeScopedIntake "$app/Contents/Info.plist"
    /usr/bin/codesign --force --sign - --identifier "$identity" --timestamp=none "$app"
    /usr/bin/codesign --verify --deep --strict "$app"
    /usr/bin/shasum -a 256 "$candidate/Contents/MacOS/EntitlementLens" "$app/Contents/MacOS/EntitlementLens" > binaries.sha256
fi

# Compile a fresh target in the isolated run directory. The UI test locates its inputs via #filePath.
mkdir -p "$project/xcshareddata/xcschemes"
cp "$source_dir/$project/project.pbxproj" "$project/"
cp "$source_dir/$project/xcshareddata/xcschemes/$scheme.xcscheme" "$project/xcshareddata/xcschemes/"
cp "$source_dir/$test_source" .
/usr/bin/shasum -a 256 "$test_source" "$project/project.pbxproj" "$project/xcshareddata/xcschemes/$scheme.xcscheme" > harness.sha256
xcode_args=(-project "$project" -scheme "$scheme" -destination "platform=macOS,arch=$(/usr/bin/uname -m)"
    -derivedDataPath "$run/DerivedData" -parallel-testing-enabled NO)
/usr/bin/xcodebuild build-for-testing "${xcode_args[@]}" -resultBundlePath "$run/Build.xcresult" > build.log 2>&1 ||
    fail "XCTest build failed. See $run/build.log."

/bin/bash "$source_dir/prepare_fixtures.sh" "$run"
# Record every file and symlink, including permissions, timestamps, identity, link targets and file bytes.
snapshot() (
    cd Fixtures || exit 1
    /usr/sbin/mtree -c -n -P -k mode,size,link,time,inode || exit 1
    /usr/bin/find -s . -type f -exec /usr/bin/shasum -a 256 {} +
)

restore_fixtures() {
    local result=$?
    trap - EXIT
    snapshot > after.manifest || result=1
    cmp before.manifest after.manifest || result=1
    /usr/bin/find Fixtures \( -type d -o -type f \) -exec chmod u+w {} + || result=1
    snapshot > restored.manifest || result=1
    cmp original.manifest restored.manifest || result=1
    if [[ "$result" -ne 0 ]]; then
        printf 'Incomplete or failed. Inspect the run logs and fixture manifests in %s\n' "$run" >&2
        exit "$result"
    fi
    printf '%s\n' "$outcome" | tee status
}

# Generated files and directories start owner-writable. Never chmod a symlink or an external input.
readonly_inputs="$(/usr/bin/find Fixtures \( -type d -o -type f \) ! -perm -0200 -print)"
[[ -z "$readonly_inputs" ]] || fail "Generated fixture permissions are unexpected."
snapshot > original.manifest
trap restore_fixtures EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP
/usr/bin/find Fixtures \( -type d -o -type f \) -exec chmod u-w {} +
snapshot > before.manifest
if [[ $# -eq 1 ]]; then
    outcome="Preflight passed. Native tests were not run."
    exit 0
fi

test_class=NativeScopedIntakeUITests/NativeScopedIntakeUITests
/usr/bin/xcodebuild test-without-building "${xcode_args[@]}" \
    -test-timeouts-enabled YES -maximum-test-execution-time-allowance 540 \
    "-only-testing:$test_class/testFullSnapshotDetectsMissingOrSubstitutedFinding" \
    "-only-testing:$test_class/testFileAndAppScopeCancellationErrorsStopAndRecovery" \
    "-only-testing:$test_class/testLiveMainExecutableComparison" \
    "-only-testing:$test_class/testWholeAppComparisonFindsHelperChangeOnce" \
    "-only-testing:$test_class/testSavedScanReopensWithoutOriginal" \
    -resultBundlePath "$run/NativeScopedIntake.xcresult" > native.log 2>&1 || {
    if /usr/bin/grep -Fq 'Native acceptance interrupted.' native.log; then
        printf 'Incomplete. Desktop interruption.\n' > status
        fail "Desktop interruption. Retry on a quiet desktop."
    fi
    fail "XCTest did not finish successfully. See $run/native.log and the result bundle."
}
/usr/bin/xcrun xcresulttool get test-results summary --path "$run/NativeScopedIntake.xcresult" > summary.json
[[ "$(/usr/bin/plutil -extract result raw -o - summary.json)" == Passed &&
   "$(/usr/bin/plutil -extract passedTests raw -o - summary.json)" == 5 &&
   "$(/usr/bin/plutil -extract totalTestCount raw -o - summary.json)" == 5 ]] ||
    fail "All selected native tests must pass without skips."
outcome="Scoped intake, comparison, snapshot checks and fixture integrity passed."
