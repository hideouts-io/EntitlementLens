import CryptoKit
import Darwin
import Foundation
import XCTest

final class NativeScopedIntakeUITests: XCTestCase {
    // The runner copies this target into a fresh private directory alongside its app and fixtures.
    private let directory = URL(fileURLWithPath: #filePath).deletingLastPathComponent().resolvingSymlinksInPath()

    @MainActor
    func testFileAndAppScopeCancellationErrorsStopAndRecovery() throws {
        continueAfterFailure = false
        // XCTest calls this for unexpected UI blocking a requested action. Expected pickers
        // and rejection alerts are direct targets below. Never inspect or dismiss other UI.
        addUIInterruptionMonitor(withDescription: "Stop on an unexpected window") { _ in
            XCTFail("Native acceptance interrupted. Unexpected UI blocked a test action.")
            return false
        }
        let appURL = directory.appendingPathComponent("Apps/EntitlementLens.app")
        let app = XCUIApplication(url: appURL)
        addTeardownBlock { @MainActor () async throws in
            app.terminate()
        }
        let fixtures = directory.appendingPathComponent("Fixtures", isDirectory: true)
        let originals = try fixtureSnapshots(in: fixtures)
        XCTAssertEqual(originals.filter { $0.key.hasPrefix("Apps/StopFixture.app/Contents/Resources/") }.count, 4_000)
        addTeardownBlock { [self] () throws in
            XCTAssertEqual(try fixtureSnapshots(in: fixtures), originals,
                "Native intake must preserve fixture bytes, digest, mode, modification time, and identity.")
        }
        XCTAssertTrue(FileManager.default.fileExists(atPath: appURL.path), "Prepare the isolated committed app bundle before native execution.")
        app.launch()
        app.activate()
        let readinessDeadline = ProcessInfo.processInfo.systemUptime + 10
        let foreground = XCTNSPredicateExpectation(
            predicate: NSPredicate(format: "state == %@", NSNumber(value: XCUIApplication.State.runningForeground.rawValue)),
            object: app)
        let foregroundReady = XCTWaiter.wait(for: [foreground], timeout: 10) == .completed
        if !foregroundReady {
            attachAppHierarchy(app, named: "Scoped intake app not foreground within readiness deadline")
        }
        XCTAssertTrue(foregroundReady, "The test app must own foreground before native input.")
        let initialIntake = app.buttons["scan.choose-file-app"]
        let remainingReadiness = max(0, readinessDeadline - ProcessInfo.processInfo.systemUptime)
        let initialReady = initialIntake.waitForExistence(timeout: remainingReadiness)
        if !initialReady {
            attachAppHierarchy(app, named: "Scoped intake toolbar readiness failure")
        }
        XCTAssertTrue(initialReady)
        requireForeground(in: app)
        attachAppHierarchy(app, named: "Initial app hierarchy before scoped intake click")

        let executable = fixtures.appendingPathComponent("Selected/SelectedExecutable.universal")
        beginIntake(in: app)
        choosePath(executable, in: app)
        awaitStatus("idle", in: app)
        XCTAssertEqual(try value("results.scan-roots", in: app), executable.path)
        XCTAssertEqual(try value("results.retained-count", in: app), "1")
        XCTAssertEqual(try retainedPaths(in: app), [executable.path])
        XCTAssertFalse(scanErrorMessage(in: app).exists)
        attachScreenshot(app, named: "Selected executable is the only retained root")

        // Show all retained records before the bundle checks.
        let showEmpty = element("results.show-empty-skipped", in: app)
        XCTAssertTrue(showEmpty.exists)
        requireForeground(in: app)
        showEmpty.click()

        let selectedApp = fixtures.appendingPathComponent("Apps/SelectedFixture.app", isDirectory: true)
        beginIntake(in: app)
        choosePath(selectedApp, in: app)
        awaitStatus("idle", in: app)
        XCTAssertEqual(try value("results.scan-roots", in: app), selectedApp.path)
        let bundlePaths = try retainedPaths(in: app)
        XCTAssertTrue(bundlePaths.contains(selectedApp.path))
        XCTAssertTrue(bundlePaths.contains(selectedApp.appendingPathComponent("Contents/MacOS/Fixture").path))
        XCTAssertTrue(bundlePaths.allSatisfy { $0 == selectedApp.path || $0.hasPrefix(selectedApp.path + "/") })
        XCTAssertFalse(bundlePaths.contains(fixtures.appendingPathComponent("Apps/UnselectedSibling.universal").path))
        XCTAssertFalse(scanErrorMessage(in: app).exists)
        attachScreenshot(app, named: "Selected application retains only its root and descendants")

        let retainedBundle = try resultSnapshot(in: app)
        beginIntake(in: app)
        cancelPanel(in: app)
        XCTAssertEqual(try resultSnapshot(in: app), retainedBundle, "Picker cancellation must preserve the existing scan.")
        attachScreenshot(app, named: "Picker cancellation preserves the selected app result")

        for (path, milestone) in [
            (fixtures.appendingPathComponent("unsupported.txt"), "Unsupported text is rejected without replacing results"),
            (fixtures.appendingPathComponent("selected-symlink"), "Final symlink is rejected without replacing results"),
            (fixtures.appendingPathComponent("Apps/Malformed.app"), "Malformed application is rejected without replacing results")
        ] {
            beginIntake(in: app)
            choosePath(path, in: app)
            let message = scanErrorMessage(in: app)
            XCTAssertTrue(message.waitForExistence(timeout: 10))
            XCTAssertFalse(try XCTUnwrap(message.value as? String).isEmpty)
            attachScreenshot(app, named: milestone)
            let dismiss = app.buttons["scan.error-dismiss"]
            XCTAssertTrue(dismiss.exists)
            dismiss.click()
            assertDisappeared(message, timeout: 5)
            XCTAssertEqual(try resultSnapshot(in: app), retainedBundle,
                "A rejected intake must not clear or recreate the prior finding identities.")
        }

        let stopApp = fixtures.appendingPathComponent("Apps/StopFixture.app", isDirectory: true)
        try stopWhileCollecting(stopApp, in: app)
        let cancelled = try exportSnapshot(in: app, to: directory.appendingPathComponent("BeforeCancel"))
        XCTAssertGreaterThan(cancelled.retainedCount, 0)
        XCTAssertLessThan(cancelled.retainedCount, 4_003)
        XCTAssertTrue(cancelled.rows.allSatisfy { $0.path == stopApp.path || $0.path.hasPrefix(stopApp.path + "/") })
        attachScreenshot(app, named: "Stop retains scoped partial results with cancelled coverage")

        // This real picker round trip gives cancelled workers an opportunity to complete without a sleep.
        beginIntake(in: app)
        cancelPanel(in: app)
        XCTAssertEqual(try exportSnapshot(in: app, to: directory.appendingPathComponent("AfterCancel")), cancelled,
            "Cancelled retained counts and finding identities must remain stable through later interaction.")

        beginIntake(in: app)
        choosePath(executable, in: app)
        awaitStatus("idle", in: app)
        XCTAssertEqual(try value("results.scan-roots", in: app), executable.path)
        XCTAssertEqual(try value("results.retained-count", in: app), "1")
        XCTAssertEqual(try retainedPaths(in: app), [executable.path])
        XCTAssertFalse(element("results.cancelled-coverage", in: app).exists)
        XCTAssertFalse(scanErrorMessage(in: app).exists)
        attachScreenshot(app, named: "Valid executable scan recovers after rejected and cancelled intake")
    }

    @MainActor
    private func comparisonApplication() -> XCUIApplication {
        continueAfterFailure = false
        addUIInterruptionMonitor(withDescription: "Stop on an unexpected window") { _ in
            XCTFail("Native acceptance interrupted. Unexpected UI blocked a comparison action.")
            return false
        }
        let app = XCUIApplication(url: directory.appendingPathComponent("Apps/EntitlementLens.app"))
        addTeardownBlock { @MainActor () async throws in app.terminate() }
        launchComparison(in: app)
        return app
    }

    @MainActor
    private func launchComparison(in app: XCUIApplication) {
        app.launch()
        app.activate()
        XCTAssertTrue(app.wait(for: .runningForeground, timeout: 10))
        compareAction("compare.show", in: app)
        XCTAssertTrue(app.buttons["compare.choose.A"].waitForExistence(timeout: 5))
        XCTAssertFalse(element("compare.hash.A", in: app).exists)
        XCTAssertFalse(element("compare.hash.B", in: app).exists)
        XCTAssertFalse(app.buttons["compare.swap"].isEnabled)
    }

    @MainActor
    private func compareAction(_ identifier: String, in app: XCUIApplication) {
        let button = app.buttons[identifier]
        XCTAssertTrue(button.waitForExistence(timeout: 5))
        XCTAssertTrue(button.isEnabled && button.isHittable, "Control unavailable: \(identifier)")
        requireForeground(in: app)
        button.click()
    }

    @MainActor
    private func selectComparisonInput(_ url: URL, using identifier: String, in app: XCUIApplication) {
        compareAction(identifier, in: app)
        XCTAssertTrue(app.dialogs["open-panel"].waitForExistence(timeout: 5))
        choosePath(url, in: app)
    }

    @MainActor
    private func awaitComparisonValue(_ identifier: String, matching pattern: String, in app: XCUIApplication) {
        let target = element(identifier, in: app)
        XCTAssertTrue(target.waitForExistence(timeout: 15))
        let expectation = XCTNSPredicateExpectation(predicate: NSPredicate(format: "value MATCHES %@", pattern), object: target)
        XCTAssertEqual(XCTWaiter.wait(for: [expectation], timeout: 10), .completed, "Unexpected result for \(identifier)")
    }

    private func executableDigest(_ url: URL) throws -> String {
        SHA256.hash(data: try Data(contentsOf: url)).map { String(format: "%02x", $0) }.joined()
    }

    @MainActor
    func testLiveMainExecutableComparison() throws {
        let fixtures = directory.appendingPathComponent("Fixtures")
        let original = fixtures.appendingPathComponent("Selected/SelectedExecutable.universal")
        let update = fixtures.appendingPathComponent("Selected/Updated.universal")
        let firstHash = try executableDigest(original)
        let secondHash = try executableDigest(update)
        XCTAssertNotEqual(firstHash, secondHash)
        let slot = directory.appendingPathComponent("LiveInput.universal")
        try FileManager.default.copyItem(at: original, to: slot)
        let app = comparisonApplication()
        selectComparisonInput(slot, using: "compare.choose.A", in: app)
        awaitComparisonValue("compare.hash.A", matching: firstHash, in: app)
        compareAction("compare.choose.B", in: app)
        XCTAssertTrue(app.dialogs["open-panel"].waitForExistence(timeout: 5))
        cancelPanel(in: app)
        XCTAssertEqual(try value("compare.hash.A", in: app), firstHash)
        XCTAssertFalse(element("compare.hash.B", in: app).exists)

        // Replace only the disposable copy. A must still describe the previous bytes.
        try FileManager.default.moveItem(at: slot, to: directory.appendingPathComponent("Previous.universal"))
        try FileManager.default.copyItem(at: update, to: slot)
        selectComparisonInput(slot, using: "compare.choose.B", in: app)
        awaitComparisonValue("compare.hash.B", matching: secondHash, in: app)
        XCTAssertEqual(try value("compare.hash.A", in: app), firstHash)
        XCTAssertTrue(element("compare.report.exclusions", in: app).exists)
        awaitComparisonValue("compare.summary..", matching: "^[1-9][0-9]* added · 0 removed · 0 changed .*", in: app)
        attachScreenshot(app, named: "Same path, different signed evidence")
        compareAction("compare.swap", in: app)
        awaitComparisonValue("compare.hash.A", matching: secondHash, in: app)
        XCTAssertEqual(try value("compare.hash.B", in: app), firstHash)
        awaitComparisonValue("compare.summary..", matching: "^0 added · [1-9][0-9]* removed · 0 changed .*", in: app)
        let prior = try value("compare.summary..", in: app)
        selectComparisonInput(fixtures.appendingPathComponent("unsupported.txt"), using: "compare.choose.B", in: app)
        XCTAssertTrue(element("compare.error", in: app).waitForExistence(timeout: 10))
        XCTAssertEqual(try value("compare.hash.A", in: app), secondHash)
        XCTAssertEqual(try value("compare.hash.B", in: app), firstHash)
        XCTAssertEqual(try value("compare.summary..", in: app), prior)
        XCTAssertEqual(try executableDigest(slot), secondHash)
        app.terminate()
        launchComparison(in: app)
    }

    @MainActor
    func testWholeAppComparisonFindsHelperChangeOnce() throws {
        let apps = directory.appendingPathComponent("Fixtures/Apps")
        let before = apps.appendingPathComponent("Before.app", isDirectory: true)
        let after = apps.appendingPathComponent("After.app", isDirectory: true)
        let app = comparisonApplication()
        let entire = element("compare.scope.entireApp", in: app)
        XCTAssertTrue(entire.waitForExistence(timeout: 5))
        XCTAssertTrue(entire.isHittable)
        requireForeground(in: app)
        entire.click()
        selectComparisonInput(before, using: "compare.choose.A", in: app)
        awaitComparisonValue("compare.hash.A", matching: try executableDigest(before.appendingPathComponent("Contents/MacOS/Fixture")), in: app)
        selectComparisonInput(after, using: "compare.choose.B", in: app)
        awaitComparisonValue("compare.hash.B", matching: try executableDigest(after.appendingPathComponent("Contents/MacOS/Fixture")), in: app)
        awaitComparisonValue("compare.report.scope", matching: "Entire app", in: app)
        XCTAssertFalse(element("compare.report.exclusions", in: app).exists)
        awaitComparisonValue("compare.summary..", matching: "^0 added · 0 removed · 0 changed · [1-9][0-9]* unchanged .*", in: app)
        let helper = "compare.summary.Contents/Helpers/Sync"
        awaitComparisonValue(helper, matching: "^[1-9][0-9]* added · 0 removed · 0 changed .*", in: app)
        XCTAssertEqual(app.staticTexts.matching(identifier: helper).count, 1)
        XCTAssertFalse(element("compare.group.ambiguous", in: app).exists)
        XCTAssertFalse(element("compare.group.unavailable", in: app).exists)
        attachScreenshot(app, named: "Helper changed once with unchanged main declarations")
    }

    @MainActor
    func testSavedScanReopensWithoutOriginal() throws {
        let folder = directory.appendingPathComponent("SavedComparison", isDirectory: true)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false)
        let source = folder.appendingPathComponent("Original.universal")
        let selected = directory.appendingPathComponent("Fixtures/Selected")
        try FileManager.default.copyItem(at: selected.appendingPathComponent("SelectedExecutable.universal"), to: source)
        let expectedHash = try executableDigest(source)
        let app = comparisonApplication()
        selectComparisonInput(source, using: "compare.choose.A", in: app)
        awaitComparisonValue("compare.hash.A", matching: expectedHash, in: app)
        compareAction("compare.save.A", in: app)
        let file = try confirmSavedScan(in: app, folder: folder)
        XCTAssertTrue(element("compare.notice", in: app).waitForExistence(timeout: 10))
        let savedBytes = try Data(contentsOf: file)
        XCTAssertFalse(savedBytes.isEmpty)
        XCTAssertEqual(try executableDigest(source), expectedHash)
        app.terminate()
        try FileManager.default.moveItem(at: source, to: folder.appendingPathComponent("Moved.universal"))
        XCTAssertFalse(FileManager.default.fileExists(atPath: source.path))
        launchComparison(in: app)
        selectComparisonInput(file, using: "compare.open", in: app)
        awaitComparisonValue("compare.hash.A", matching: expectedHash, in: app)
        XCTAssertTrue(element("compare.origin.A", in: app).exists)
        XCTAssertFalse(app.buttons["compare.save.A"].exists)
        let update = selected.appendingPathComponent("Updated.universal")
        selectComparisonInput(update, using: "compare.choose.B", in: app)
        awaitComparisonValue("compare.hash.B", matching: try executableDigest(update), in: app)
        awaitComparisonValue("compare.summary..", matching: "^[1-9][0-9]* added · 0 removed · 0 changed .*", in: app)
        attachScreenshot(app, named: "Reopened read-only baseline with original unavailable")
        let prior = try value("compare.summary..", in: app)
        let malformed = folder.appendingPathComponent("Malformed.elscan")
        try Data("{".utf8).write(to: malformed, options: .withoutOverwriting)
        selectComparisonInput(malformed, using: "compare.open", in: app)
        XCTAssertTrue(element("compare.error", in: app).waitForExistence(timeout: 10))
        XCTAssertEqual(try value("compare.hash.A", in: app), expectedHash)
        XCTAssertEqual(try value("compare.hash.B", in: app), try executableDigest(update))
        XCTAssertEqual(try value("compare.summary..", in: app), prior)
        XCTAssertEqual(try Data(contentsOf: file), savedBytes)
        XCTAssertEqual(try Data(contentsOf: malformed), Data("{".utf8))
        try verifyStoppedScanRoundTrip(in: app)
        XCTAssertEqual(try Data(contentsOf: file), savedBytes)
    }

    @MainActor
    private func stopWhileCollecting(_ stopApp: URL, in app: XCUIApplication) throws {
        beginIntake(in: app)
        choosePath(stopApp, in: app)
        let status = element("results.scan-status", in: app)
        let retainedCount = element("results.retained-count", in: app)
        XCTAssertTrue(retainedCount.exists)
        _ = try XCTUnwrap(Int(try value("results.retained-count", in: app)))
        let runningWithResults = XCTNSPredicateExpectation(
            predicate: NSPredicate(format: "value MATCHES %@", "^[1-9][0-9]*$"), object: retainedCount)
        XCTAssertEqual(XCTWaiter.wait(for: [runningWithResults], timeout: 30), .completed,
            "The controlled workload must still be scanning with partial results before Stop is tested.")
        XCTAssertEqual(status.value as? String, "scanning")
        let stop = app.buttons["scan.stop"]
        XCTAssertTrue(stop.isEnabled)
        requireForeground(in: app)
        stop.click()
        awaitStatus("cancelled", in: app)
        XCTAssertEqual(try value("results.scan-roots", in: app), stopApp.path)
        XCTAssertTrue(element("results.cancelled-coverage", in: app).exists)
        XCTAssertFalse(stop.exists)
    }

    @MainActor
    private func confirmSavedScan(in app: XCUIApplication, folder: URL) throws -> URL {
        let file = folder.appendingPathComponent("EntitlementLens.elscan")
        let panel = app.dialogs["save-panel"]
        XCTAssertTrue(panel.waitForExistence(timeout: 5))
        let name = app.textFields["saveAsNameTextField"]
        XCTAssertEqual(name.value as? String, file.lastPathComponent)
        panel.typeKey("g", modifierFlags: [.command, .shift])
        let field = app.textFields["PathTextField"]
        XCTAssertTrue(field.waitForExistence(timeout: 5))
        field.typeKey("a", modifierFlags: [.command])
        field.typeText(folder.path)
        XCTAssertEqual(field.value as? String, folder.path)
        field.typeKey(XCUIKeyboardKey.return, modifierFlags: [])
        assertDisappeared(app.sheets["GoToWindow"], timeout: 5)
        XCTAssertEqual(name.value as? String, file.lastPathComponent)
        let save = app.buttons["OKButton"]
        XCTAssertTrue(save.isEnabled && save.isHittable)
        save.click()
        assertDisappeared(panel, timeout: 5)
        let written = XCTNSPredicateExpectation(predicate: NSPredicate { _, _ in
            FileManager.default.fileExists(atPath: file.path)
        }, object: nil)
        XCTAssertEqual(XCTWaiter.wait(for: [written], timeout: 30), .completed)
        return file
    }

    private struct StoppedManifest: Decodable {
        let scope: String
        let isPartial: Bool
        let issueCount: Int
        let findingCount: Int
        let rootPath: String
    }

    @MainActor
    private func verifyStoppedScanRoundTrip(in app: XCUIApplication) throws {
        compareAction("compare.done", in: app)
        assertDisappeared(app.buttons["compare.done"], timeout: 5)
        let fixtures = directory.appendingPathComponent("Fixtures")
        let stopApp = fixtures.appendingPathComponent("Apps/StopFixture.app", isDirectory: true)
        try stopWhileCollecting(stopApp, in: app)
        let count = try XCTUnwrap(Int(try value("results.retained-count", in: app)))
        XCTAssertGreaterThan(count, 0)
        XCTAssertLessThan(count, 4_003)
        let folder = directory.appendingPathComponent("StoppedComparison", isDirectory: true)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false)
        requireForeground(in: app)
        app.typeKey("s", modifierFlags: [.command, .shift])
        let file = try confirmSavedScan(in: app, folder: folder)
        let savedBytes = try Data(contentsOf: file)
        let header = try XCTUnwrap(savedBytes.split(separator: 0x0A, maxSplits: 1).first)
        let manifest = try JSONDecoder().decode(StoppedManifest.self, from: Data(header))
        XCTAssertEqual(manifest.rootPath, stopApp.path)
        XCTAssertEqual(manifest.scope, "entireApp")
        XCTAssertEqual(manifest.findingCount, count)
        XCTAssertTrue(manifest.isPartial)
        XCTAssertEqual(manifest.issueCount, 0, "This acceptance case requires a stopped scan without recorded issues.")

        // Keep a different scan visible underneath Compare to catch accidental replacement.
        let executable = fixtures.appendingPathComponent("Selected/SelectedExecutable.universal")
        beginIntake(in: app)
        choosePath(executable, in: app)
        awaitStatus("idle", in: app)
        let active = try resultSnapshot(in: app)
        XCTAssertEqual(active.roots, executable.path)
        XCTAssertEqual(active.retainedCount, 1)
        XCTAssertEqual(active.rows.map(\.path), [executable.path])
        compareAction("compare.show", in: app)
        selectComparisonInput(file, using: "compare.open", in: app)
        XCTAssertTrue(element("compare.partial", in: app).waitForExistence(timeout: 15))
        XCTAssertFalse(app.buttons["compare.save.A"].exists)
        XCTAssertFalse(element("compare.hash.B", in: app).exists)
        attachScreenshot(app, named: "Stopped scan remains partial with zero issues")

        selectComparisonInput(executable, using: "compare.choose.B", in: app)
        awaitComparisonValue("compare.hash.B", matching: try executableDigest(executable), in: app)
        awaitComparisonValue("compare.report.scope", matching: "Main executable only", in: app)
        XCTAssertTrue(element("compare.report.exclusions", in: app).exists)
        XCTAssertFalse(element("compare.group.onlyA", in: app).exists)
        XCTAssertFalse(element("compare.group.onlyB", in: app).exists)

        // With both scopes set to entire app, a helper absent from partial A must stay unassessed.
        let entire = element("compare.scope.entireApp", in: app)
        XCTAssertTrue(entire.isHittable)
        requireForeground(in: app)
        entire.click()
        let completeApp = fixtures.appendingPathComponent("Apps/After.app", isDirectory: true)
        selectComparisonInput(completeApp, using: "compare.choose.B", in: app)
        awaitComparisonValue("compare.report.scope", matching: "Entire app", in: app)
        XCTAssertTrue(element("compare.group.unavailable", in: app).waitForExistence(timeout: 5))
        XCTAssertTrue(element("compare.component.Contents/Helpers/Sync", in: app).exists)
        XCTAssertFalse(element("compare.group.onlyB", in: app).exists)
        compareAction("compare.done", in: app)
        assertDisappeared(app.buttons["compare.done"], timeout: 5)
        XCTAssertEqual(try resultSnapshot(in: app), active)
        XCTAssertEqual(try Data(contentsOf: file), savedBytes)
    }

    @MainActor
    private func requireForeground(in app: XCUIApplication) {
        XCTAssertEqual(app.state, .runningForeground, "Native acceptance interrupted. EntitlementLens lost foreground.")
    }

    @MainActor
    private func beginIntake(in app: XCUIApplication) {
        requireForeground(in: app)
        let button = app.buttons["scan.choose-file-app"]
        let exists = button.waitForExistence(timeout: 5)
        if !exists {
            attachAppHierarchy(app, named: "Scoped intake button unavailable")
        }
        XCTAssertTrue(exists)
        XCTAssertTrue(button.isEnabled)
        let hittable = button.isHittable
        if !hittable {
            attachAppHierarchy(app, named: "Scoped intake button not hittable")
        }
        XCTAssertTrue(hittable)
        button.click()
        XCTAssertTrue(app.dialogs.matching(identifier: "open-panel").firstMatch.waitForExistence(timeout: 10))
    }

    @MainActor
    private func choosePath(_ path: URL, in app: XCUIApplication) {
        let panel = app.dialogs.matching(identifier: "open-panel").firstMatch
        XCTAssertTrue(panel.exists)
        panel.typeKey("g", modifierFlags: [.command, .shift])
        let field = app.textFields["PathTextField"]
        XCTAssertTrue(field.waitForExistence(timeout: 5))
        field.typeKey("a", modifierFlags: [.command])
        field.typeText(path.path)
        XCTAssertEqual(field.value as? String, path.path)
        field.typeKey(XCUIKeyboardKey.return, modifierFlags: [])
        assertDisappeared(app.sheets["GoToWindow"], timeout: 5)
        let confirm = app.buttons["OKButton"]
        XCTAssertTrue(confirm.waitForExistence(timeout: 5))
        XCTAssertTrue(confirm.isEnabled)
        let confirmHittable = confirm.isHittable
        let confirmContained = panel.frame.contains(confirm.frame)
        if !confirmHittable || !confirmContained {
            attachAppHierarchy(app, named: "Picker confirmation button outside panel or not hittable")
            attachScreenshot(app, named: "Picker confirmation layout failure")
        }
        XCTAssertTrue(confirmHittable, "The picker confirmation button must be hittable before native input.")
        XCTAssertTrue(confirmContained, "The complete picker confirmation button must be inside the panel bounds.")
        confirm.click()
        assertDisappeared(panel, timeout: 5)
    }

    @MainActor
    private func cancelPanel(in app: XCUIApplication) {
        let panel = app.dialogs.matching(identifier: "open-panel").firstMatch
        XCTAssertTrue(panel.exists)
        panel.typeKey(XCUIKeyboardKey.escape, modifierFlags: [])
        assertDisappeared(panel, timeout: 5)
    }

    @MainActor
    private func awaitStatus(_ expected: String, in app: XCUIApplication) {
        let target = element("results.scan-status", in: app)
        XCTAssertTrue(target.waitForExistence(timeout: 10))
        let expectation = XCTNSPredicateExpectation(predicate: NSPredicate(format: "value == %@", expected), object: target)
        XCTAssertEqual(XCTWaiter.wait(for: [expectation], timeout: 30), .completed)
        XCTAssertEqual(target.value as? String, expected)
    }

    @MainActor
    private func scanErrorMessage(in app: XCUIApplication) -> XCUIElement {
        // The native SwiftUI alert exposes its message with this observed AppKit identifier.
        app.sheets.containing(.button, identifier: "scan.error-dismiss").staticTexts["_NS:58"]
    }

    @MainActor
    private func exportSnapshot(in app: XCUIApplication, to folder: URL) throws -> IntakeResult {
        let root = try value("results.scan-roots", in: app)
        let count = try XCTUnwrap(Int(try value("results.retained-count", in: app)))
        let status = try value("results.scan-status", in: app)
        XCTAssertEqual(status, "cancelled")
        XCTAssertTrue(element("results.cancelled-coverage", in: app).exists)
        let visible = app.staticTexts.matching(NSPredicate(format: "identifier BEGINSWITH %@", "result.path.")).firstMatch
        XCTAssertTrue(visible.waitForExistence(timeout: 5))
        let row = IntakeRow(identifier: visible.identifier, path: try XCTUnwrap(visible.value as? String))
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false)
        let file = folder.appendingPathComponent("EntitlementLens-results.json")
        let menu = element("export.menu", in: app)
        XCTAssertTrue(menu.isHittable)
        requireForeground(in: app)
        menu.click()
        let json = app.menuItems["export.json"]
        XCTAssertTrue(json.waitForExistence(timeout: 5))
        json.click()
        let panel = app.dialogs["save-panel"]
        XCTAssertTrue(panel.waitForExistence(timeout: 5))
        let name = app.textFields["saveAsNameTextField"]
        XCTAssertEqual(name.value as? String, file.lastPathComponent)
        panel.typeKey("g", modifierFlags: [.command, .shift])
        let field = app.textFields["PathTextField"]
        XCTAssertTrue(field.waitForExistence(timeout: 5))
        field.typeKey("a", modifierFlags: [.command])
        field.typeText(folder.path)
        XCTAssertEqual(field.value as? String, folder.path)
        field.typeKey(XCUIKeyboardKey.return, modifierFlags: [])
        assertDisappeared(app.sheets["GoToWindow"], timeout: 5)
        XCTAssertEqual(name.value as? String, file.lastPathComponent)
        let save = app.buttons["OKButton"]
        XCTAssertTrue(save.isEnabled && save.isHittable)
        save.click()
        assertDisappeared(panel, timeout: 5)
        let written = XCTNSPredicateExpectation(predicate: NSPredicate { _, _ in
            FileManager.default.fileExists(atPath: file.path)
        }, object: nil)
        XCTAssertEqual(XCTWaiter.wait(for: [written], timeout: 30), .completed)
        let rows = try checkedRows(data: Data(contentsOf: file), count: count, root: root)
        XCTAssertTrue(rows.contains(row), "Displayed finding must match exported identity and path.")
        return IntakeResult(roots: root, retainedCount: count, status: status, rows: rows)
    }

    private func checkedRows(data: Data, count: Int, root: String) throws -> [IntakeRow] {
        let records = try JSONDecoder().decode([ExportedIdentity].self, from: data)
        guard records.count == count else { throw SnapshotError.incomplete }
        guard Set(records.map(\.id)).count == count else { throw SnapshotError.duplicate }
        guard records.allSatisfy({ $0.path == root || $0.path.hasPrefix(root + "/") }) else {
            throw SnapshotError.outside
        }
        return records.map { IntakeRow(identifier: "result.path.\($0.id.uuidString)", path: $0.path) }
            .sorted { $0.identifier < $1.identifier }
    }

    func testFullSnapshotDetectsMissingOrSubstitutedFinding() throws {
        let root = "/Test.app"
        let first = ExportedIdentity(id: UUID(), path: root)
        let hidden = ExportedIdentity(id: UUID(), path: root + "/helper")
        let baseline = try checkedRows(data: JSONEncoder().encode([first, hidden]), count: 2, root: root)
        for records in [[first], [first, first], [first, ExportedIdentity(id: hidden.id, path: root + ".sibling")]] {
            let data = try JSONEncoder().encode(records)
            XCTAssertThrowsError(try checkedRows(data: data, count: 2, root: root))
        }
        for changed in [ExportedIdentity(id: UUID(), path: hidden.path),
                        ExportedIdentity(id: hidden.id, path: root + "/another")] {
            let data = try JSONEncoder().encode([first, changed])
            XCTAssertNotEqual(try checkedRows(data: data, count: 2, root: root), baseline)
        }
        XCTAssertEqual(try checkedRows(data: JSONEncoder().encode([hidden, first]), count: 2, root: root), baseline)
    }

    private struct ExportedIdentity: Codable {
        let id: UUID
        let path: String
    }
    private enum SnapshotError: Error { case incomplete, duplicate, outside }

    @MainActor
    private func retainedPaths(in app: XCUIApplication) throws -> [String] {
        try retainedRows(in: app).map(\.path).sorted()
    }

    @MainActor
    private func retainedRows(in app: XCUIApplication) throws -> [IntakeRow] {
        let fields = app.staticTexts.matching(NSPredicate(format: "identifier BEGINSWITH %@", "result.path.")).allElementsBoundByAccessibilityElement
        return try fields.map { IntakeRow(identifier: $0.identifier, path: try XCTUnwrap($0.value as? String)) }.sorted { $0.identifier < $1.identifier }
    }

    @MainActor
    private func resultSnapshot(in app: XCUIApplication) throws -> IntakeResult {
        let count = try XCTUnwrap(Int(try value("results.retained-count", in: app)))
        return IntakeResult(roots: try value("results.scan-roots", in: app), retainedCount: count,
            status: try value("results.scan-status", in: app), rows: try retainedRows(in: app))
    }

    @MainActor
    private func element(_ identifier: String, in app: XCUIApplication) -> XCUIElement {
        app.descendants(matching: .any).matching(identifier: identifier).firstMatch
    }

    @MainActor
    private func value(_ identifier: String, in app: XCUIApplication) throws -> String {
        let target = element(identifier, in: app)
        XCTAssertTrue(target.waitForExistence(timeout: 5))
        return try XCTUnwrap(target.value as? String, "Expected a stable accessibility value for \(identifier).")
    }

    @MainActor
    private func assertDisappeared(_ element: XCUIElement, timeout: TimeInterval) {
        let expectation = XCTNSPredicateExpectation(predicate: NSPredicate(format: "exists == false"), object: element)
        XCTAssertEqual(XCTWaiter.wait(for: [expectation], timeout: timeout), .completed)
    }

    private func fixtureSnapshots(in root: URL) throws -> [String: IntakeFixtureSnapshot] {
        let enumerator = try XCTUnwrap(FileManager.default.enumerator(at: root, includingPropertiesForKeys: nil))
        var snapshots: [String: IntakeFixtureSnapshot] = [:]
        for entry in enumerator {
            let url = try XCTUnwrap(entry as? URL)
            var metadata = stat()
            guard lstat(url.path, &metadata) == 0 else {
                throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
            }
            let kind = metadata.st_mode & S_IFMT
            guard kind == S_IFREG || kind == S_IFLNK else { continue }
            let relative = String(url.path.dropFirst(root.path.count + 1))
            let bytes = kind == S_IFREG ? try Data(contentsOf: url) : Data(try FileManager.default.destinationOfSymbolicLink(atPath: url.path).utf8)
            snapshots[relative] = IntakeFixtureSnapshot(bytes: bytes.count,
                sha256: SHA256.hash(data: bytes).map { String(format: "%02x", $0) }.joined(),
                mode: UInt16(metadata.st_mode & 0o7777), modifiedSeconds: Int64(metadata.st_mtimespec.tv_sec),
                modifiedNanoseconds: Int64(metadata.st_mtimespec.tv_nsec), device: metadata.st_dev, inode: metadata.st_ino)
        }
        return snapshots
    }

    @MainActor
    private func attachAppHierarchy(_ app: XCUIApplication, named name: String) {
        let attachment = XCTAttachment(string: app.debugDescription)
        attachment.name = name
        attachment.lifetime = .keepAlways
        add(attachment)
    }

    @MainActor
    private func attachScreenshot(_ app: XCUIApplication, named name: String) {
        let attachment = XCTAttachment(screenshot: app.windows.firstMatch.screenshot())
        attachment.name = name
        attachment.lifetime = .keepAlways
        add(attachment)
    }
}

private struct IntakeRow: Equatable {
    let identifier: String
    let path: String
}

private struct IntakeResult: Equatable {
    let roots: String
    let retainedCount: Int
    let status: String
    let rows: [IntakeRow]
}

private struct IntakeFixtureSnapshot: Equatable {
    let bytes: Int
    let sha256: String
    let mode: UInt16
    let modifiedSeconds: Int64
    let modifiedNanoseconds: Int64
    let device: dev_t
    let inode: ino_t
}
