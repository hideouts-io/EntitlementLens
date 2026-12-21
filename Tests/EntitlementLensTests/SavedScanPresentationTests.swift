import Foundation
import Testing
@testable import EntitlementLens

@MainActor
struct SavedScanPresentationTests {
    @Test
    func offlineBaselineMatchesLiveAfterReplacementAndRejectsBrokenInput() async throws {
        let fixture = try ComparisonFixture()
        defer { fixture.remove() }
        let source = try fixture.copyCode("/usr/bin/true", to: "Previous")
        let replacement = try fixture.copyCode("/usr/bin/false", to: "Updated")
        let snapshot = fixture.root.appendingPathComponent("Before.elscan")
        let store = ScanStore()
        store.includeHidden = false
        store.startFileAppScan(at: source)
        #expect(!store.canSaveCurrentScan)
        try await waitForComparisonScan(store)
        store.includeHidden = true
        let capture = try #require(store.currentCapture)
        #expect(!capture.includeHidden)
        #expect(!capture.isPartial)
        try await SavedScanFile.save(capture, to: snapshot)
        let savedData = try Data(contentsOf: snapshot)
        let other = try await ComparisonCapture.capture(at: replacement, scope: .mainExecutable, collectorBuild: .unknown)
        let live = try ComparisonReport.compare(a: capture, b: other)
        try FileManager.default.removeItem(at: source)
        let reopened = ScanStore()
        reopened.openSavedScan(at: snapshot)
        await reopened.comparison.operation?.value
        #expect(reopened.comparison.error == nil)
        #expect(reopened.comparison.pair.a?.capture == capture)
        #expect(reopened.comparison.pair.a?.savedFile == snapshot)
        reopened.captureForComparison(.b, at: replacement)
        await reopened.comparison.operation?.value
        let report = try #require(reopened.comparison.pair.report)
        #expect(report.components.first?.comparison == live.components.first?.comparison)
        #expect(report.components.first?.a == capture.mainFinding)
        #expect(reopened.findings.isEmpty && reopened.scannedRoots.isEmpty)
        let before = reopened.comparison.pair
        let corrupt = fixture.root.appendingPathComponent("Corrupt.elscan")
        try Data(savedData.prefix(16)).write(to: corrupt)
        reopened.openSavedScan(at: corrupt)
        await reopened.comparison.operation?.value
        #expect(reopened.comparison.error != nil)
        #expect(reopened.comparison.pair.a?.id == before.a?.id)
        #expect(reopened.comparison.pair.b?.id == before.b?.id)
        #expect(reopened.comparison.pair.report == report)
        reopened.swapComparison()
        await reopened.comparison.operation?.value
        #expect(reopened.comparison.pair.b?.savedFile == snapshot)
        reopened.openSavedScan(at: snapshot)
        await reopened.comparison.operation?.value
        #expect(reopened.comparison.error == nil)
        #expect(reopened.comparison.pair.a?.capture == capture)
        #expect(reopened.comparison.pair.b == nil)
        #expect(reopened.comparison.pair.report == nil)
        #expect(try Data(contentsOf: snapshot) == savedData)
    }

    @Test
    func saveProtectsBothSidesAndCurrentScanAcrossAliases() async throws {
        let fixture = try ComparisonFixture()
        defer { fixture.remove() }
        let current = try fixture.copyCode("/usr/bin/true", to: "Current")
        let app = try fixture.bundle("Live.app", executable: "Tool", package: "APPL")
        let tool = try fixture.copyCode("/usr/bin/false", to: "Live.app/Contents/MacOS/Tool")
        let store = ScanStore()
        store.startFileAppScan(at: current)
        try await waitForComparisonScan(store)
        let capture = try #require(store.currentCapture)
        let file = fixture.root.appendingPathComponent("Current.elscan")
        try await SavedScanFile.save(capture, to: file)
        store.openSavedScan(at: file)
        await store.comparison.operation?.value
        store.captureForComparison(.b, at: app)
        await store.comparison.operation?.value
        let live = try #require(store.comparison.pair.b?.capture)
        let inputs = store.protectedScanInputs
        let alias = fixture.root.appendingPathComponent("Alias")
        try FileManager.default.createSymbolicLink(at: alias, withDestinationURL: app)
        let inside = alias.appendingPathComponent("Contents/Scan.elscan")
        let originals = [current, file, tool]
        let bytes = try originals.map { try Data(contentsOf: $0) }
        for (source, destination) in [(live, current), (live, file), (capture, tool), (capture, inside)] {
            do {
                try await SavedScanFile.save(source, to: destination, protecting: inputs)
                Issue.record("A protected input was accepted.")
            } catch SavedScanError.unsafeDestination { }
        }
        let copy = fixture.root.appendingPathComponent("SavedAlias.elscan")
        try FileManager.default.linkItem(at: file, to: copy)
        do {
            try await SavedScanFile.save(live, to: copy, protecting: inputs)
            Issue.record("A hard link to the saved baseline was accepted.")
        } catch SavedScanError.unsafeDestination { }
        #expect(try Data(contentsOf: copy) == Data(contentsOf: file))
        #expect(!FileManager.default.fileExists(atPath: inside.path))
        #expect(try originals.map { try Data(contentsOf: $0) } == bytes)
        let separate = fixture.root.appendingPathComponent("New.elscan")
        try await SavedScanFile.save(live, to: separate, protecting: inputs)
        #expect(try SavedScanFile.load(from: separate) == live)
    }

    @Test
    func stoppedAppRetainsPartialScopeEvenWithZeroIssues() async throws {
        let fixture = try ComparisonFixture()
        defer { fixture.remove() }
        let bundle = try fixture.bundle("Stopped.app", executable: "Tool", package: "APPL")
        _ = try fixture.copyCode("/usr/bin/true", to: "Stopped.app/Contents/MacOS/Tool")
        let store = ScanStore()
        store.startFileAppScan(at: bundle)
        store.cancelScan()
        let partial = try #require(store.currentCapture)
        #expect(partial.issues.isEmpty && partial.isPartial)
        #expect(partial.scope == .entireApp)
        let file = fixture.root.appendingPathComponent("Stopped.elscan")
        try await SavedScanFile.save(partial, to: file)
        let reopened = ScanStore()
        reopened.openSavedScan(at: file)
        await reopened.comparison.operation?.value
        #expect(reopened.comparison.pair.a?.capture == partial)
        reopened.comparison.scope = .entireApp
        reopened.captureForComparison(.b, at: bundle)
        await reopened.comparison.operation?.value
        let report = try #require(reopened.comparison.pair.report)
        #expect(!report.warnings.isEmpty)
        #expect(report.components.allSatisfy { $0.status != .onlyB })
        #expect(report.components.first?.status == .unavailable)
    }
}
