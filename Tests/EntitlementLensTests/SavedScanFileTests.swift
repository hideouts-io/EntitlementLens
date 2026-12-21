import Foundation
import Testing
@testable import EntitlementLens

struct SavedScanFileTests {
    @Test
    func reopenedBundleUsesRecordedComponentsAfterTheSourceIsRemoved() async throws {
        let fixture = try ComparisonFixture()
        defer { fixture.remove() }
        let app = try fixture.bundle("Example.app", executable: "Example", package: "APPL")
        _ = try fixture.copyCode("/usr/bin/true", to: "Example.app/Contents/MacOS/Example")
        _ = try fixture.copyCode("/usr/bin/false", to: "Example.app/Contents/MacOS/Helper")
        let capture = try await ComparisonCapture.capture(at: app, scope: .entireApp, collectorBuild: .unknown)
        let file = fixture.root.appendingPathComponent("Example.elscan")
        try await SavedScanFile.save(capture, to: file)
        let insideApp = app.appendingPathComponent("Contents/Example.elscan")
        await #expect(throws: SavedScanError.self) { try await SavedScanFile.save(capture, to: insideApp) }
        #expect(!FileManager.default.fileExists(atPath: insideApp.path))
        try FileManager.default.removeItem(at: app)
        let reloaded = try SavedScanFile.load(from: file)
        #expect(reloaded == capture)
        #expect(reloaded.findings.contains { $0.path.hasSuffix("/MacOS/Helper") })
        #expect(try ComparisonReport.compare(a: reloaded, b: capture) == ComparisonReport.compare(a: capture, b: capture))
    }

    @Test
    func offlineReopenKeepsTheOriginalEvidenceAndRejectsInspectedDestinations() async throws {
        let fixture = try ComparisonFixture()
        defer { fixture.remove() }
        let root = fixture.root
        let executable = try fixture.copyCode("/usr/bin/true", to: "original")
        let alias = root.appendingPathComponent("alias")
        try FileManager.default.linkItem(at: executable, to: alias)
        let before = try Data(contentsOf: executable)
        let capture = try await ComparisonCapture.capture(at: executable, scope: .mainExecutable, collectorBuild: .unknown)
        let save = root.appendingPathComponent("scan.elscan")
        try await SavedScanFile.save(capture, to: save)
        let savedBytes = try Data(contentsOf: save)
        let link = root.appendingPathComponent("link")
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: save)
        for destination in [executable, alias, link, root] {
            await #expect(throws: SavedScanError.self) { try await SavedScanFile.save(capture, to: destination) }
        }
        #expect(try Data(contentsOf: executable) == before)
        #expect(try Data(contentsOf: alias) == before)
        try FileManager.default.removeItem(at: executable)
        #expect(try SavedScanFile.load(from: save) == capture)
        #expect(try Data(contentsOf: save) == savedBytes)
        for invalid in [link, root] {
            do {
                _ = try SavedScanFile.load(from: invalid)
                Issue.record("An invalid file type was accepted.")
            } catch SavedScanError.fileAccess { }
        }
    }

    @Test
    func failedAndCancelledSavesKeepPriorBytes() async throws {
        let fixture = try ComparisonFixture()
        defer { fixture.remove() }
        let root = fixture.root
        let url = root.appendingPathComponent("prior.elscan")
        let original = Data("previous scan".utf8)
        try original.write(to: url)
        let capture = try await ComparisonCapture.capture(
            at: URL(fileURLWithPath: "/usr/bin/true"), scope: .mainExecutable, collectorBuild: .unknown)
        let saving = Task {
            withUnsafeCurrentTask { $0?.cancel() }
            try await SavedScanFile.save(capture, to: url)
        }
        await #expect(throws: CancellationError.self) { try await saving.value }
        let missingParent = root.appendingPathComponent("missing/scan.elscan")
        await #expect(throws: CocoaError.self) { try await SavedScanFile.save(capture, to: missingParent) }
        #expect(try Data(contentsOf: url) == original)
        #expect(throws: SavedScanError.self) { try SavedScanFile.load(from: url) }
    }

    @Test
    func oversizedFileFailsBeforeDecoding() throws {
        let fixture = try ComparisonFixture()
        defer { fixture.remove() }
        let root = fixture.root
        let url = root.appendingPathComponent("oversize.elscan")
        try Data().write(to: url)
        let handle = try FileHandle(forWritingTo: url)
        try handle.truncate(atOffset: UInt64(SavedScanCodec.maximumBytes) + 1)
        try handle.close()
        do {
            _ = try SavedScanFile.load(from: url)
            Issue.record("An oversized scan was accepted.")
        } catch SavedScanError.fileTooLarge {
            #expect(SavedScanError.fileTooLarge.localizedDescription.contains(String(SavedScanCodec.maximumBytes)))
        }
    }
}
