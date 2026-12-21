import Foundation
import Testing
@testable import EntitlementLens

struct ComparisonCaptureTests {
    @Test
    func anAppReplacedAtOnePathCanRenameItsMainExecutable() async throws {
        let fixture = try ComparisonFixture()
        defer { fixture.remove() }
        let app = try fixture.bundle("Example.app", executable: "Before", package: "APPL")
        let before = try fixture.copyCode("/usr/bin/true", to: "Example.app/Contents/MacOS/Before")
        let a = try await ComparisonCapture.capture(at: app, scope: .mainExecutable, collectorBuild: .unknown)
        try FileManager.default.moveItem(at: app, to: fixture.root.appendingPathComponent("Previous.app"))
        _ = try fixture.bundle("Example.app", executable: "After", package: "APPL")
        let after = try fixture.copyCode("/usr/bin/false", to: "Example.app/Contents/MacOS/After")
        let b = try await ComparisonCapture.capture(at: app, scope: .mainExecutable, collectorBuild: .unknown)
        #expect(a.mainFinding?.provenance.analyzedPath == before.path)
        #expect(b.mainFinding?.provenance.analyzedPath == after.path)
        #expect(a.mainFinding?.provenance.sha256 != b.mainFinding?.provenance.sha256)
    }

    @Test
    func capturesRetainDifferentVersionsAtTheSamePath() async throws {
        let fixture = try ComparisonFixture()
        defer { fixture.remove() }
        let declarations = Data("<plist version=\"1.0\"><dict><key>test.capture</key><true/></dict></plist>".utf8)
        let original = try makeSignedUniversalFixture(
            root: fixture.root, arm64Entitlements: declarations, x86Entitlements: declarations
        )
        let selected = try fixture.copyCode(original.path, to: "usr/bin/true")
        let originalBytes = try Data(contentsOf: selected)
        #expect(try ScanFileIntake.validatedFile(at: selected).fileSize == Int64(originalBytes.count))
        let a = try await ComparisonCapture.capture(at: selected, scope: .mainExecutable, collectorBuild: .unknown)
        #expect(try Data(contentsOf: selected) == originalBytes)
        let nextBytes = try Data(contentsOf: URL(fileURLWithPath: "/usr/bin/true"))
        try nextBytes.write(to: selected, options: .atomic)
        #expect(try ScanFileIntake.validatedFile(at: selected).fileSize == Int64(nextBytes.count))
        let b = try await ComparisonCapture.capture(at: selected, scope: .mainExecutable, collectorBuild: .unknown)
        #expect(try Data(contentsOf: selected) == nextBytes)
        let before = try #require(a.mainFinding)
        let after = try #require(b.mainFinding)
        #expect(before.path == after.path)
        #expect(try ArtifactProvenanceCollector.sha256(original) == before.provenance.sha256)
        #expect(before.provenance.sha256 != after.provenance.sha256)
        #expect(before.signing?.entitlements.first { $0.key == "test.capture" }?.value == .boolean(true))
        #expect(after.signing?.entitlements.contains { $0.key == "test.capture" } == false)
        #expect(before.installedCounterpart == nil && after.installedCounterpart == nil)
        #expect(before.runningBoardPolicies.isEmpty && before.embeddedObjects.isEmpty)
    }

    @Test
    func replacingTheExecutableDuringCaptureIsRejectedEvenWithIdenticalBytes() throws {
        let fixture = try ComparisonFixture()
        defer { fixture.remove() }
        let selected = try fixture.copyCode("/usr/bin/true", to: "tool")
        let initialFile = try FileClassifier.classify(selected)
        let read = try ComparisonCodeRead(file: #require(initialFile))
        try Data(contentsOf: selected).write(to: selected, options: .atomic)
        #expect(throws: ComparisonCaptureError.self) { try read.finding() }
        let replacedFile = try FileClassifier.classify(selected)
        let next = try ComparisonCodeRead(file: #require(replacedFile))
        try Data(contentsOf: URL(fileURLWithPath: "/usr/bin/false")).write(to: selected)
        #expect(throws: ComparisonCaptureError.self) { try next.finding() }
    }

    @Test
    func captureRestrictsAppScopeAndRejectsAnEscapingExecutableAndPlist() async throws {
        let fixture = try ComparisonFixture()
        defer { fixture.remove() }
        let app = try fixture.bundle("Example.app", executable: "Example", package: "APPL")
        let code = try fixture.copyCode("/usr/bin/true", to: "Example.app/Contents/MacOS/Example")
        _ = try fixture.copyCode("/usr/bin/false", to: "Example.app/Contents/MacOS/Helper")
        let capture = try await ComparisonCapture.capture(at: app, scope: .mainExecutable, collectorBuild: .unknown)
        #expect(capture.findings.map(\.path) == [app.path])
        #expect(capture.mainFinding?.provenance.analyzedPath == code.path)
        let plist = app.appendingPathComponent("Contents/Info.plist")
        #expect(try ScanFileIntake.validatedRoot(at: plist) == plist.standardizedFileURL)
        await #expect(throws: ComparisonCaptureError.self) {
            try await ComparisonCapture.capture(at: plist, scope: .mainExecutable, collectorBuild: .unknown)
        }
        try FileManager.default.removeItem(at: code)
        try FileManager.default.createSymbolicLink(atPath: code.path, withDestinationPath: "/usr/bin/true")
        await #expect(throws: ArtifactAnalysisIdentityError.self) {
            try await ComparisonCapture.capture(at: app, scope: .mainExecutable, collectorBuild: .unknown)
        }
    }
}
