import Foundation
import Testing
@testable import EntitlementLens

struct ComparisonComponentsTests {
    @Test
    func helpersAreComparedByLocationAndSigningWithinSharedScope() async throws {
        let fixture = try ComparisonFixture()
        defer { fixture.remove() }
        let aApp = try fixture.bundle("Old.app", executable: "Old", package: "APPL")
        let bApp = try fixture.bundle("New.app", executable: "New", package: "APPL")
        for app in ["Old", "New"] {
            _ = try fixture.copyCode("/usr/bin/true", to: "\(app).app/Contents/MacOS/\(app)")
            for location in ["First", "Second"] {
                _ = try fixture.copyCode("/usr/bin/true", to: "\(app).app/Contents/\(location)/Twin")
            }
        }
        let empty = Data("<plist version=\"1.0\"><dict/></plist>".utf8)
        let network = Data("<plist version=\"1.0\"><dict><key>com.apple.security.network.client</key><true/></dict></plist>".utf8)
        let helperA = try makeSignedUniversalFixture(root: aApp, arm64Entitlements: empty, x86Entitlements: empty)
        let helperB = try makeSignedUniversalFixture(root: bApp, arm64Entitlements: network, x86Entitlements: empty)
        let aTool = aApp.appendingPathComponent("Contents/Helpers/Sync")
        let bTool = bApp.appendingPathComponent("Contents/Helpers/Sync")
        for (helper, tool) in [(helperA, aTool), (helperB, bTool)] {
            try FileManager.default.createDirectory(at: tool.deletingLastPathComponent(), withIntermediateDirectories: true)
            try FileManager.default.moveItem(at: helper, to: tool)
            let buildRoot = helper.deletingLastPathComponent()
            for name in ["fixture.arm64", "fixture.x86_64"] {
                try FileManager.default.removeItem(at: buildRoot.appendingPathComponent(name))
            }
        }
        let a = try await ComparisonCapture.capture(at: aApp, scope: .entireApp, collectorBuild: .unknown)
        let b = try await ComparisonCapture.capture(at: bApp, scope: .entireApp, collectorBuild: .unknown)
        let report = try ComparisonReport.compare(a: a, b: b)
        #expect(report.components.filter { $0.status == .matched }.count == 4)
        #expect(report.components.filter { $0.comparison?.hasDifferences == true }.map(\.relativePath) == ["Contents/Helpers/Sync"])
        let sync = try #require(report.components.first { $0.relativePath == "Contents/Helpers/Sync" })
        #expect(sync.role == .helper)
        let arm = try #require(sync.comparison?.scopes.first { $0.scope == .architecture("arm64") })
        #expect(arm.entries.first?.result == .added)
        let main = try await ComparisonCapture.capture(at: aApp, scope: .mainExecutable, collectorBuild: .unknown)
        let limited = try ComparisonReport.compare(a: main, b: b)
        #expect(limited.scope == .mainExecutable && limited.components.count == 1)
        #expect(limited.components.first?.comparison?.hasDifferences == false)
        let reordered = comparisonSnapshot(b, findings: b.findings.reversed(), issues: b.issues, partial: false, exclusions: [])
        #expect(try ComparisonReport.compare(a: a, b: reordered) == report)
    }

    @Test
    func uncertainMovesAndConflictingIdentitiesNeverBecomePairedDeclarations() async throws {
        let fixture = try ComparisonFixture()
        defer { fixture.remove() }
        let aApp = try fixture.bundle("A.app", executable: "A", package: "APPL")
        let bApp = try fixture.bundle("B.app", executable: "B", package: "APPL")
        _ = try fixture.copyCode("/usr/bin/true", to: "A.app/Contents/MacOS/A")
        _ = try fixture.copyCode("/usr/bin/true", to: "B.app/Contents/MacOS/B")
        _ = try fixture.copyCode("/usr/bin/true", to: "A.app/Contents/Helpers/Original")
        _ = try fixture.copyCode("/usr/bin/true", to: "B.app/Contents/Helpers/Renamed")
        _ = try fixture.copyCode("/usr/bin/true", to: "A.app/Contents/Helpers/Conflict")
        _ = try fixture.copyCode("/usr/bin/false", to: "B.app/Contents/Helpers/Conflict")
        _ = try fixture.bundle("B.app/Contents/PlugIns/New.appex", executable: "New", package: "XPC!")
        _ = try fixture.copyCode("/bin/echo", to: "B.app/Contents/PlugIns/New.appex/Contents/MacOS/New")
        let a = try await ComparisonCapture.capture(at: aApp, scope: .entireApp, collectorBuild: .unknown)
        let b = try await ComparisonCapture.capture(at: bApp, scope: .entireApp, collectorBuild: .unknown)
        let report = try ComparisonReport.compare(a: a, b: b)
        let uncertain = report.components.filter { $0.status == .ambiguous }
        #expect(uncertain.count == 4)
        #expect(uncertain.allSatisfy { $0.comparison == nil && !$0.warnings.isEmpty && ($0.a == nil || $0.b == nil) })
        #expect(report.components.filter { $0.status == .onlyB }.map(\.role) == [.appExtension])
        let reverse = try ComparisonReport.compare(a: b, b: a)
        #expect(reverse.components.filter { $0.status == .onlyA }.map(\.role) == [.appExtension])
    }

    @Test
    func rootEnumerationFailuresRemainVisibleWithoutUnmatchedChildren() async throws {
        let fixture = try ComparisonFixture()
        defer { fixture.remove() }
        let app = try fixture.bundle("Host.app", executable: "Host", package: "APPL")
        _ = try fixture.copyCode("/usr/bin/true", to: "Host.app/Contents/MacOS/Host")
        let capture = try await ComparisonCapture.capture(at: app, scope: .entireApp, collectorBuild: .unknown)
        let failed = AccessIssueClassifier.analysisIssue(
            path: app.path, operation: .enumerateDirectory, message: "Unable to enumerate nested code."
        )
        let raw = AccessIssueClassifier.skipped(path: app.path, operation: .analyzeFile, reason: "Raw data omitted")
        let limited = comparisonSnapshot(
            capture, findings: capture.findings, issues: [raw, failed], partial: false, exclusions: []
        )
        let report = try ComparisonReport.compare(a: limited, b: capture)
        #expect(report.components.map(\.status) == [.matched])
        #expect(report.warnings.count == 1)
        #expect(report.warnings.first?.hasPrefix("A") == true)
        #expect(report.warnings.first?.contains(failed.message) == true)
        let swapped = try ComparisonReport.compare(a: capture, b: limited)
        #expect(swapped.warnings.first?.hasPrefix("B") == true)
        #expect(swapped.warnings.first?.contains(failed.message) == true)
        let both = try ComparisonReport.compare(a: limited, b: limited)
        #expect(both.warnings == report.warnings + swapped.warnings)
    }

    @Test
    func coverageIsScopedAndSurvivesCancellationWithoutIssues() async throws {
        let fixture = try ComparisonFixture()
        defer { fixture.remove() }
        let app = try fixture.bundle("Host.app", executable: "Host", package: "APPL")
        _ = try fixture.copyCode("/usr/bin/true", to: "Host.app/Contents/MacOS/Host")
        let before = try await ComparisonCapture.capture(at: app, scope: .entireApp, collectorBuild: .unknown)
        let helper = try fixture.copyCode("/usr/bin/true", to: "Host.app/Contents/Helpers/Sync")
        let after = try await ComparisonCapture.capture(at: app, scope: .entireApp, collectorBuild: .unknown)
        let partial = comparisonSnapshot(before, findings: before.findings, issues: [], partial: true, exclusions: [])
        let stopped = try ComparisonReport.compare(a: after, b: partial)
        #expect(stopped.components.last?.status == .unavailable)
        #expect(!stopped.warnings.isEmpty)
        let excluded = comparisonSnapshot(before, findings: before.findings, issues: [], partial: false,
                                          exclusions: [helper.deletingLastPathComponent().path])
        let gap = try ComparisonReport.compare(a: excluded, b: after)
        #expect(gap.components.first { $0.b?.path == helper.path }?.status == .unavailable)
        let raw = AccessIssueClassifier.skipped(path: app.path, operation: .analyzeFile, reason: "Raw data omitted")
        let complete = comparisonSnapshot(before, findings: before.findings, issues: [raw], partial: false, exclusions: [])
        #expect(try ComparisonReport.compare(a: complete, b: after).components.last?.status == .onlyB)
    }
}

private func comparisonSnapshot(
    _ original: ComparisonCapture, findings: [ScanFinding], issues: [ScanIssue], partial: Bool, exclusions: [String]
) -> ComparisonCapture {
    ComparisonCapture(
        rootPath: original.rootPath, capturedAt: original.capturedAt, scope: original.scope,
        findings: findings, issues: issues, isPartial: partial, includeHidden: original.includeHidden,
        deepCarve: original.deepCarve, excludedPaths: exclusions, collectorBuild: original.collectorBuild
    )
}
