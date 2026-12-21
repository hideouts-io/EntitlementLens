import Foundation
import Testing
@testable import EntitlementLens

struct ComparisonReportTests {
    @Test
    func reversingThePairUsesRetainedTypedValuesEvenAfterDeletingTheFiles() async throws {
        let first = try ComparisonFixture()
        defer { first.remove() }
        let second = try ComparisonFixture()
        defer { second.remove() }
        let empty = Data("<plist version=\"1.0\"><dict/></plist>".utf8)
        let aValues = Data("""
        <plist version="1.0"><dict><key>changed</key><true/><key>stable</key><integer>9</integer>
        <key>lost</key><string>old</string></dict></plist>
        """.utf8)
        let bValues = Data("""
        <plist version="1.0"><dict><key>changed</key><integer>1</integer><key>stable</key><integer>9</integer>
        <key>new</key><string>present</string></dict></plist>
        """.utf8)
        let old = try makeSignedUniversalFixture(root: first.root, arm64Entitlements: empty, x86Entitlements: aValues)
        let new = try makeSignedUniversalFixture(root: second.root, arm64Entitlements: empty, x86Entitlements: bValues)
        let a = try await ComparisonCapture.capture(at: old, scope: .mainExecutable, collectorBuild: .unknown)
        let b = try await ComparisonCapture.capture(at: new, scope: .mainExecutable, collectorBuild: .unknown)
        try FileManager.default.removeItem(at: old)
        try FileManager.default.removeItem(at: new)
        let forward = try #require(ComparisonReport.compare(a: a, b: b).components.first?.comparison)
        let backward = try #require(ComparisonReport.compare(a: b, b: a).components.first?.comparison)
        #expect(forward.scopes.first?.scope == .standardDictionary)
        let emptyScope = try #require(forward.scopes.first { $0.scope == .architecture("arm64") })
        #expect(emptyScope.entries.isEmpty && !emptyScope.isIncomplete)
        let x86 = try #require(forward.scopes.first { $0.scope == .architecture("x86_64") })
        let reverse = try #require(backward.scopes.first { $0.scope == .architecture("x86_64") })
        let changed = try #require(x86.entries.first { $0.key == "changed" })
        #expect(changed.sourceValue == .boolean(true))
        #expect(changed.installedValue == .integer(1))
        #expect(changed.result == .changed)
        #expect(x86.entries.first { $0.key == "stable" }?.result == .unchanged)
        #expect(x86.entries.first { $0.key == "lost" }?.result == .removed)
        #expect(x86.entries.first { $0.key == "new" }?.result == .added)
        #expect(reverse.entries.first { $0.key == "lost" }?.result == .added)
        #expect(reverse.entries.first { $0.key == "new" }?.result == .removed)
        #expect(reverse.entries.first { $0.key == "changed" }?.sourceValue == .integer(1))
    }

    @Test
    func missingUnavailableAndReadableInvalidSlicesStayDistinct() async throws {
        let fixture = try ComparisonFixture()
        defer { fixture.remove() }
        let plist = Data("<plist version=\"1.0\"><dict><key>test.present</key><true/></dict></plist>".utf8)
        let code = try makeSignedUniversalFixture(root: fixture.root, arm64Entitlements: plist, x86Entitlements: plist)
        let a = try await ComparisonCapture.capture(at: code, scope: .mainExecutable, collectorBuild: .unknown)
        let thin = try await ComparisonCapture.capture(
            at: fixture.root.appendingPathComponent("fixture.x86_64"), scope: .mainExecutable, collectorBuild: .unknown
        )
        let missing = try #require(ComparisonReport.compare(a: a, b: thin).components.first?.comparison)
        let arm = try #require(missing.scopes.first { $0.scope == .architecture("arm64") })
        #expect(arm.hasMissingArchitecture && !arm.isIncomplete)
        #expect(arm.entries.first?.result == .architectureMissing)

        let slices = try MachOInspector.inspect(code)
        var bytes = try Data(contentsOf: code)
        let broken = fixture.root.appendingPathComponent("broken")
        for slice in slices {
            bytes[try #require(slice.codeSignatureOffset.flatMap(Int.init(exactly:)))] = 0
        }
        try bytes.write(to: broken)
        let b = try await ComparisonCapture.capture(at: broken, scope: .mainExecutable, collectorBuild: .unknown)
        let unavailable = try #require(ComparisonReport.compare(a: a, b: b).components.first?.comparison)
        #expect(!unavailable.isComplete)
        #expect(unavailable.scopes.flatMap(\.entries).allSatisfy { $0.result == .unavailable })
        #expect(unavailable.scopes.allSatisfy { !$0.installed.warnings.isEmpty })

        let invalid = fixture.root.appendingPathComponent("invalid")
        bytes = try Data(contentsOf: code)
        let armSlice = try #require(slices.first { $0.architecture == "arm64" })
        bytes[try #require(Int(exactly: armSlice.fileOffset)) + 28] ^= 1
        try bytes.write(to: invalid)
        let changed = try await ComparisonCapture.capture(at: invalid, scope: .mainExecutable, collectorBuild: .unknown)
        let evidence = try #require(ComparisonReport.compare(a: a, b: changed).components.first?.comparison)
        let readable = try #require(evidence.scopes.first { $0.scope == .architecture("arm64") })
        guard case .invalid = readable.installed.signatureStatus else {
            Issue.record("Expected an invalid code signature with readable declarations.")
            return
        }
        #expect(readable.installed.availability == .collected)
        #expect(readable.entries.first?.result == .unchanged)
        #expect(a.mainFinding?.provenance.sha256 != changed.mainFinding?.provenance.sha256)

        let signing = try #require(a.mainFinding?.signing)
        do {
            _ = try compareEntitlements(
                sourceSigning: signing, sourceSlices: slices, sourceLabel: "A",
                installedSigning: signing, installedSlices: slices + [armSlice], installedLabel: "B"
            )
            Issue.record("Accepted a duplicate architecture.")
        } catch EntitlementComparisonError.duplicateScope(let side, let scope) {
            #expect(side == "B" && scope == "arm64")
        }
    }
}
