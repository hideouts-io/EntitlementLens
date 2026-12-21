import Foundation
import Testing
@testable import EntitlementLens

struct SavedScanCodecTests {
    @Test
    func universalCodeRetainsTypedValuesCollectorAndHashes() async throws {
        let fixture = try ComparisonFixture()
        defer { fixture.remove() }
        let root = fixture.root
        let plist = Data("""
        <plist version="1.0"><dict><key>fixture.nested</key><dict><key>values</key>
        <array><true/><integer>1</integer><string>1</string></array>
        </dict></dict></plist>
        """.utf8)
        let code = try makeSignedUniversalFixture(root: root, arm64Entitlements: plist, x86Entitlements: plist)
        let build = CollectorBuildProvenance(state: .clean, sourceCommit: String(repeating: "a", count: 40))
        let capture = try await ComparisonCapture.capture(at: code, scope: .mainExecutable, collectorBuild: build)
        let data = try SavedScanCodec.encode(capture)
        let decoded = try SavedScanCodec.decode(data)
        #expect(decoded == capture)
        let finding = try #require(decoded.mainFinding)
        let entries = try #require(finding.signing?.architectureEntitlements.first?.entitlements)
        let original = EntitlementValue.dictionary(["values": .array([.boolean(true), .integer(1), .string("1")])])
        #expect(entries.first { $0.key == "fixture.nested" }?.value == original)
        let text = String(decoding: data, as: UTF8.self)

        // codesign rejects the following values. Use the plist decoder to exercise the saved format independently.
        let input = Data("""
        <plist version="1.0"><array><real>1.25</real><data>AQID</data><date>2025-01-01T00:00:00Z</date></array></plist>
        """.utf8)
        let extra = try PropertyListValueDecoder.decode(PropertyListSerialization.propertyList(from: input, format: nil))
        #expect(extra == .array([.real(1.25), .data("AQID"), .date(Date(timeIntervalSince1970: 1_735_689_600))]))
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        let edited = text.replacingOccurrences(of: String(decoding: try encoder.encode(original), as: UTF8.self),
            with: String(decoding: try encoder.encode(extra), as: UTF8.self))
        let imported = try SavedScanCodec.decode(Data(edited.utf8))
        let importedEntries = try #require(imported.mainFinding?.signing?.architectureEntitlements.first?.entitlements)
        #expect(importedEntries.first { $0.key == "fixture.nested" }?.value == extra)
        #expect(try SavedScanCodec.decode(SavedScanCodec.encode(imported)) == imported)
        let invalid = text.replacingOccurrences(of: finding.provenance.sha256, with: "invalid")
        #expect(throws: SavedScanError.self) { try SavedScanCodec.decode(Data(invalid.utf8)) }
        #expect(throws: SavedScanError.self) { try SavedScanCodec.decode(data.prefix(through: #require(data.firstIndex(of: 10)))) }
    }

    @Test
    func stoppedBundleDoesNotBecomeCompleteWithoutIssues() throws {
        let empty = savedStoppedCapture(issues: [])
        let data = try SavedScanCodec.encode(empty)
        #expect(try SavedScanCodec.decode(data) == empty)
        let text = String(decoding: data, as: UTF8.self)
        for invalid in [
            text.replacingOccurrences(of: "\"version\":1", with: "\"version\":2"),
            text.replacingOccurrences(of: "\"isPartial\":true", with: "\"isPartial\":false"),
            text.replacingOccurrences(of: "\"isPartial\":true", with: "\"isPartial\":true,\"isPartial\":false"),
            text.replacingOccurrences(of: empty.rootPath, with: "/Applications/../Test.app"),
            text.replacingOccurrences(of: "\"findingCount\":0", with: "\"findingCount\":-1"),
            text.replacingOccurrences(of: "\"issueCount\":0", with: "\"issueCount\":\(Int.max)")
        ] {
            #expect(throws: SavedScanError.self) { try SavedScanCodec.decode(Data(invalid.utf8)) }
        }
    }

    @Test
    func stoppedScanRetainsBundleDescendantsBeforeRootFindingArrives() async throws {
        let fixture = try ComparisonFixture()
        defer { fixture.remove() }
        let app = try fixture.bundle("Pending.app", executable: "Pending", package: "APPL")
        _ = try fixture.copyCode("/usr/bin/true", to: "Pending.app/Contents/MacOS/Pending")
        let configuration = ScanConfiguration(
            collectorBuild: .unknown, roots: [app], includeHidden: true, deepCarve: false,
            maximumWorkerCount: 1, queueCapacity: 4, maximumCarveBytes: 1_048_576, excludedPathPrefixes: [])
        var findings: [ScanFinding] = []
        var issues: [ScanIssue] = []
        for await update in ScanCoordinator.updates(configuration: configuration) {
            if case let .batch(batch) = update {
                findings.append(contentsOf: batch.findings.filter { $0.kind != .bundle })
                issues.append(contentsOf: batch.issues)
            }
        }
        #expect(findings.contains { $0.kind == .machO })
        #expect(findings.contains { $0.kind == .propertyList })
        let stopped = ComparisonCapture(rootPath: app.path, capturedAt: Date(), scope: .entireApp,
            findings: findings, issues: issues, isPartial: true, includeHidden: true, deepCarve: false,
            excludedPaths: [], collectorBuild: .unknown)
        #expect(try SavedScanCodec.decode(SavedScanCodec.encode(stopped)) == stopped)
    }

    @Test
    func snapshotAcceptsExactlyTheFileAndLineBudgets() throws {
        let capture = savedStoppedCapture(issues: (0..<3).map {
            AccessIssueClassifier.skipped(path: "/Test.app/\($0)", operation: .readMetadata, reason: "Skipped")
        })
        let lines = try SavedScanCodec.encode(capture).split(separator: 0x0A)
        let lineLimit = StaticResearchFileReader.maximumExportBytes
        var file = Data()
        file.reserveCapacity(SavedScanCodec.maximumBytes)
        for (line, budget) in zip(lines, [lineLimit, lineLimit - 1, lineLimit - 1, lineLimit - 2]) {
            file.append(line)
            file.append(Data(repeating: 0x20, count: budget - line.count))
            file.append(0x0A)
        }
        #expect(file.count == SavedScanCodec.maximumBytes)
        #expect(try SavedScanCodec.decode(file) == capture)
        // Join the first two records without growing the file. The first record now exceeds its own limit.
        file[lineLimit] = 0x20
        do {
            _ = try SavedScanCodec.decode(file)
            Issue.record("The oversized record was accepted.")
        } catch let SavedScanError.invalid(reason) {
            #expect(reason.contains(String(lineLimit)))
        }
    }

    @Test
    func recordBudgetAndDuplicateIDsApplyInBothDirections() throws {
        let issues = (0..<SavedScanCodec.maximumRecords).map {
            AccessIssueClassifier.skipped(path: "/Test.app/\($0)", operation: .readMetadata, reason: "Skipped")
        }
        let capture = savedStoppedCapture(issues: issues)
        #expect(try SavedScanCodec.decode(SavedScanCodec.encode(capture)) == capture)
        let first = try #require(issues.first)
        #expect(throws: SavedScanError.self) { try SavedScanCodec.encode(savedStoppedCapture(issues: issues + [first])) }
        #expect(throws: SavedScanError.self) { try SavedScanCodec.encode(savedStoppedCapture(issues: [first, first])) }
        let second = try #require(issues.last)
        let pair = try SavedScanCodec.encode(savedStoppedCapture(issues: [first, second]))
        let duplicate = String(decoding: pair, as: UTF8.self)
            .replacingOccurrences(of: second.id.uuidString, with: first.id.uuidString)
        #expect(throws: SavedScanError.self) { try SavedScanCodec.decode(Data(duplicate.utf8)) }
    }
}

private func savedStoppedCapture(issues: [ScanIssue]) -> ComparisonCapture {
    ComparisonCapture(rootPath: "/Test.app", capturedAt: Date(), scope: .entireApp,
        findings: [], issues: issues, isPartial: true, includeHidden: false,
        deepCarve: false, excludedPaths: ["/Test.app/Excluded"], collectorBuild: .unknown)
}
