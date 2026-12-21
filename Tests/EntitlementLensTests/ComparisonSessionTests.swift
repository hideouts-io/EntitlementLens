import Foundation
import Testing
@testable import EntitlementLens

@MainActor
struct ComparisonSessionTests {
    @Test
    func liveSelectionsAreIndependentOfTheCurrentScanAndSurviveErrors() async throws {
        let fixture = try ComparisonFixture()
        defer { fixture.remove() }
        let a = try fixture.copyCode("/usr/bin/true", to: "A")
        let b = try fixture.copyCode("/usr/bin/false", to: "B")
        let store = ScanStore()
        store.startFileAppScan(at: a)
        try await waitForComparisonScan(store)
        let current = try #require(store.findings.first)
        store.captureForComparison(.a, at: a)
        await store.comparison.operation?.value
        let first = try #require(store.comparison.pair.a)
        store.captureForComparison(.b, at: b)
        await store.comparison.operation?.value
        let pair = store.comparison.pair
        let second = try #require(pair.b)
        #expect(pair.report?.scope == .mainExecutable)
        #expect(pair.a?.id == first.id)
        #expect(pair.report?.components.first?.a == first.capture.mainFinding)
        #expect(pair.report?.components.first?.b == second.capture.mainFinding)
        try FileManager.default.removeItem(at: a)
        try FileManager.default.removeItem(at: b)
        store.captureForComparison(.b, at: b)
        await store.comparison.operation?.value
        #expect(store.comparison.error != nil)
        #expect(store.comparison.pair.report == pair.report)
        #expect(store.comparison.pair.a?.id == first.id)
        #expect(store.comparison.pair.b?.id == second.id)

        store.swapComparison()
        await store.comparison.operation?.value
        #expect(store.comparison.error == nil)
        #expect(store.comparison.pair.a?.id == second.id)
        #expect(store.comparison.pair.b?.id == first.id)
        #expect(store.comparison.pair.report?.components.first?.a == second.capture.mainFinding)
        #expect(store.findings == [current])
        #expect(store.scannedRoots == [a.standardizedFileURL])
        store.clearComparison()
        #expect(store.comparison.pair.a == nil && store.comparison.pair.b == nil)
        #expect(store.findings == [current])
    }

    @Test
    func lateCapturesCannotOverwriteNewerChoicesOrCancellation() async throws {
        let store = ScanStore()
        let older = URL(fileURLWithPath: "/usr/bin/true")
        let newer = URL(fileURLWithPath: "/usr/bin/false")
        store.captureForComparison(.a, at: older)
        let oldWork = try #require(store.comparison.operation)
        store.captureForComparison(.a, at: newer)
        await store.comparison.operation?.value
        await oldWork.value
        #expect(store.comparison.pair.a?.capture.rootPath == newer.path)
        store.captureForComparison(.b, at: older)
        let pending = try #require(store.comparison.operation)
        store.cancelComparison()
        await pending.value
        #expect(store.comparison.pair.a?.capture.rootPath == newer.path)
        #expect(store.comparison.pair.b == nil)
        #expect(!store.comparison.isBusy)
    }
}

@MainActor
func waitForComparisonScan(_ store: ScanStore) async throws {
    let deadline = ContinuousClock.now.advanced(by: .seconds(30))
    while store.isScanning && ContinuousClock.now < deadline {
        try await Task.sleep(for: .milliseconds(10))
    }
    try #require(!store.isScanning)
    try #require(store.lastError == nil)
}
