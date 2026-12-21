import AppKit
import Foundation

enum ComparisonSide: String, Sendable {
    case a = "A"
    case b = "B"
}

struct ComparisonInput: Sendable, Identifiable {
    let id = UUID()
    let capture: ComparisonCapture
    let savedFile: URL?
}

/// Only a complete, successful operation replaces the currently displayed pair.
struct ComparisonPair: Sendable {
    let a: ComparisonInput?
    let b: ComparisonInput?
    let report: ComparisonReport?

    @concurrent
    static func evaluate(a: ComparisonInput?, b: ComparisonInput?) async throws -> ComparisonPair {
        try Task.checkCancellation()
        let report: ComparisonReport?
        if let a, let b {
            report = try ComparisonReport.compare(a: a.capture, b: b.capture)
        } else {
            report = nil
        }
        try Task.checkCancellation()
        return ComparisonPair(a: a, b: b, report: report)
    }

    func replacing(_ side: ComparisonSide, with selection: ComparisonInput) async throws -> ComparisonPair {
        switch side {
        case .a: try await Self.evaluate(a: selection, b: b)
        case .b: try await Self.evaluate(a: a, b: selection)
        }
    }
}

struct ComparisonSession {
    var scope: ComparisonScope = .mainExecutable
    var pair = ComparisonPair(a: nil, b: nil, report: nil)
    var revision = UUID()
    var activity: String?
    var error: String?
    var notice: String?
    var operation: Task<Void, Never>?
    var isBusy: Bool { operation != nil }
}

extension ScanStore {
    func chooseForComparison(_ side: ComparisonSide) {
        let panel = NSOpenPanel()
        panel.title = "Choose \(side.rawValue)"
        panel.message = comparison.scope.selectionHint
        panel.prompt = "Choose \(side.rawValue)"
        panel.canChooseDirectories = false
        panel.canChooseFiles = true
        panel.treatsFilePackagesAsDirectories = false
        panel.allowsMultipleSelection = false
        panel.resolvesAliases = false
        guard panel.runModal() == .OK, let url = panel.url else { return }
        captureForComparison(side, at: url)
    }

    func captureForComparison(_ side: ComparisonSide, at url: URL) {
        let scope = comparison.scope
        let collector = CollectorBuildProvenance.bundled(in: .main)
        updateComparison("Reading \(side.rawValue)") { pair in
            let capture = try await ComparisonCapture.capture(at: url, scope: scope, collectorBuild: collector)
            return try await pair.replacing(side, with: ComparisonInput(capture: capture, savedFile: nil))
        }
    }

    func swapComparison() {
        guard comparison.pair.a != nil, comparison.pair.b != nil else { return }
        updateComparison("Swapping A and B") { pair in
            try await ComparisonPair.evaluate(a: pair.b, b: pair.a)
        }
    }

    func clearComparison() {
        comparison.operation?.cancel()
        comparison = ComparisonSession()
    }

    func cancelComparison() {
        guard comparison.isBusy else { return }
        comparison.operation?.cancel()
        comparison.revision = UUID()
        comparison.operation = nil
        comparison.activity = nil
        comparison.notice = "Cancelled. Current selections are unchanged."
    }

    func updateComparison(_ activity: String, perform: @escaping @Sendable (ComparisonPair) async throws -> ComparisonPair) {
        comparison.operation?.cancel()
        let revision = UUID()
        let previous = comparison.pair
        comparison.revision = revision
        comparison.activity = activity
        comparison.error = nil
        comparison.notice = nil
        comparison.operation = Task { [weak self] in
            defer {
                if let self, self.comparison.revision == revision {
                    self.comparison.activity = nil
                    self.comparison.operation = nil
                }
            }
            do {
                let next = try await perform(previous)
                try Task.checkCancellation()
                guard let self, self.comparison.revision == revision else { return }
                self.comparison.pair = next
            } catch {
                guard let self, self.comparison.revision == revision else { return }
                self.comparison.error = "\(activity) failed. \(error.localizedDescription) Current selections are unchanged."
            }
        }
    }
}
