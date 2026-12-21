import Foundation

enum ComparisonScope: String, Codable, CaseIterable, Sendable {
    case mainExecutable
    case entireApp
}

/// Cocoa may enumerate /var/... under its /private/var/... alias. Recognize only macOS's
/// known prefixes. Comparing retained paths must never resolve a symlink on today's disk.
func comparisonPath(_ path: String) -> String {
    for alias in ["/private/var", "/private/tmp", "/private/etc"] where path == alias || path.hasPrefix(alias + "/") {
        return String(path.dropFirst("/private".count))
    }
    return path
}

/// A frozen selection. Paths identify observations and never authorize another read.
struct ComparisonCapture: Codable, Hashable, Sendable {
    let rootPath: String
    let capturedAt: Date
    let scope: ComparisonScope
    let findings: [ScanFinding]
    let issues: [ScanIssue]
    let isPartial: Bool
    let includeHidden: Bool
    let deepCarve: Bool
    let excludedPaths: [String]
    let collectorBuild: CollectorBuildProvenance

    var mainFinding: ScanFinding? {
        let root = comparisonPath(rootPath)
        return findings.first { comparisonPath($0.path) == root && ($0.kind == .bundle || $0.kind == .machO) }
    }
}
