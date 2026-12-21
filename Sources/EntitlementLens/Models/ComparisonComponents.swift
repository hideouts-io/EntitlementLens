import Foundation

private extension ScanFinding {
    var componentRole: ComparisonComponentRole {
        guard kind == .bundle else { return .helper }
        switch (path as NSString).pathExtension.lowercased() {
        case "app": return .embeddedApp
        case "appex": return .appExtension
        case "framework": return .framework
        case "xpc": return .xpcService
        default: return .bundle
        }
    }

    var signingIdentifier: String? {
        guard let identifier = signing?.identifier, !identifier.isEmpty else { return nil }
        return identifier
    }

    func compatible(with other: ScanFinding) -> Bool {
        guard let signingIdentifier, signingIdentifier == other.signingIdentifier,
              componentRole == other.componentRole, signing?.teamIdentifier == other.signing?.teamIdentifier,
              signing?.status == .valid, other.signing?.status == .valid else { return false }
        return true
    }
}

private struct ExecutableObservation: Hashable {
    let path: String
    let sha256: String

    init(_ finding: ScanFinding) {
        path = comparisonPath(finding.provenance.analyzedPath)
        sha256 = finding.provenance.sha256
    }
}

/// Index the unfiltered inventory. Only the location and its ancestors can establish a coverage
/// gap for an unobserved component. Raw-carving skips do not imply a gap in signed declarations.
private struct ComponentIndex {
    var locations: [String: [ScanFinding]] = [:]
    var gaps: [String: [String]] = [:]
    let partial: Bool

    init(capture: ComparisonCapture) throws {
        partial = capture.isPartial
        let root = comparisonPath(capture.rootPath)
        let prefix = root + "/"
        let bundles = Set(capture.findings.filter { $0.kind == .bundle }.map(ExecutableObservation.init))
        for finding in capture.findings {
            try Task.checkCancellation()
            let path = comparisonPath(finding.path)
            guard path.hasPrefix(prefix), finding.kind == .bundle || finding.kind == .machO else { continue }
            if finding.kind == .machO && bundles.contains(ExecutableObservation(finding)) { continue }
            let relative = String(path.dropFirst(prefix.count))
            locations[relative, default: []].append(finding)
        }
        for issue in capture.issues {
            if issue.category == .skipped && issue.operation == .analyzeFile { continue }
            let path = comparisonPath(issue.path)
            if path == root {
                gaps[".", default: []].append(issue.message)
            } else if path.hasPrefix(prefix) {
                gaps[String(path.dropFirst(prefix.count)), default: []].append(issue.message)
            }
        }
        for path in capture.excludedPaths.map(comparisonPath) where path.hasPrefix(prefix) {
            gaps[String(path.dropFirst(prefix.count)), default: []].append("Excluded from the scan.")
        }
    }

    func gap(at relative: String, side: String) -> [String] {
        var location = relative
        while !location.isEmpty {
            if let reasons = gaps[location] {
                return reasons.sorted().map { "\(side) • \(location): \($0)" }
            }
            if location == "." { break }
            location = (location as NSString).deletingLastPathComponent
            if location.isEmpty { location = "." }
        }
        return partial ? ["\(side) was stopped. Coverage of this location is unknown."] : []
    }

    func unmatchedIdentifiers(opposite: ComponentIndex) -> Set<String> {
        Set(locations.filter { opposite.locations[$0.key] == nil }.values.flatMap { $0 }.compactMap(\.signingIdentifier))
    }
}

func compareNestedComponents(
    a: ComparisonCapture, b: ComparisonCapture
) throws -> (components: [ComparisonComponent], rootWarnings: [String]) {
    let left = try ComponentIndex(capture: a)
    let right = try ComponentIndex(capture: b)
    let unmatchedA = left.unmatchedIdentifiers(opposite: right)
    let unmatchedB = right.unmatchedIdentifiers(opposite: left)
    let paths = Set(left.locations.keys).union(right.locations.keys).union(left.gaps.keys).union(right.gaps.keys)
    var results: [ComparisonComponent] = []
    for path in paths.sorted() where path != "." {
        try Task.checkCancellation()
        let aItems = left.locations[path] ?? []
        let bItems = right.locations[path] ?? []
        if aItems.count == 1, bItems.count == 1, let first = aItems.first,
           let second = bItems.first, first.compatible(with: second) {
            results.append(try .matched(relativePath: path, role: first.componentRole, a: first, b: second))
        } else if aItems.isEmpty && bItems.isEmpty {
            let reasons = (left.gaps[path] ?? []).map { "A: \($0)" } + (right.gaps[path] ?? []).map { "B: \($0)" }
            results.append(ComparisonComponent(
                relativePath: path, role: .unassessed, a: nil, b: nil, status: .unavailable,
                comparison: nil, warnings: reasons.sorted()
            ))
        } else {
            let conflicting = aItems.count + bItems.count > 1
            for item in aItems.sorted(by: { $0.id.uuidString < $1.id.uuidString }) {
                results.append(unpaired(
                    path: path, a: item, b: nil, item: item, conflicting: conflicting,
                    oppositeGaps: right.gap(at: path, side: "B"), otherIdentifiers: unmatchedB
                ))
            }
            for item in bItems.sorted(by: { $0.id.uuidString < $1.id.uuidString }) {
                results.append(unpaired(
                    path: path, a: nil, b: item, item: item, conflicting: conflicting,
                    oppositeGaps: left.gap(at: path, side: "A"), otherIdentifiers: unmatchedA
                ))
            }
        }
    }
    // The selected executable may be readable even when enumeration failed at the app root.
    // Surface the gap independently of whether either side yielded nested components.
    let warningsA = (left.gaps["."] ?? []).map { "A • App root: \($0)" }
    let warningsB = (right.gaps["."] ?? []).map { "B • App root: \($0)" }
    return (results, Set(warningsA + warningsB).sorted())
}

private func unpaired(
    path: String, a: ScanFinding?, b: ScanFinding?, item: ScanFinding, conflicting: Bool,
    oppositeGaps: [String], otherIdentifiers: Set<String>
) -> ComparisonComponent {
    let status: ComparisonComponentStatus
    let reasons: [String]
    if conflicting {
        status = .ambiguous
        reasons = ["The location is repeated or the role and signing evidence cannot establish a unique match."]
    } else if !oppositeGaps.isEmpty {
        status = .unavailable
        reasons = oppositeGaps
    } else if let identifier = item.signingIdentifier, otherIdentifiers.contains(identifier) {
        status = .ambiguous
        reasons = ["The signing identifier also appears at a different unmatched location. Review a possible move."]
    } else {
        status = a == nil ? .onlyB : .onlyA
        reasons = []
    }
    return ComparisonComponent(
        relativePath: path, role: item.componentRole, a: a, b: b, status: status, comparison: nil, warnings: reasons
    )
}
