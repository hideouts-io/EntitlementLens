import Foundation

enum ComparisonComponentStatus: String, Sendable {
    case matched, onlyA, onlyB, ambiguous, unavailable
}

enum ComparisonComponentRole: String, Sendable {
    case mainExecutable, embeddedApp, appExtension, framework, xpcService, bundle, helper, unassessed

    var title: String {
        switch self {
        case .mainExecutable: "Main executable"
        case .embeddedApp: "Embedded app"
        case .appExtension: "App extension"
        case .framework: "Framework"
        case .xpcService: "XPC service"
        case .bundle: "Code bundle"
        case .helper: "Helper"
        case .unassessed: "Unassessed location"
        }
    }
}

extension EntitlementDifferenceKind {
    var comparisonTitle: String {
        switch self {
        case .added: "Only in B"
        case .removed: "Only in A"
        default: title
        }
    }
}

struct ComparisonComponent: Identifiable, Hashable, Sendable {
    let relativePath: String
    let role: ComparisonComponentRole
    let a: ScanFinding?
    let b: ScanFinding?
    let status: ComparisonComponentStatus
    let comparison: EntitlementComparison?
    let warnings: [String]

    var id: String {
        "\(a?.id.uuidString ?? "-"):\(b?.id.uuidString ?? "-"):\(relativePath)"
    }

    static func matched(
        relativePath: String, role: ComparisonComponentRole, a: ScanFinding?, b: ScanFinding?
    ) throws -> ComparisonComponent {
        guard let aSigning = a?.signing, let a, let bSigning = b?.signing, let b else {
            let sides = [a?.signing == nil ? "A" : nil, b?.signing == nil ? "B" : nil]
                .compactMap { $0 }.joined(separator: " and ")
            return ComparisonComponent(
                relativePath: relativePath, role: role, a: a, b: b, status: .unavailable, comparison: nil,
                warnings: ["No signing observation for \(sides) at this location. Differences are unknown."]
            )
        }
        let report = try compareEntitlements(
            sourceSigning: aSigning, sourceSlices: a.provenance.machOSlices, sourceLabel: "A",
            installedSigning: bSigning, installedSlices: b.provenance.machOSlices, installedLabel: "B"
        )
        return ComparisonComponent(
            relativePath: relativePath, role: role, a: a, b: b, status: .matched,
            comparison: report, warnings: report.warnings
        )
    }
}

/// Comparisons use retained observations exclusively, including after swapping sides or reopening a scan.
struct ComparisonReport: Hashable, Sendable {
    let scope: ComparisonScope
    let components: [ComparisonComponent]
    let warnings: [String]

    static func compare(a: ComparisonCapture, b: ComparisonCapture) throws -> ComparisonReport {
        try Task.checkCancellation()
        let main = try ComparisonComponent.matched(
            relativePath: ".", role: .mainExecutable, a: a.mainFinding, b: b.mainFinding
        )
        var warnings: [String] = []
        if a.isPartial { warnings.append("A is partial. Unvisited code in A is unknown.") }
        if b.isPartial { warnings.append("B is partial. Unvisited code in B is unknown.") }
        guard a.scope == .entireApp, b.scope == .entireApp else {
            if a.scope != b.scope {
                warnings.append("The shared scope is the main executable. Capture both entire apps to assess nested code.")
            }
            return ComparisonReport(scope: .mainExecutable, components: [main], warnings: warnings)
        }
        let nested = try compareNestedComponents(a: a, b: b)
        return ComparisonReport(
            scope: .entireApp, components: [main] + nested.components, warnings: warnings + nested.rootWarnings
        )
    }
}
