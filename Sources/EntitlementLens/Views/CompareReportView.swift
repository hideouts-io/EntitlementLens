import SwiftUI

private extension ComparisonComponentStatus {
    var label: String {
        switch self {
        case .matched: "Matched"
        case .onlyA: "Only in A"
        case .onlyB: "Only in B"
        case .ambiguous: "Uncertain match"
        case .unavailable: "Unassessed"
        }
    }
}

struct CompareReportView: View {
    let report: ComparisonReport

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("A → B").font(.headline)
                Text(report.scope.title).font(.headline).foregroundStyle(.secondary)
                    .accessibilityIdentifier("compare.report.scope")
            }
            if report.scope == .mainExecutable {
                Text("Helpers, extensions and other nested code were outside this comparison.")
                    .accessibilityIdentifier("compare.report.exclusions")
            }
            Text("Signed declarations describe requested capabilities. Actual use and runtime access require separate evidence.")
                .font(.callout).foregroundStyle(.secondary)
            ForEach(report.warnings, id: \.self) { warning in
                Label(warning, systemImage: "exclamationmark.triangle").foregroundStyle(.orange)
            }
            ForEach([ComparisonComponentStatus.matched, .onlyA, .onlyB, .ambiguous, .unavailable], id: \.self) { status in
                let components = report.components.filter { $0.status == status }
                if !components.isEmpty {
                    Text("\(status.label) (\(components.count))").font(.headline)
                        .accessibilityIdentifier("compare.group.\(status.rawValue)")
                    PagedEvidenceView(items: components) { component in
                        ComponentView(component: component)
                    }
                }
            }
        }
    }
}

private struct ComponentView: View {
    let component: ComparisonComponent
    @State private var expanded = false

    var body: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 7) {
                HStack {
                    Text(component.role.title).font(.headline)
                    if component.role != .mainExecutable {
                        Text(verbatim: component.relativePath)
                            .textSelection(.enabled).lineLimit(2).truncationMode(.middle)
                    }
                }
                if let comparison = component.comparison {
                    Text(comparison.summary).textSelection(.enabled)
                        .accessibilityIdentifier("compare.summary.\(component.relativePath)")
                    if !comparison.isComplete || comparison.scopes.contains(where: \.hasMissingArchitecture) {
                        Label("Some architectures or declarations cannot be compared. Review coverage below.",
                              systemImage: "exclamationmark.triangle").foregroundStyle(.orange)
                    }
                }
                ForEach(component.warnings, id: \.self) { PagedTextView(text: $0) }
                DisclosureGroup("Inspect signing and entitlements", isExpanded: $expanded) {
                    if expanded {
                        VStack(alignment: .leading, spacing: 10) {
                            if let a = component.a { ComparisonFindingView(side: "A", finding: a) }
                            if let b = component.b { ComparisonFindingView(side: "B", finding: b) }
                            if let comparison = component.comparison {
                                Text("Counts include each scope. The standard dictionary has no architecture label.")
                                    .font(.caption).foregroundStyle(.secondary)
                                PagedEvidenceView(items: comparison.scopes) { scope in
                                    EntitlementScopeView(comparison: scope, left: "A", right: "B",
                                        prefix: "compare.\(component.relativePath)", changeTitle: { $0.comparisonTitle })
                                }
                            }
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(.top, 6)
                    }
                }
                .accessibilityIdentifier("compare.component.\(component.relativePath)")
            }
            .frame(maxWidth: .infinity, alignment: .leading).padding(6)
        }
    }
}

struct ComparisonEvidenceView: View {
    let capture: ComparisonCapture

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Choose the other side to compare").font(.headline)
            PagedTextView(text: capture.rootPath)
            if capture.isPartial {
                Label("Partial scan. Unvisited files were not assessed.", systemImage: "exclamationmark.triangle")
                    .foregroundStyle(.orange).accessibilityIdentifier("compare.partial")
            }
            if !capture.issues.isEmpty {
                DisclosureGroup("Collection notes (\(capture.issues.count))") {
                    PagedEvidenceView(items: capture.issues) { issue in
                        PagedTextView(text: "\(issue.path) · \(issue.message)")
                    }
                }
            }
            Text("Captured findings (\(capture.findings.count))").font(.subheadline.bold())
            PagedEvidenceView(items: capture.findings) { finding in
                DisclosureGroup {
                    ComparisonFindingView(side: "Captured", finding: finding)
                } label: {
                    Text(verbatim: finding.path).lineLimit(2).truncationMode(.middle)
                }
            }
        }
    }
}

private struct ComparisonFindingView: View {
    let side: String
    let finding: ScanFinding

    var body: some View {
        VStack(alignment: .leading, spacing: 5) {
            Text("\(side) · \(finding.signing?.status.title ?? finding.kind.title)").font(.subheadline.bold())
            PagedTextView(text: finding.provenance.analyzedPath)
            PagedTextView(text: "SHA-256 \(finding.provenance.sha256)")
            if let signing = finding.signing {
                Text("Identifier \(signing.identifier ?? "unavailable") · Team \(signing.teamIdentifier ?? "unavailable")")
                    .textSelection(.enabled)
                ForEach(entitlementSourceGroups(signing), id: \.source) { group in
                    DisclosureGroup("\(group.source.title) · \(group.status.title)") {
                        if case let .unavailable(reason) = group.collectionState {
                            PagedTextView(text: reason)
                        } else if group.collectionState == nil {
                            Text("Collection completeness unknown.")
                        } else if group.entitlements.isEmpty {
                            Text("No signed declarations in this scope.")
                        }
                        EntitlementEntriesView(entries: group.entitlements, highlightedKey: nil)
                        ForEach(group.warnings, id: \.self) { PagedTextView(text: $0) }
                    }
                }
            }
            ForEach(finding.warnings, id: \.self) { PagedTextView(text: $0) }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}
