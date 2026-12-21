import SwiftUI

extension ComparisonScope {
    var title: String {
        switch self {
        case .mainExecutable: "Main executable only"
        case .entireApp: "Entire app"
        }
    }

    var selectionHint: String {
        switch self {
        case .mainExecutable: "Choose an app or Mach-O file. Helpers and extensions are outside this comparison."
        case .entireApp: "Choose an app or code bundle. Nested code and collection gaps will be listed separately."
        }
    }
}

struct CompareView: View {
    @Bindable var store: ScanStore
    @Environment(\.dismiss) private var dismiss
    private var session: ComparisonSession { store.comparison }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Label("Compare", systemImage: "rectangle.split.2x1")
                    .font(.title2.bold())
                Spacer()
                Button("Clear") { store.clearComparison() }
                    .accessibilityIdentifier("compare.clear")
                    .disabled(session.isBusy || store.isWritingScan || (session.pair.a == nil && session.pair.b == nil))
                Button("Done") { dismiss() }
                    .keyboardShortcut(.cancelAction)
                    .accessibilityIdentifier("compare.done")
                    .disabled(store.isWritingScan)
            }
            HStack {
                Picker("Next capture", selection: $store.comparison.scope) {
                    ForEach(ComparisonScope.allCases, id: \.self) { scope in
                        Text(scope.title).tag(scope).accessibilityIdentifier("compare.scope.\(scope.rawValue)")
                    }
                }
                .pickerStyle(.segmented)
                .fixedSize()
                .accessibilityIdentifier("compare.scope")
                Spacer()
                Button("Open Saved Scan…") { store.chooseSavedScan() }
                    .accessibilityIdentifier("compare.open")
            }
            .disabled(session.isBusy || store.isWritingScan)
            HStack(alignment: .top, spacing: 12) {
                input(.a, selection: session.pair.a)
                Button { store.swapComparison() } label: {
                    Image(systemName: "arrow.left.arrow.right").frame(width: 22, height: 24)
                }
                .accessibilityLabel("Swap A and B")
                .accessibilityIdentifier("compare.swap")
                .help("Reverse the comparison using captured values")
                .disabled(session.isBusy || store.isWritingScan || session.pair.report == nil)
                .padding(.top, 10)
                input(.b, selection: session.pair.b)
            }
            feedback
            Divider()
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    if let report = session.pair.report {
                        CompareReportView(report: report)
                    } else if let input = session.pair.a ?? session.pair.b {
                        ComparisonEvidenceView(capture: input.capture)
                    } else {
                        ContentUnavailableView("Choose two apps or versions", systemImage: "rectangle.split.2x1",
                            description: Text("A is the baseline. Choose B to see differences in signed declarations. Captures stay in memory until you clear them or quit."))
                            .padding(.top, 45)
                    }
                }
                .id([session.pair.a?.id, session.pair.b?.id])
                .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
        .padding(20)
        .frame(minWidth: 800, idealWidth: 960, minHeight: 510, idealHeight: 660)
        .interactiveDismissDisabled(store.isWritingScan)
        .onDisappear { store.cancelComparison() }
    }

    @ViewBuilder
    private var feedback: some View {
        if let activity = session.activity {
            HStack {
                ProgressView().controlSize(.small)
                Text(activity + "…").font(.callout)
                Text("Previous selections remain visible.").foregroundStyle(.secondary)
                Spacer()
                Button("Cancel") { store.cancelComparison() }.accessibilityIdentifier("compare.cancel")
            }
        } else if let error = session.error {
            Label(error, systemImage: "exclamationmark.triangle")
                .foregroundStyle(.red).textSelection(.enabled).accessibilityIdentifier("compare.error")
        } else if let notice = session.notice {
            Text(notice).foregroundStyle(.secondary).accessibilityIdentifier("compare.notice")
        }
    }

    private func input(_ side: ComparisonSide, selection: ComparisonInput?) -> some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 5) {
                HStack {
                    Text(side.rawValue).font(.headline).foregroundStyle(.secondary)
                    if let selection {
                        Text(verbatim: (selection.capture.rootPath as NSString).lastPathComponent)
                            .font(.headline).lineLimit(1).truncationMode(.middle)
                            .help(selection.capture.rootPath)
                    }
                    Spacer()
                    if let selection, selection.savedFile == nil {
                        Button { store.saveComparison(selection.capture) } label: {
                            Image(systemName: "square.and.arrow.down")
                        }
                        .help("Save Scan…").accessibilityLabel("Save \(side.rawValue) scan")
                        .accessibilityIdentifier("compare.save.\(side.rawValue)")
                    }
                    Button("Choose \(side.rawValue)…") { store.chooseForComparison(side) }
                        .accessibilityIdentifier("compare.choose.\(side.rawValue)")
                }
                .disabled(session.isBusy || store.isWritingScan)
                if let selection {
                    let capture = selection.capture
                    HStack {
                        Text(selection.savedFile == nil ? "Live" : "Saved · Read-only")
                        Text("· \(capture.scope.title)")
                        if capture.isPartial {
                            Text("Partial").foregroundStyle(.orange).bold()
                        } else {
                            Text("Finished")
                        }
                    }
                    .accessibilityElement(children: .combine)
                    .accessibilityIdentifier("compare.origin.\(side.rawValue)")
                    Text(capture.capturedAt.formatted(date: .abbreviated, time: .standard))
                        .foregroundStyle(.secondary)
                    if let main = capture.mainFinding {
                        Text(main.signing?.status.title ?? "Signature unavailable")
                        Text(verbatim: main.provenance.sha256)
                            .font(.system(.caption, design: .monospaced))
                            .textSelection(.enabled).lineLimit(2).fixedSize(horizontal: false, vertical: true)
                            .accessibilityIdentifier("compare.hash.\(side.rawValue)")
                    } else {
                        Text("Main executable evidence unavailable").foregroundStyle(.orange)
                    }
                    Text("Collector · \(capture.collectorBuild.exactSourceCommit ?? capture.collectorBuild.state.rawValue)")
                        .foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle).textSelection(.enabled)
                } else {
                    Text(session.scope.selectionHint).foregroundStyle(.secondary)
                }
            }
            .font(.caption)
            .frame(maxWidth: .infinity, minHeight: 112, alignment: .topLeading)
            .padding(6)
        }
    }
}
