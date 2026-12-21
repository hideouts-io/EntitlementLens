import Foundation

struct ComparisonInventory: Sendable {
    let findings: [ScanFinding]
    let issues: [ScanIssue]

    static func collect(
        root: URL, main: ScanFinding, collectorBuild: CollectorBuildProvenance
    ) async throws -> ComparisonInventory {
        let configuration = ScanConfiguration(
            collectorBuild: collectorBuild, roots: [root], includeHidden: true, deepCarve: false,
            maximumWorkerCount: 1, queueCapacity: 1, maximumCarveBytes: 0, excludedPathPrefixes: []
        )
        let collector = ComponentCollector(root: root, main: main)
        await DirectoryEnumerator.enumerate(configuration: configuration) { event in
            await collector.receive(event)
        }
        try Task.checkCancellation()
        return try await collector.result()
    }
}

/// The enumerator emits bundles before their descendants. Remember each actual executable
/// path so a bundle and its executable represent one component, regardless of content hashes.
private actor ComponentCollector {
    private let root: URL
    private let resolvedRoot: [String]
    private var findings: [ScanFinding]
    private var executables: Set<String>
    private var issues: [ScanIssue] = []
    private var failure: Error?

    init(root: URL, main: ScanFinding) {
        self.root = root
        resolvedRoot = root.resolvingSymlinksInPath().pathComponents
        findings = [main]
        executables = [comparisonPath(main.provenance.analyzedPath)]
    }

    func receive(_ event: FileEnumerationEvent) {
        guard failure == nil, !Task.isCancelled else { return }
        switch event {
        case let .issue(issue):
            issues.append(issue)
        case let .url(item):
            let url = item.standardizedFileURL
            guard url.path != root.path, !executables.contains(comparisonPath(url.path)) else { return }
            let file: ClassifiedFile
            do {
                guard url.resolvingSymlinksInPath().pathComponents.starts(with: resolvedRoot) else {
                    throw ComparisonCaptureError.outsideRoot(url.path)
                }
                guard let classified = try FileClassifier.classify(url),
                      classified.kind == .bundle || classified.kind == .machO else { return }
                file = classified
            } catch {
                issues.append(AccessIssueClassifier.classify(error: error, path: url.path, operation: .classifyFile))
                return
            }
            do {
                let finding = try ComparisonCodeRead(file: file).finding()
                findings.append(finding)
                executables.insert(comparisonPath(finding.provenance.analyzedPath))
            } catch let error as ArtifactAnalysisIdentityError {
                switch error {
                case .changedContents, .changedExecutable: failure = error
                case .missingExecutable, .externalExecutable: recordIssue(error, url: url)
                }
            } catch ComparisonCaptureError.replacedItem(let path) {
                failure = ComparisonCaptureError.replacedItem(path)
            } catch is CancellationError {
                failure = CancellationError()
            } catch {
                recordIssue(error, url: url)
            }
        }
    }

    private func recordIssue(_ error: Error, url: URL) {
        issues.append(AccessIssueClassifier.classify(error: error, path: url.path, operation: .analyzeFile))
    }

    func result() throws -> ComparisonInventory {
        if let failure { throw failure }
        return ComparisonInventory(findings: findings, issues: issues)
    }
}
