import Darwin
import Foundation

enum ComparisonCaptureError: LocalizedError {
    case executableRequired
    case bundleRequired
    case outsideRoot(String)
    case replacedItem(String)

    var errorDescription: String? {
        switch self {
        case .executableRequired:
            "Compare requires a Mach-O executable or a code bundle containing one. Use Scan File/App for property lists."
        case .bundleRequired:
            "Entire app comparison requires a code bundle. Choose an app or switch to Main executable only."
        case let .outsideRoot(path):
            "The code at \(path) resolves outside the selection. Choose an app with contained executables."
        case let .replacedItem(path):
            "The item at \(path) changed during capture. Wait for changes to finish and select it again."
        }
    }
}

extension ComparisonCapture {
    /// Capture the selected code only. Regular scans, installed counterparts and host policy are independent.
    @concurrent
    static func capture(
        at url: URL, scope: ComparisonScope, collectorBuild: CollectorBuildProvenance
    ) async throws -> ComparisonCapture {
        let file = try ScanFileIntake.validatedFile(at: url)
        let root = file.url.standardizedFileURL
        guard file.kind == .machO || file.kind == .bundle else {
            throw ComparisonCaptureError.executableRequired
        }
        guard scope == .mainExecutable || file.kind == .bundle else { throw ComparisonCaptureError.bundleRequired }
        let selected = try ComparisonCodeRead(file: file)
        let main = try selected.finding()
        let capturedAt = Date()
        let inventory: ComparisonInventory
        switch scope {
        case .mainExecutable:
            inventory = ComparisonInventory(findings: [main], issues: [])
        case .entireApp:
            inventory = try await ComparisonInventory.collect(root: root, main: main, collectorBuild: collectorBuild)
            try selected.verify()
        }
        try Task.checkCancellation()
        return ComparisonCapture(
            rootPath: root.path, capturedAt: capturedAt, scope: scope, findings: inventory.findings,
            issues: inventory.issues, isPartial: false, includeHidden: true, deepCarve: false,
            excludedPaths: [], collectorBuild: collectorBuild
        )
    }
}

/// Native signing inspection and the architecture parser operate by path. Bracket their reads
/// with file identities and hashes, including the selected bundle's executable mapping.
struct ComparisonCodeRead {
    private let file: ClassifiedFile
    private let selectedItem: ComparisonItemIdentity
    private let executableItem: ComparisonItemIdentity
    private let identity: ArtifactAnalysisIdentity

    init(file: ClassifiedFile) throws {
        try Task.checkCancellation()
        self.file = file
        selectedItem = try ComparisonItemIdentity(file.url)
        let executable = try Self.executable(for: file)
        executableItem = try ComparisonItemIdentity(executable)
        guard let code = try FileClassifier.classify(executable), code.kind == .machO else {
            throw ComparisonCaptureError.executableRequired
        }
        identity = try ArtifactAnalysisIdentity.capture(code)
    }

    /// Keep a framework's real versioned executable path so enumerating it separately cannot double count it.
    private static func executable(for file: ClassifiedFile) throws -> URL {
        let executable = try ArtifactAnalysisIdentity.analyzedURL(for: file)
        guard file.kind == .bundle else { return executable }
        let root = file.url.resolvingSymlinksInPath().pathComponents
        let resolved = executable.resolvingSymlinksInPath().pathComponents
        guard resolved.starts(with: root), resolved.count > root.count else {
            throw ArtifactAnalysisIdentityError.externalExecutable(file.url.path)
        }
        return file.url.appendingPathComponent(resolved.dropFirst(root.count).joined(separator: "/"), isDirectory: false)
    }

    func finding() throws -> ScanFinding {
        try verifyItems()
        let signing = try identity.checkedSigning(at: identity.analyzedURL)
        let provenance = try ArtifactProvenanceCollector.collectSelectedExecutable(identity.analyzedURL)
        try identity.verifyProvenance(provenance)
        try verify()
        return ScanFinding(
            id: UUID(), path: file.url.standardizedFileURL.path, kind: file.kind,
            fileFormat: file.format, fileSize: file.fileSize,
            signing: signing, provenance: provenance, installedCounterpart: nil, runningBoardPolicies: [],
            embeddedObjects: [], warnings: signing.extractionWarnings, staticFeatures: nil
        )
    }

    func verify() throws {
        try verifyItems()
        try identity.verifyCurrentContents()
        try verifyItems()
    }

    private func verifyItems() throws {
        try Task.checkCancellation()
        guard try ComparisonItemIdentity(file.url) == selectedItem,
              try Self.executable(for: file) == identity.analyzedURL,
              try ComparisonItemIdentity(identity.analyzedURL) == executableItem else {
            throw ComparisonCaptureError.replacedItem(file.url.path)
        }
    }
}

private struct ComparisonItemIdentity: Equatable {
    let device: dev_t
    let inode: ino_t
    let changedSeconds: Int
    let changedNanoseconds: Int

    init(_ url: URL) throws {
        var metadata = stat()
        guard lstat(url.path, &metadata) == 0 else {
            throw ArtifactProvenanceError.metadataFailed(url.path, errno)
        }
        guard metadata.st_mode & S_IFMT != S_IFLNK else { throw ScanFileIntakeError.symbolicLink(url.path) }
        device = metadata.st_dev
        inode = metadata.st_ino
        changedSeconds = metadata.st_ctimespec.tv_sec
        changedNanoseconds = metadata.st_ctimespec.tv_nsec
    }
}
