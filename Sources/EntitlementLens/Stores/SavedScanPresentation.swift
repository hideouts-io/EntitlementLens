import AppKit
import Foundation
import UniformTypeIdentifiers

struct DirectCapture {
    let scope: ComparisonScope
    let startedAt: Date
}

extension ScanStore {
    var canSaveCurrentScan: Bool {
        directCapture != nil && !isScanning && !isWritingScan && !isRunningPrivilegedRetry
            && scannedRoots.count == 1 && (scanWasCancelled || !findings.isEmpty)
    }

    /// Take the entire observation on the main actor, before presenting a save panel.
    var currentCapture: ComparisonCapture? {
        guard canSaveCurrentScan, let directCapture, let root = scannedRoots.first else { return nil }
        return ComparisonCapture(
            rootPath: root.path, capturedAt: directCapture.startedAt, scope: directCapture.scope,
            findings: findings, issues: issues, isPartial: scanWasCancelled, includeHidden: scannedIncludeHidden,
            deepCarve: scannedDeepCarve, excludedPaths: scannedExcludedPaths, collectorBuild: collectorBuild
        )
    }

    func saveCurrentScan() {
        guard let capture = currentCapture else { return }
        saveComparison(capture)
    }

    /// Only live selections and the selected snapshot file may be resolved when checking for aliases.
    var protectedScanInputs: SavedScanInputs {
        var urls = directCapture == nil ? [] : scannedRoots
        var observations = [findings]
        for input in [comparison.pair.a, comparison.pair.b].compactMap({ $0 }) {
            if let file = input.savedFile {
                urls.append(file)
            } else {
                urls.append(URL(filePath: input.capture.rootPath, directoryHint: .inferFromPath))
                observations.append(input.capture.findings)
            }
        }
        return SavedScanInputs(urls: urls, findings: observations)
    }

    private func savedScanFileType() -> UTType? {
        guard let type = UTType(filenameExtension: "elscan") else {
            let message = "macOS could not resolve the .elscan file type. Reopen EntitlementLens and try again."
            if showsComparison { comparison.error = message } else { lastError = message }
            return nil
        }
        return type
    }

    func saveComparison(_ capture: ComparisonCapture) {
        guard !isWritingScan else { return }
        let panel = NSSavePanel()
        panel.title = "Save Scan"
        panel.message = "Local snapshots include file paths, signing evidence and scan details. Keep this file private."
        panel.nameFieldStringValue = "EntitlementLens.elscan"
        guard let fileType = savedScanFileType() else { return }
        panel.allowedContentTypes = [fileType]
        guard panel.runModal() == .OK, let url = panel.url else { return }
        let inputs = protectedScanInputs
        isWritingScan = true
        comparison.notice = nil
        comparison.error = nil
        Task {
            defer { isWritingScan = false }
            do {
                try await SavedScanFile.save(capture, to: url, protecting: inputs)
                if showsComparison { comparison.notice = "Saved \(url.lastPathComponent)." }
            } catch {
                let message = "Could not save \(url.lastPathComponent). \(error.localizedDescription)"
                if showsComparison { comparison.error = message } else { lastError = message }
            }
        }
    }

    func chooseSavedScan() {
        let panel = NSOpenPanel()
        panel.title = "Open Saved Scan"
        panel.prompt = "Use as A"
        panel.message = "Review a local .elscan file as baseline A. Original files stay closed."
        panel.canChooseDirectories = false
        panel.canChooseFiles = true
        panel.allowsMultipleSelection = false
        panel.resolvesAliases = false
        guard let fileType = savedScanFileType() else { return }
        panel.allowedContentTypes = [fileType]
        guard panel.runModal() == .OK, let url = panel.url else { return }
        openSavedScan(at: url)
    }

    func openSavedScan(at url: URL) {
        showsComparison = true
        updateComparison("Opening \(url.lastPathComponent)") { _ in
            let capture = try await Self.readSnapshot(at: url)
            return try await ComparisonPair.evaluate(a: ComparisonInput(capture: capture, savedFile: url), b: nil)
        }
    }

    @concurrent
    private nonisolated static func readSnapshot(at url: URL) async throws -> ComparisonCapture {
        try SavedScanFile.load(from: url)
    }
}
