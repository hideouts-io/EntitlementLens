import Darwin
import Foundation

struct SavedScanInputs: Sendable {
    let urls: [URL]
    let findings: [[ScanFinding]]
}

/// Only the explicitly selected file is read. The recorded roots and executable paths are evidence.
enum SavedScanFile {
    static func load(from url: URL) throws -> ComparisonCapture {
        let data: Data
        do {
            data = try StaticResearchFileReader.sourceData(at: url, maximumBytes: SavedScanCodec.maximumBytes)
        } catch StaticResearchFileError.limitExceeded {
            throw SavedScanError.fileTooLarge
        } catch let error as StaticResearchFileError {
            throw SavedScanError.fileAccess(error)
        }
        return try SavedScanCodec.decode(data)
    }

    static func save(_ capture: ComparisonCapture, to url: URL) async throws {
        try await save(capture, to: url, protecting: SavedScanInputs(urls: [], findings: []))
    }

    @concurrent
    static func save(_ capture: ComparisonCapture, to url: URL, protecting inputs: SavedScanInputs) async throws {
        let data = try SavedScanCodec.encode(capture)
        try Task.checkCancellation()
        try await writeExport(to: url) {
            try validateDestination(url, capture: capture, inputs: inputs)
            return data
        }
    }

    /// Check the selected destination and its parent aliases without resolving paths in a snapshot.
    private static func validateDestination(_ url: URL, capture: ComparisonCapture, inputs: SavedScanInputs) throws {
        guard url.isFileURL, url.host == nil || url.host == "" || url.host == "localhost",
              url.path.hasPrefix("/"), !url.path.contains("\0"), !url.lastPathComponent.isEmpty,
              !url.pathComponents.contains(".."), !url.pathComponents.contains(".") else {
            throw SavedScanError.unsafeDestination
        }
        let parent = url.deletingLastPathComponent().resolvingSymlinksInPath()
        let resolved = parent.appendingPathComponent(url.lastPathComponent, isDirectory: false)
        let roots = ([capture.rootPath] + inputs.urls.flatMap { [$0.path, $0.resolvingSymlinksInPath().path] })
            .map { comparisonPath($0).lowercased() }
        for rawPath in [url.standardizedFileURL.path, resolved.path] {
            let path = comparisonPath(rawPath).lowercased()
            guard !roots.contains(where: { path == $0 || path.hasPrefix($0 + "/") }) else {
                throw SavedScanError.unsafeDestination
            }
        }
        var info = stat()
        guard lstat(url.path, &info) == 0 else {
            let code = errno
            if code == ENOENT { return }
            throw SavedScanError.fileAccess(.filesystem(operation: "inspect save destination", path: url.path, code: code))
        }
        let observations = [capture.findings] + inputs.findings
        guard info.st_mode & S_IFMT == S_IFREG, info.st_nlink == 1, !observations.joined().contains(where: {
            $0.provenance.deviceID == UInt64(exactly: info.st_dev) && $0.provenance.inode == info.st_ino
        }) else { throw SavedScanError.unsafeDestination }
    }
}
