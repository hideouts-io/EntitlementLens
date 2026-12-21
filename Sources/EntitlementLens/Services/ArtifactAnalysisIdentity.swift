import Foundation

enum ArtifactAnalysisIdentityError: LocalizedError {
    case missingExecutable(String)
    case externalExecutable(String)
    case changedExecutable(String, String)
    case changedContents(String)

    var errorDescription: String? {
        switch self {
        case let .missingExecutable(path):
            "Could not resolve the executable declared by the bundle at \(path). Check its Info.plist and executable file before scanning again."
        case let .externalExecutable(path):
            "The executable declared by \(path) resolves outside the selected bundle. Select a bundle with a contained executable before scanning again."
        case let .changedExecutable(expected, actual):
            "The executable selected during analysis changed from \(expected) to \(actual). Stop changes to the bundle and scan it again."
        case let .changedContents(path):
            "The bytes of \(path) changed during static evidence collection. Stop changes to the file and scan it again; no finding was retained."
        }
    }
}

/// Compares hashes around path-based native inspection and rejects detected content changes.
struct ArtifactAnalysisIdentity: Sendable {
    let analyzedURL: URL
    let sha256: String

    static func capture(_ file: ClassifiedFile) throws -> ArtifactAnalysisIdentity {
        let analyzedURL = try analyzedURL(for: file)
        try Task.checkCancellation()
        return ArtifactAnalysisIdentity(analyzedURL: analyzedURL, sha256: try ArtifactProvenanceCollector.sha256(analyzedURL))
    }

    static func analyzedURL(for file: ClassifiedFile) throws -> URL {
        let analyzedURL: URL
        if file.kind == .bundle {
            let executable = try bundleExecutable(at: file.url)
            let rootComponents = file.url.resolvingSymlinksInPath().pathComponents
            let executableComponents = executable.resolvingSymlinksInPath().pathComponents
            guard executableComponents.count > rootComponents.count,
                  executableComponents.starts(with: rootComponents) else {
                throw ArtifactAnalysisIdentityError.externalExecutable(file.url.path)
            }
            analyzedURL = executable.standardizedFileURL
        } else {
            analyzedURL = file.url.standardizedFileURL
        }
        return analyzedURL
    }

    /// Bundle instances cache an executable path across updates at the same URL.
    /// Read the current macOS layout directly, leaving other layouts to the system resolver.
    private static func bundleExecutable(at root: URL) throws -> URL {
        let info = root.appendingPathComponent("Contents/Info.plist", isDirectory: false)
        if FileManager.default.fileExists(atPath: info.path) {
            let components = root.resolvingSymlinksInPath().pathComponents
            guard info.resolvingSymlinksInPath().pathComponents.starts(with: components),
                  let dictionary = CFBundleCopyInfoDictionaryInDirectory(root as CFURL) as NSDictionary?,
                  let name = dictionary["CFBundleExecutable"] as? String,
                  !name.isEmpty, name != ".", name != "..", !name.contains("/"), !name.contains("\0") else {
                throw ArtifactAnalysisIdentityError.missingExecutable(root.path)
            }
            return root.appendingPathComponent("Contents/MacOS", isDirectory: true)
                .appendingPathComponent(name, isDirectory: false)
        }
        guard let executable = Bundle(url: root)?.executableURL else {
            throw ArtifactAnalysisIdentityError.missingExecutable(root.path)
        }
        return executable
    }

    func checkedSigning(at codeURL: URL) throws -> SigningDetails {
        let signing = EntitlementExtractor.inspect(codeURL)
        if let nativeExecutable = signing.mainExecutable,
           URL(fileURLWithPath: nativeExecutable).resolvingSymlinksInPath() != analyzedURL.resolvingSymlinksInPath() {
            throw ArtifactAnalysisIdentityError.changedExecutable(analyzedURL.path, nativeExecutable)
        }
        return signing
    }

    func verifyProvenance(_ provenance: ArtifactProvenance) throws {
        guard URL(fileURLWithPath: provenance.analyzedPath).resolvingSymlinksInPath() == analyzedURL.resolvingSymlinksInPath() else {
            throw ArtifactAnalysisIdentityError.changedExecutable(analyzedURL.path, provenance.analyzedPath)
        }
        guard provenance.sha256 == sha256 else {
            throw ArtifactAnalysisIdentityError.changedContents(analyzedURL.path)
        }
    }

    func verifyCurrentContents() throws {
        try Task.checkCancellation()
        guard try ArtifactProvenanceCollector.sha256(analyzedURL) == sha256 else {
            throw ArtifactAnalysisIdentityError.changedContents(analyzedURL.path)
        }
    }
}
