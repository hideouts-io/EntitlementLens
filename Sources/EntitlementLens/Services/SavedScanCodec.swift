import Foundation

enum SavedScanError: LocalizedError {
    case invalid(String)
    case unsupportedVersion
    case fileTooLarge
    case tooManyRecords
    case unsafeDestination
    case fileAccess(StaticResearchFileError)

    var errorDescription: String? {
        switch self {
        case .invalid(let reason):
            "Invalid .elscan data. \(reason)"
        case .unsupportedVersion:
            "Unsupported saved scan version. Open a version 1 .elscan file."
        case .fileTooLarge:
            "Saved scans are limited to \(SavedScanCodec.maximumBytes) bytes. Choose a smaller scan."
        case .tooManyRecords:
            "A saved scan can contain up to \(SavedScanCodec.maximumRecords) findings and issues combined."
        case .unsafeDestination:
            "Choose a separate local .elscan file outside the inspected apps. Active inputs and links cannot be replaced."
        case .fileAccess(let error):
            switch error {
            case let .filesystem(operation, _, code):
                "Could not \(operation) for the saved scan (errno \(code)). Choose a regular local .elscan file without links."
            case .changedDuringRead:
                "The .elscan file changed while it was being read. Retry with an unchanged file."
            case let .cleanupFailed(_, code, _):
                "Reading and closing the .elscan file failed (close errno \(code)). Check the file and try again."
            default:
                "Choose a regular local .elscan file without symbolic links."
            }
        }
    }
}

/// Version 1 uses UTF-8 JSON Lines: one manifest, then all findings, then all issues.
/// Each line shares the research reader's 16 MiB, 64-level, 200,000-node and 1 MiB string limits.
/// Separate records let a large bundle retain thousands of small findings within a 64 MiB file.
enum SavedScanCodec {
    static let maximumBytes = StaticResearchFileReader.maximumSourceBytes
    static let maximumRecords = 16_384

    private struct Manifest: Codable {
        let version: Int
        let rootPath: String
        let capturedAt: Date
        let scope: ComparisonScope
        let findingCount: Int
        let issueCount: Int
        let isPartial: Bool
        let includeHidden: Bool
        let deepCarve: Bool
        let excludedPaths: [String]
        let collectorBuild: CollectorBuildProvenance
    }

    static func encode(_ capture: ComparisonCapture) throws -> Data {
        try Task.checkCancellation()
        let header = Manifest(version: 1, rootPath: capture.rootPath, capturedAt: capture.capturedAt,
            scope: capture.scope, findingCount: capture.findings.count, issueCount: capture.issues.count,
            isPartial: capture.isPartial, includeHidden: capture.includeHidden, deepCarve: capture.deepCarve,
            excludedPaths: capture.excludedPaths, collectorBuild: capture.collectorBuild)
        try validate(header)
        try validateEvidence(capture)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        var data = Data()
        func append(_ record: some Encodable) throws {
            try Task.checkCancellation()
            let line = try encoder.encode(record)
            try validateRecord(line)
            guard line.count < maximumBytes - data.count else { throw SavedScanError.fileTooLarge }
            data.append(line)
            data.append(0x0A)
        }
        try append(header)
        for finding in capture.findings { try append(finding) }
        for issue in capture.issues { try append(issue) }
        return data
    }

    static func decode(_ data: Data) throws -> ComparisonCapture {
        try Task.checkCancellation()
        guard data.count <= maximumBytes else { throw SavedScanError.fileTooLarge }
        let decoder = JSONDecoder()
        let newline = Data([0x0A])
        var position = data.startIndex
        var number = 0
        func read<T: Decodable>(_ type: T.Type) throws -> T {
            try Task.checkCancellation()
            guard position < data.endIndex else { throw SavedScanError.invalid("A record is missing.") }
            let end = data.range(of: newline, in: position..<data.endIndex)?.lowerBound ?? data.endIndex
            let line = data[position..<end]
            position = end == data.endIndex ? end : end + 1
            number += 1
            try validateRecord(line)
            do {
                // JSONDecoder alone accepts duplicate object keys, including conflicting coverage fields.
                var parser = ResearchCaseJSONParser(data: line)
                _ = try parser.parse()
                return try decoder.decode(type, from: line)
            } catch is ResearchCaseSchemaError {
                throw SavedScanError.invalid("Malformed or ambiguous JSON on line \(number).")
            } catch is DecodingError {
                throw SavedScanError.invalid("Missing or incorrectly typed fields on line \(number).")
            }
        }
        let header = try read(Manifest.self)
        try validate(header)
        let findings = try (0..<header.findingCount).map { _ in try read(ScanFinding.self) }
        let issues = try (0..<header.issueCount).map { _ in try read(ScanIssue.self) }
        guard position == data.endIndex else {
            throw SavedScanError.invalid("Unexpected content follows the last record.")
        }
        let capture = ComparisonCapture(rootPath: header.rootPath, capturedAt: header.capturedAt,
            scope: header.scope, findings: findings, issues: issues, isPartial: header.isPartial,
            includeHidden: header.includeHidden, deepCarve: header.deepCarve,
            excludedPaths: header.excludedPaths, collectorBuild: header.collectorBuild)
        try validateEvidence(capture)
        return capture
    }

    private static func validateRecord(_ line: Data) throws {
        do {
            try StaticResearchFileReader.validateJSONStructure(line)
        } catch let StaticResearchFileError.limitExceeded(_, maximum) {
            throw SavedScanError.invalid("A record exceeds the \(maximum)-byte limit.")
        } catch let StaticResearchFileError.jsonLimitExceeded(limit, maximum) {
            throw SavedScanError.invalid("A record exceeds the \(limit.rawValue) limit of \(maximum).")
        } catch let StaticResearchFileError.invalidJSONStructure(offset, reason) {
            throw SavedScanError.invalid("Malformed JSON at byte \(offset) of a record. \(reason)")
        }
    }

    private static func validate(_ header: Manifest) throws {
        guard header.version == 1 else { throw SavedScanError.unsupportedVersion }
        guard (0...maximumRecords).contains(header.findingCount),
              (0...(maximumRecords - header.findingCount)).contains(header.issueCount) else {
            throw SavedScanError.tooManyRecords
        }
        guard validPath(header.rootPath), header.rootPath != "/", header.excludedPaths.allSatisfy(validPath) else {
            throw SavedScanError.invalid("The scan root or an exclusion has an invalid path.")
        }
        guard header.collectorBuild.state == .clean
            ? header.collectorBuild.exactSourceCommit != nil : header.collectorBuild.sourceCommit == nil else {
            throw SavedScanError.invalid("The collector state conflicts with its source revision.")
        }
    }

    /// Validate recorded paths lexically. Neither the original app nor its filesystem needs to exist.
    private static func validPath(_ path: String) -> Bool {
        path.hasPrefix("/") && (path == "/" || !path.hasSuffix("/")) && !path.contains("\0") && !path.contains("//") &&
            !path.split(separator: "/").contains(where: { $0 == "." || $0 == ".." })
    }

    private static func validateEvidence(_ capture: ComparisonCapture) throws {
        switch capture.scope {
        case .mainExecutable:
            guard capture.findings.count == 1 && capture.mainFinding != nil ||
                    capture.isPartial && capture.findings.isEmpty else {
                throw SavedScanError.invalid("A main executable scan must contain only its selected code finding.")
            }
        case .entireApp:
            guard capture.mainFinding?.kind == .bundle || (capture.mainFinding == nil && capture.isPartial) else {
                throw SavedScanError.invalid("A complete app scan requires its selected bundle.")
            }
        }
        let root = comparisonPath(capture.rootPath)
        var ids = Set<UUID>()
        var paths = Set<String>()
        for finding in capture.findings {
            try Task.checkCancellation()
            let path = comparisonPath(finding.path)
            let analyzed = comparisonPath(finding.provenance.analyzedPath)
            guard ids.insert(finding.id).inserted, paths.insert(path).inserted else {
                throw SavedScanError.invalid("Duplicate finding identity or path.")
            }
            guard validPath(path), validPath(analyzed),
                  path == root || path.hasPrefix(root + "/"),
                  finding.kind == .bundle ? analyzed.hasPrefix(path + "/") : analyzed == path else {
                throw SavedScanError.invalid("A finding or executable is outside its recorded scope.")
            }
            do {
                try StaticResearchEvidenceValidator.validate(finding)
            } catch let StaticResearchConsumerError.invalidEvidence(id, reason) {
                throw SavedScanError.invalid("Inconsistent evidence for finding \(id). \(reason)")
            }
            if let build = finding.staticFeatures?.context.collectorBuild, build != capture.collectorBuild {
                throw SavedScanError.invalid("The finding and scan have different collector builds.")
            }
            try validateSigning(finding)
        }
        for issue in capture.issues {
            try Task.checkCancellation()
            guard ids.insert(issue.id).inserted, validPath(issue.path) else {
                throw SavedScanError.invalid("An issue has a duplicate identity or invalid path.")
            }
        }
    }

    private static func validateSigning(_ finding: ScanFinding) throws {
        let code = finding.kind == .bundle || finding.kind == .machO
        guard (finding.signing != nil) == code else {
            throw SavedScanError.invalid("The signing evidence conflicts with the file type.")
        }
        guard let signing = finding.signing else { return }
        let architectures = Set(finding.provenance.machOSlices.map(\.architecture))
        var sources = Set<EntitlementSource>()
        for group in entitlementSourceGroups(signing) {
            guard sources.insert(group.source).inserted,
                  Set(group.entitlements.map(\.key)).count == group.entitlements.count else {
                throw SavedScanError.invalid("Duplicate signing declaration or architecture.")
            }
            if case let .architecture(name) = group.source, !architectures.contains(name) {
                throw SavedScanError.invalid("A signing declaration refers to an unknown architecture.")
            }
        }
    }
}
