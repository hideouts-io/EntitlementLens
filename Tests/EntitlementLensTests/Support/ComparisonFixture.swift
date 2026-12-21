import Foundation
import Testing

struct ComparisonFixture {
    let root: URL

    init() throws {
        root = FileManager.default.temporaryDirectory.appendingPathComponent("EntitlementLens-comparison-\(UUID())")
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
    }

    func remove() {
        do { try FileManager.default.removeItem(at: root) }
        catch { Issue.record("Unable to clean comparison fixture: \(error.localizedDescription)") }
    }

    func copyCode(_ sourcePath: String, to path: String) throws -> URL {
        let url = root.appendingPathComponent(path)
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try FileManager.default.copyItem(at: URL(fileURLWithPath: sourcePath), to: url)
        return url
    }

    func bundle(_ path: String, executable: String, package: String) throws -> URL {
        let bundle = root.appendingPathComponent(path, isDirectory: true)
        let contents = bundle.appendingPathComponent("Contents", isDirectory: true)
        try FileManager.default.createDirectory(at: contents.appendingPathComponent("MacOS"), withIntermediateDirectories: true)
        try bundleInfo(executable: executable, package: package).write(to: contents.appendingPathComponent("Info.plist"))
        return bundle
    }

    func bundleInfo(executable: String, package: String) throws -> Data {
        try PropertyListSerialization.data(fromPropertyList: [
            "CFBundleExecutable": executable, "CFBundleIdentifier": "io.hideouts.comparison.\(executable)",
            "CFBundlePackageType": package, "CFBundleVersion": "1", "CFBundleName": executable
        ], format: .xml, options: 0)
    }
}
