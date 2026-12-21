import Foundation
import Testing
@testable import EntitlementLens

struct ComparisonInventoryTests {
    @Test
    func appIncludesNestedCodeOnceAndRecordsUnassessedLocations() async throws {
        let fixture = try ComparisonFixture()
        defer { fixture.remove() }
        let app = try fixture.bundle("Host.app", executable: "Host", package: "APPL")
        let main = try fixture.copyCode("/usr/bin/true", to: "Host.app/Contents/MacOS/Host")
        let helper = try fixture.copyCode("/usr/bin/true", to: "Host.app/Contents/Helpers/Helper")
        let plugin = try fixture.bundle("Host.app/Contents/PlugIns/Test.appex", executable: "Test", package: "XPC!")
        _ = try fixture.copyCode("/usr/bin/true", to: "Host.app/Contents/PlugIns/Test.appex/Contents/MacOS/Test")
        let service = try fixture.bundle("Host.app/Contents/XPCServices/Sync.xpc", executable: "Sync", package: "XPC!")
        _ = try fixture.copyCode("/usr/bin/true", to: "Host.app/Contents/XPCServices/Sync.xpc/Contents/MacOS/Sync")
        let embedded = try fixture.bundle("Host.app/Contents/Embedded.app", executable: "Child", package: "APPL")
        _ = try fixture.copyCode("/usr/bin/true", to: "Host.app/Contents/Embedded.app/Contents/MacOS/Child")
        let external = try fixture.copyCode("/usr/bin/false", to: "sibling")
        let link = app.appendingPathComponent("Contents/Helpers/External")
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: external)
        let denied = try fixture.copyCode("/usr/bin/false", to: "Host.app/Contents/Helpers/Unreadable")
        try FileManager.default.setAttributes([.posixPermissions: 0], ofItemAtPath: denied.path)

        let original = try Data(contentsOf: main)
        let capture = try await ComparisonCapture.capture(at: app, scope: .entireApp, collectorBuild: .unknown)
        #expect(Set(capture.findings.map(\.path)) == Set([app.path, helper.path, plugin.path, service.path, embedded.path]))
        #expect(capture.findings.count == 5)
        #expect(Set(capture.findings.map(\.provenance.sha256)).count == 1)
        #expect(capture.findings.allSatisfy { $0.installedCounterpart == nil && $0.runningBoardPolicies.isEmpty })
        #expect(capture.issues.contains { comparisonPath($0.path) == link.path && $0.operation == .readMetadata })
        #expect(capture.issues.contains { comparisonPath($0.path) == denied.path && $0.operation == .classifyFile })
        #expect(try Data(contentsOf: main) == original)
        #expect(try Data(contentsOf: helper) == original)
        await #expect(throws: ComparisonCaptureError.self) {
            try await ComparisonCapture.capture(at: main, scope: .entireApp, collectorBuild: .unknown)
        }
    }

    @Test
    func versionedFrameworkUsesOneContainedExecutableAndRetainsLinkSkips() async throws {
        let fixture = try ComparisonFixture()
        defer { fixture.remove() }
        let app = try fixture.bundle("Host.app", executable: "Host", package: "APPL")
        _ = try fixture.copyCode("/usr/bin/true", to: "Host.app/Contents/MacOS/Host")
        let path = "Host.app/Contents/Frameworks/Kit.framework"
        let kit = fixture.root.appendingPathComponent(path, isDirectory: true)
        let executable = try fixture.copyCode("/usr/bin/false", to: "\(path)/Versions/A/Kit")
        let resources = kit.appendingPathComponent("Versions/A/Resources")
        try FileManager.default.createDirectory(at: resources, withIntermediateDirectories: true)
        try fixture.bundleInfo(executable: "Kit", package: "FMWK").write(to: resources.appendingPathComponent("Info.plist"))
        for (link, target) in [("Versions/Current", "A"), ("Kit", "Versions/Current/Kit"), ("Resources", "Versions/Current/Resources")] {
            try FileManager.default.createSymbolicLink(atPath: kit.appendingPathComponent(link).path, withDestinationPath: target)
        }
        let capture = try await ComparisonCapture.capture(at: app, scope: .entireApp, collectorBuild: .unknown)
        #expect(capture.findings.count == 2)
        #expect(capture.findings.first { $0.path == kit.path }?.provenance.analyzedPath == executable.path)
        #expect(capture.issues.contains { comparisonPath($0.path) == kit.appendingPathComponent("Kit").path })
    }
}
