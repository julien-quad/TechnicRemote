import Foundation
import XCTest
@testable import TailRemote

final class EnrollmentTests: XCTestCase {
    private static let validSecret = String(repeating: "a", count: 64)
    private static let validJSON = """
    {
        "device_id": "0f8c5b2e-1d3a-4b5c-8e9f-2a7b6c4d1e0f",
        "device_secret": "\(String(repeating: "a", count: 64))",
        "auth_key": "tskey-auth-abc123def456",
        "tailnet": "example.ts.net",
        "heartbeat_ttl_seconds": 86400
    }
    """

    // MARK: - Enrollment response decoding

    func testDecodeEnrollResponseValid() throws {
        let response = try Enrollment.decodeEnrollResponse(Data(Self.validJSON.utf8))
        XCTAssertEqual(response.deviceID, "0f8c5b2e-1d3a-4b5c-8e9f-2a7b6c4d1e0f")
        XCTAssertEqual(response.deviceSecret, Self.validSecret)
        XCTAssertEqual(response.authKey, "tskey-auth-abc123def456")
        XCTAssertEqual(response.tailnet, "example.ts.net")
        XCTAssertEqual(response.heartbeatTTLSeconds, 86400)
    }

    func testDecodeEnrollResponseIsCaseInsensitiveToUnknownKeysOrder() throws {
        // Same fields, different order; Codable decoding must not depend on order.
        let json = """
        {"tailnet":"t.ts.net","heartbeat_ttl_seconds":60,"auth_key":"tskey-auth-x","device_secret":"\(String(repeating: "0", count: 64))","device_id":"d1"}
        """
        let response = try Enrollment.decodeEnrollResponse(Data(json.utf8))
        XCTAssertEqual(response.deviceID, "d1")
        XCTAssertEqual(response.heartbeatTTLSeconds, 60)
    }

    func testDecodeEnrollResponseRejectsInvalidJSON() {
        XCTAssertThrowsError(try Enrollment.decodeEnrollResponse(Data("not json".utf8)))
    }

    func testDecodeEnrollResponseRejectsMissingFields() {
        let cases: [[String: Any]] = [
            ["device_secret": Self.validSecret, "auth_key": "tskey-auth-x", "tailnet": "t.ts.net", "heartbeat_ttl_seconds": 86400],
            ["device_id": "d1", "auth_key": "tskey-auth-x", "tailnet": "t.ts.net", "heartbeat_ttl_seconds": 86400],
            ["device_id": "d1", "device_secret": Self.validSecret, "tailnet": "t.ts.net", "heartbeat_ttl_seconds": 86400],
            ["device_id": "d1", "device_secret": Self.validSecret, "auth_key": "tskey-auth-x", "heartbeat_ttl_seconds": 86400],
            ["device_id": "d1", "device_secret": Self.validSecret, "auth_key": "tskey-auth-x", "tailnet": "t.ts.net"]
        ]
        for payload in cases {
            let data = try! JSONSerialization.data(withJSONObject: payload)
            XCTAssertThrowsError(try Enrollment.decodeEnrollResponse(data))
        }
    }

    func testDecodeEnrollResponseRejectsBadSecretAndAuthKeyAndTTL() {
        func payload(_ mutate: (inout [String: Any]) -> Void) -> Data {
            var dict: [String: Any] = [
                "device_id": "d1",
                "device_secret": Self.validSecret,
                "auth_key": "tskey-auth-x",
                "tailnet": "t.ts.net",
                "heartbeat_ttl_seconds": 86400
            ]
            mutate(&dict)
            return try! JSONSerialization.data(withJSONObject: dict)
        }

        XCTAssertThrowsError(try Enrollment.decodeEnrollResponse(payload { $0["device_secret"] = String(repeating: "a", count: 32) }))
        XCTAssertThrowsError(try Enrollment.decodeEnrollResponse(payload { $0["device_secret"] = String(repeating: "A", count: 64) }))
        XCTAssertThrowsError(try Enrollment.decodeEnrollResponse(payload { $0["device_secret"] = "g" + String(repeating: "a", count: 63) }))
        XCTAssertThrowsError(try Enrollment.decodeEnrollResponse(payload { $0["auth_key"] = "not-a-tskey" }))
        XCTAssertThrowsError(try Enrollment.decodeEnrollResponse(payload { $0["heartbeat_ttl_seconds"] = 0 }))
        XCTAssertThrowsError(try Enrollment.decodeEnrollResponse(payload { $0["tailnet"] = "" }))
        XCTAssertThrowsError(try Enrollment.decodeEnrollResponse(payload { $0["device_id"] = "  " }))
    }

    // MARK: - Payload construction

    func testEnrollBodyPayload() throws {
        let data = EnrollmentPayload.enrollBody(hostname: "MacBook Pro", arch: "arm64", appVersion: "2.5.1")
        let dict = try JSONSerialization.jsonObject(with: data) as? [String: String]
        XCTAssertEqual(dict, [
            "hostname": "MacBook Pro",
            "os": "macos",
            "arch": "arm64",
            "app_version": "2.5.1"
        ])
    }

    func testEnrollBodyDefaultArchAndOS() throws {
        let data = EnrollmentPayload.enrollBody(hostname: "h", appVersion: "dev")
        let dict = try JSONSerialization.jsonObject(with: data) as? [String: String]
        XCTAssertEqual(dict?["os"], "macos")
        XCTAssertTrue(dict?["arch"] == "arm64" || dict?["arch"] == "amd64")
    }

    func testHeartbeatBodyPayload() throws {
        let data = EnrollmentPayload.heartbeatBody(tailscaleDeviceID: "42", hostname: "Mac", appVersion: "2.5.1")
        let dict = try JSONSerialization.jsonObject(with: data) as? [String: String]
        XCTAssertEqual(dict, [
            "tailscale_device_id": "42",
            "hostname": "Mac",
            "app_version": "2.5.1"
        ])
    }

    func testHeartbeatBodyAllowsEmptyTailscaleDeviceID() throws {
        let data = EnrollmentPayload.heartbeatBody(tailscaleDeviceID: "", hostname: "Mac", appVersion: "dev")
        let dict = try JSONSerialization.jsonObject(with: data) as? [String: String]
        XCTAssertEqual(dict?["tailscale_device_id"], "")
    }

    func testLeaveBodyPayload() throws {
        let data = EnrollmentPayload.leaveBody()
        let dict = try JSONSerialization.jsonObject(with: data) as? [String: String]
        XCTAssertEqual(dict, ["reason": "uninstall"])
    }

    // MARK: - Config persistence

    func testEnrollmentConfigRoundTripThroughDictionary() throws {
        let config = EnrollmentConfig(
            enabled: true,
            server: "https://enroll.example.com",
            deviceID: "0f8c5b2e-1d3a-4b5c-8e9f-2a7b6c4d1e0f",
            deviceSecret: Self.validSecret,
            tailscaleDeviceID: "42",
            lastHeartbeat: 1_700_000_000
        )
        let restored = EnrollmentConfig(dictionary: config.dictionary)
        XCTAssertEqual(restored, config)
    }

    func testEnrollmentConfigDictionaryRejectsMissingServer() {
        var dict: [String: Any] = [
            "enabled": true,
            "server": "https://enroll.example.com",
            "deviceID": "d1",
            "deviceSecret": Self.validSecret,
            "tailscaleDeviceID": "42",
            "lastHeartbeat": 0
        ]
        XCTAssertNotNil(EnrollmentConfig(dictionary: dict))
        dict.removeValue(forKey: "server")
        XCTAssertNil(EnrollmentConfig(dictionary: dict))
        dict["server"] = "https://enroll.example.com"
        dict.removeValue(forKey: "deviceSecret")
        XCTAssertNil(EnrollmentConfig(dictionary: dict))
    }

    func testSettingsStoreEnrollmentPersistence() throws {
        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("EnrollmentTests-\(UUID().uuidString)", isDirectory: true)
            .appendingPathComponent("settings.json")
        defer { try? FileManager.default.removeItem(at: url.deletingLastPathComponent()) }

        let loaded = SettingsStore.loadEnrollment(from: url)
        XCTAssertEqual(loaded, EnrollmentConfig())

        let config = EnrollmentConfig(
            enabled: true,
            server: "https://enroll.example.com",
            deviceID: "d1",
            deviceSecret: Self.validSecret,
            tailscaleDeviceID: "42",
            lastHeartbeat: 1_700_000_000
        )
        try SettingsStore.saveEnrollment(config, to: url)
        XCTAssertEqual(SettingsStore.loadEnrollment(from: url), config)

        // Leaving (disabled + empty) purges the entry from settings.json.
        try SettingsStore.saveEnrollment(EnrollmentConfig(), to: url)
        XCTAssertEqual(SettingsStore.loadEnrollment(from: url), EnrollmentConfig())

        let root = SettingsStore.readDictionary(from: url)
        XCTAssertNil(root["enrollment"])
    }

    // MARK: - Helpers

    func testIsValidDeviceSecret() {
        XCTAssertTrue(Enrollment.isValidDeviceSecret(Self.validSecret))
        XCTAssertFalse(Enrollment.isValidDeviceSecret(String(repeating: "a", count: 63)))
        XCTAssertFalse(Enrollment.isValidDeviceSecret(String(repeating: "a", count: 65)))
        XCTAssertFalse(Enrollment.isValidDeviceSecret(String(repeating: "A", count: 64)))
        XCTAssertFalse(Enrollment.isValidDeviceSecret(""))
    }

    func testEnrollmentBaseURL() {
        XCTAssertEqual(Enrollment.enrollmentBaseURL("https://enroll.example.com/")?.absoluteString, "https://enroll.example.com")
        XCTAssertEqual(Enrollment.enrollmentBaseURL("http://enroll.example.com:8080")?.host, "enroll.example.com")
        XCTAssertNil(Enrollment.enrollmentBaseURL("ftp://enroll.example.com"))
        XCTAssertNil(Enrollment.enrollmentBaseURL("enroll.example.com"))
        XCTAssertNil(Enrollment.enrollmentBaseURL(""))
    }
}
