import Darwin
import Foundation

/// Automatic Tailscale enrollment against a TechnicRemote enrollment server.
///
/// When TailRemote is deployed onto a Mac, it joins a managed tailnet without any
/// manual Tailscale login:
///
/// 1. POST {server}/v1/enroll with the shared enrollment key.
/// 2. `tailscale up --authkey=<k> --hostname=<h> --accept-dns=false` (root if needed).
/// 3. `tailscale status --json` to read the node ID assigned by Tailscale.
/// 4. Initial heartbeat, then a periodic heartbeat (LaunchDaemon) keeps the machine
///    registered; `leave` removes the entry when TailRemote is uninstalled.
///
/// The enrollment key and the Tailscale auth key are never persisted; only the
/// device identity returned by the server is kept in settings.json.
struct EnrollmentConfig: Equatable, Sendable {
    var enabled: Bool
    var server: String
    var deviceID: String
    var deviceSecret: String
    var tailscaleDeviceID: String
    var lastHeartbeat: TimeInterval
    /// Tailscale profile active before TailRemote enrolled this machine
    /// ("" = none). Restored on leave so a pre-existing Tailscale
    /// configuration is left exactly as we found it.
    var priorTailscaleProfile: String

    init(
        enabled: Bool = false,
        server: String = "",
        deviceID: String = "",
        deviceSecret: String = "",
        tailscaleDeviceID: String = "",
        lastHeartbeat: TimeInterval = 0,
        priorTailscaleProfile: String = ""
    ) {
        self.enabled = enabled
        self.server = server
        self.deviceID = deviceID
        self.deviceSecret = deviceSecret
        self.tailscaleDeviceID = tailscaleDeviceID
        self.lastHeartbeat = lastHeartbeat
        self.priorTailscaleProfile = priorTailscaleProfile
    }

    var dictionary: [String: Any] {
        [
            "enabled": enabled,
            "server": server,
            "deviceID": deviceID,
            "deviceSecret": deviceSecret,
            "tailscaleDeviceID": tailscaleDeviceID,
            "lastHeartbeat": lastHeartbeat,
            "priorTailscaleProfile": priorTailscaleProfile
        ]
    }

    init?(dictionary dict: [String: Any]) {
        guard let server = dict["server"] as? String,
              let deviceID = dict["deviceID"] as? String,
              let deviceSecret = dict["deviceSecret"] as? String else { return nil }
        self.enabled = (dict["enabled"] as? Bool) ?? false
        self.server = server
        self.deviceID = deviceID
        self.deviceSecret = deviceSecret
        self.tailscaleDeviceID = dict["tailscaleDeviceID"] as? String ?? ""
        self.lastHeartbeat = dict["lastHeartbeat"] as? Double ?? 0
        self.priorTailscaleProfile = dict["priorTailscaleProfile"] as? String ?? ""
    }
}

/// 200 response body of POST /v1/enroll.
struct EnrollmentServerResponse: Codable, Equatable, Sendable {
    let deviceID: String
    let deviceSecret: String
    let authKey: String
    let tailnet: String
    let heartbeatTTLSeconds: Int

    enum CodingKeys: String, CodingKey {
        case deviceID = "device_id"
        case deviceSecret = "device_secret"
        case authKey = "auth_key"
        case tailnet
        case heartbeatTTLSeconds = "heartbeat_ttl_seconds"
    }

    func validate() throws {
        if deviceID.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            throw EnrollmentError("Enrollment response is missing device_id.")
        }
        guard Enrollment.isValidDeviceSecret(deviceSecret) else {
            throw EnrollmentError("Enrollment response has an invalid device_secret.")
        }
        guard authKey.hasPrefix("tskey-auth-") else {
            throw EnrollmentError("Enrollment response has an invalid auth_key.")
        }
        if tailnet.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            throw EnrollmentError("Enrollment response is missing tailnet.")
        }
        guard heartbeatTTLSeconds > 0 else {
            throw EnrollmentError("Enrollment response has an invalid heartbeat_ttl_seconds.")
        }
    }
}

/// Request body builders for the enrollment protocol v1. Pure functions so they
/// can be unit tested without network access.
enum EnrollmentPayload {
    static func enrollBody(
        hostname: String,
        os: String = "macos",
        arch: String = Enrollment.arch,
        appVersion: String
    ) -> Data {
        encode([
            "hostname": hostname,
            "os": os,
            "arch": arch,
            "app_version": appVersion
        ])
    }

    static func heartbeatBody(tailscaleDeviceID: String, hostname: String, appVersion: String) -> Data {
        encode([
            "tailscale_device_id": tailscaleDeviceID,
            "hostname": hostname,
            "app_version": appVersion
        ])
    }

    static func leaveBody(reason: String = "uninstall") -> Data {
        encode(["reason": reason])
    }

    private static func encode(_ payload: [String: String]) -> Data {
        guard let data = try? JSONSerialization.data(withJSONObject: payload, options: [.sortedKeys]) else {
            return Data()
        }
        return data
    }
}

struct EnrollmentError: LocalizedError {
    let errorDescription: String?

    init(_ message: String) {
        self.errorDescription = message
    }
}

/// Blocking bridge used by the CLI to await async enrollment operations.
private final class SyncBox<T: Sendable>: @unchecked Sendable {
    private let lock = NSLock()
    private var value: Result<T, Error>?
    func set(_ result: Result<T, Error>) { lock.withLock { value = result } }
    func get() throws -> T {
        guard let result = lock.withLock({ value }) else {
            throw EnrollmentError("Enrollment operation did not complete.")
        }
        return try result.get()
    }
}

enum Enrollment {
    static let enrollPath = "/v1/enroll"
    static let heartbeatPath = "/v1/heartbeat"
    static let leavePath = "/v1/leave"
    static let deviceSecretHexLength = 64
    static let tailscalePkgURL = URL(string: "https://pkgs.tailscale.com/stable/Tailscale-latest-macos.pkg")!

    static var arch: String {
        #if arch(arm64)
        return "arm64"
        #elseif arch(x86_64)
        return "amd64"
        #else
        return "unknown"
        #endif
    }

    static var appVersion: String {
        (Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String) ?? "dev"
    }

    static func defaultHostname() -> String {
        let localized = Host.current().localizedName?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        if !localized.isEmpty { return localized }
        let hostName = ProcessInfo.processInfo.hostName.trimmingCharacters(in: .whitespacesAndNewlines)
        return hostName.isEmpty ? "mac" : hostName
    }

    static func isValidDeviceSecret(_ secret: String) -> Bool {
        let bytes = Array(secret.utf8)
        guard bytes.count == deviceSecretHexLength else { return false }
        for b in bytes {
            let isDigit = b >= 0x30 && b <= 0x39
            let isLowerHex = b >= 0x61 && b <= 0x66
            if !isDigit && !isLowerHex { return false }
        }
        return true
    }

    /// Normalizes the server base URL (https/http, no trailing slash).
    static func enrollmentBaseURL(_ raw: String) -> URL? {
        var trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        while trimmed.hasSuffix("/") { trimmed.removeLast() }
        guard !trimmed.isEmpty,
              let url = URL(string: trimmed),
              let scheme = url.scheme?.lowercased(),
              scheme == "https" || scheme == "http",
              let host = url.host, !host.isEmpty else { return nil }
        return URL(string: trimmed)
    }

    // MARK: - Enroll

    /// Full enrollment flow. Throws on the first step that fails; the server
    /// identity is only persisted after the Tailscale node is up.
    @discardableResult
    static func enroll(server: String, key: String, hostname: String? = nil) async throws -> EnrollmentServerResponse {
        guard let base = enrollmentBaseURL(server) else {
            throw EnrollmentError("Invalid enrollment server URL: " + server)
        }
        let enrollKey = key.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !enrollKey.isEmpty else {
            throw EnrollmentError("Missing enrollment key.")
        }
        let host = hostname
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .flatMap { $0.isEmpty ? nil : $0 } ?? defaultHostname()

        // (a) Locate the tailscale CLI (validated like TSAccess); auto-install if absent.
        let cli = try locateCLI()

        // (b) POST /v1/enroll.
        let response = try await postEnroll(base: base, key: enrollKey, hostname: host)

        // (c) Join the tailnet on a dedicated profile, preserving any existing
        // Tailscale configuration on this machine.
        let existing = SettingsStore.loadEnrollment()
        let priorProfile = try runTailscaleLogin(cli: cli, authKey: response.authKey, hostname: host,
                                                 keepStoredProfile: existing.enabled ? existing.priorTailscaleProfile : nil)

        // (d) Read the node identity assigned by Tailscale.
        let tailscaleDeviceID = try tailscaleSelfID(cli: cli)

        // (e) Initial heartbeat.
        let heartbeatSent = await sendHeartbeat(
            base: base,
            deviceID: response.deviceID,
            deviceSecret: response.deviceSecret,
            tailscaleDeviceID: tailscaleDeviceID
        )

        // (f) Persist the enrollment state (never the master key or auth_key).
        let config = EnrollmentConfig(
            enabled: true,
            server: base.absoluteString,
            deviceID: response.deviceID,
            deviceSecret: response.deviceSecret,
            tailscaleDeviceID: tailscaleDeviceID,
            lastHeartbeat: heartbeatSent ? Date().timeIntervalSince1970 : 0,
            priorTailscaleProfile: priorProfile
        )
        try SettingsStore.saveEnrollment(config)
        return response
    }

    // MARK: - Heartbeat

    /// Sends a heartbeat using the persisted enrollment state. Silent on failure.
    @discardableResult
    static func sendHeartbeat() async -> Bool {
        let config = SettingsStore.loadEnrollment()
        guard config.enabled,
              let base = enrollmentBaseURL(config.server),
              !config.deviceID.isEmpty,
              !config.deviceSecret.isEmpty else { return false }
        let ok = await sendHeartbeat(
            base: base,
            deviceID: config.deviceID,
            deviceSecret: config.deviceSecret,
            tailscaleDeviceID: config.tailscaleDeviceID
        )
        if ok {
            var updated = config
            updated.lastHeartbeat = Date().timeIntervalSince1970
            try? SettingsStore.saveEnrollment(updated)
        }
        return ok
    }

    private static func sendHeartbeat(base: URL, deviceID: String, deviceSecret: String, tailscaleDeviceID: String) async -> Bool {
        var request = URLRequest(url: endpoint(base: base, path: heartbeatPath), cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 30)
        request.httpMethod = "POST"
        request.setValue(deviceID, forHTTPHeaderField: "X-Device-Id")
        request.setValue(deviceSecret, forHTTPHeaderField: "X-Device-Secret")
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = EnrollmentPayload.heartbeatBody(
            tailscaleDeviceID: tailscaleDeviceID,
            hostname: defaultHostname(),
            appVersion: appVersion
        )
        do {
            let (status, _) = try await performRequest(request)
            return status == 200
        } catch {
            return false
        }
    }

    // MARK: - Leave

    /// Best-effort: notify the server, log out of Tailscale, purge local config.
    static func leave() async {
        let config = SettingsStore.loadEnrollment()
        if config.enabled,
           let base = enrollmentBaseURL(config.server),
           !config.deviceID.isEmpty,
           !config.deviceSecret.isEmpty {
            var request = URLRequest(url: endpoint(base: base, path: leavePath), cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 30)
            request.httpMethod = "POST"
            request.setValue(config.deviceID, forHTTPHeaderField: "X-Device-Id")
            request.setValue(config.deviceSecret, forHTTPHeaderField: "X-Device-Secret")
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
            request.httpBody = EnrollmentPayload.leaveBody()
            _ = try? await URLSession.shared.data(for: request)
        }
        if let cli = try? TSAccess.resolveExecutable() {
            // Log out OUR profile, then restore the profile that was active on
            // this machine before TailRemote enrolled it, so any pre-existing
            // Tailscale configuration is back exactly as we found it.
            _ = try? runProcess(cli, ["logout"])
            if !config.priorTailscaleProfile.isEmpty {
                _ = try? runProcess(cli, ["switch", "--profile=" + config.priorTailscaleProfile])
            }
        }
        try? SettingsStore.saveEnrollment(EnrollmentConfig())
    }

    // MARK: - Synchronous bridges (CLI)

    static func enrollSync(server: String, key: String, hostname: String?) throws -> EnrollmentServerResponse {
        try awaitSync { try await enroll(server: server, key: key, hostname: hostname) }
    }

    static func heartbeatSync() -> Bool {
        (try? awaitSync { await sendHeartbeat() }) ?? false
    }

    static func leaveSync() {
        _ = try? awaitSync<Void> { await leave() }
    }

    private static func awaitSync<T: Sendable>(_ op: @escaping @Sendable () async throws -> T) throws -> T {
        let box = SyncBox<T>()
        let semaphore = DispatchSemaphore(value: 0)
        Task.detached(priority: .userInitiated) {
            do { box.set(.success(try await op())) }
            catch { box.set(.failure(error)) }
            semaphore.signal()
        }
        semaphore.wait()
        return try box.get()
    }

    // MARK: - CLI helpers

    private static func locateCLI() throws -> String {
        do {
            return try TSAccess.resolveExecutable()
        } catch let error as TSAccess.AccessError where error == TSAccess.AccessError.notInstalled {
            try installTailscale()
            TSAccess.invalidateCachedExecutable()
            return try TSAccess.resolveExecutable()
        }
    }

    /// Auto-install Tailscale from the stable pkg, then re-resolve the CLI.
    static func installTailscale() throws {
        let destination = FileManager.default.temporaryDirectory
            .appendingPathComponent("Tailscale-\(UUID().uuidString).pkg")
        defer { try? FileManager.default.removeItem(at: destination) }

        do {
            let location = try awaitSync { () -> URL in
                let (location, response) = try await URLSession.shared.download(from: Self.tailscalePkgURL)
                if let http = response as? HTTPURLResponse, !(200..<300).contains(http.statusCode) {
                    throw EnrollmentError("Tailscale download failed with HTTP status \(http.statusCode).")
                }
                return location
            }
            try? FileManager.default.removeItem(at: destination)
            try FileManager.default.moveItem(at: location, to: destination)
        } catch let error as EnrollmentError {
            throw error
        } catch {
            throw EnrollmentError("Could not download Tailscale: " + error.localizedDescription)
        }

        do {
            _ = try runSudo("/usr/sbin/installer", ["-pkg", destination.path, "-target", "/"])
        } catch {
            throw EnrollmentError(
                "Could not install the Tailscale package: " + error.localizedDescription
                    + ". Install https://pkgs.tailscale.com/stable/Tailscale-latest-macos.pkg manually and retry."
            )
        }
    }

    /// Name of the Tailscale profile currently active on this machine ("" = none).
    /// Returns nil when the tailscale binary predates profile support.
    private static func activeTailscaleProfile(cli: String) -> String? {
        guard let data = try? runProcess(cli, ["switch", "--list"]),
              let text = String(data: data, encoding: .utf8) else { return nil }
        for rawLine in text.split(separator: "\n") {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.hasPrefix("*") {
                let rest = line.dropFirst().trimmingCharacters(in: .whitespaces)
                let name = rest.split(separator: " ").first.map(String.init) ?? rest
                return name
            }
        }
        return ""
    }

    /// True when tailscaled is currently authenticated to a tailnet.
    private static func tailscaleLoggedIn(cli: String) -> Bool {
        guard let data = try? runProcess(cli, ["status", "--json"]),
              let dict = try? JSONObject.decode(data) else { return false }
        return (dict["BackendState"] as? String) == "Running"
    }

    /// Joins OUR tailnet on a dedicated Tailscale profile. Any Tailscale
    /// configuration that already exists on this machine is preserved untouched:
    /// we never log it out, we add a separate profile and switch to it.
    /// Returns the profile that was active before we joined ("" = none).
    /// - Parameter keepStoredProfile: on a reinstall, the profile recorded on
    ///   the first enrollment (the machine may already be switched to ours).
    private static func runTailscaleLogin(cli: String, authKey: String, hostname: String,
                                          keepStoredProfile: String?) throws -> String {
        let priorProfile: String
        if let stored = keepStoredProfile {
            priorProfile = stored
        } else if let active = activeTailscaleProfile(cli: cli) {
            priorProfile = active
        } else if tailscaleLoggedIn(cli: cli) {
            // Old Tailscale without profile support, already in use: do NOT
            // touch it, we would destroy the user's configuration.
            throw EnrollmentError(
                "Tailscale is already in use on this machine but is too old to coexist " +
                "with TailRemote (no profile support). Update Tailscale, then retry enrollment.")
        } else {
            priorProfile = ""
        }
        do {
            _ = try runProcess(cli, ["login", "--authkey=" + authKey])
        } catch {
            // The standalone tailscaled requires root; Tailscale.app does not.
            // Retry once with sudo when running as a regular user.
            guard geteuid() != 0 else { throw error }
            _ = try runSudo(cli, ["login", "--authkey=" + authKey])
        }
        // Apply prefs to OUR profile only (no authkey: already authenticated).
        let upArguments = ["up", "--hostname=" + hostname, "--accept-dns=false"]
        do {
            _ = try runProcess(cli, upArguments)
        } catch {
            guard geteuid() != 0 else { throw error }
            _ = try runSudo(cli, upArguments)
        }
        return priorProfile
    }

    private static func tailscaleSelfID(cli: String) throws -> String {
        let data = try runProcess(cli, ["status", "--json"])
        let dict = try JSONObject.decode(data)
        guard let selfDict = dict["Self"] as? [String: Any],
              let id = selfDict["ID"] as? String,
              !id.isEmpty else {
            throw EnrollmentError("Could not read the Tailscale device ID from `tailscale status --json`.")
        }
        return id
    }

    // MARK: - HTTP

    private static func postEnroll(base: URL, key: String, hostname: String) async throws -> EnrollmentServerResponse {
        var request = URLRequest(url: endpoint(base: base, path: enrollPath), cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 30)
        request.httpMethod = "POST"
        request.setValue(key, forHTTPHeaderField: "X-Enroll-Key")
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = EnrollmentPayload.enrollBody(hostname: hostname, appVersion: appVersion)
        let (status, data) = try await performRequest(request)
        guard status == 200 else {
            throw EnrollmentError(serverErrorMessage(status: status, data: data))
        }
        return try decodeEnrollResponse(data)
    }

    /// Decodes and validates the POST /v1/enroll 200 body.
    static func decodeEnrollResponse(_ data: Data) throws -> EnrollmentServerResponse {
        let decoder = JSONDecoder()
        let response: EnrollmentServerResponse
        do {
            response = try decoder.decode(EnrollmentServerResponse.self, from: data)
        } catch {
            throw EnrollmentError("Invalid enrollment response: " + error.localizedDescription)
        }
        try response.validate()
        return response
    }

    private static func performRequest(_ request: URLRequest) async throws -> (Int, Data) {
        let (data, response) = try await URLSession.shared.data(for: request)
        guard let http = response as? HTTPURLResponse else {
            throw EnrollmentError("Enrollment server returned a non-HTTP response.")
        }
        return (http.statusCode, data)
    }

    private static func serverErrorMessage(status: Int, data: Data) -> String {
        if let dict = try? JSONObject.decode(data),
           let message = dict["error"] as? String,
           !message.isEmpty {
            return message
        }
        return "Enrollment server returned HTTP \(status)."
    }

    private static func endpoint(base: URL, path: String) -> URL {
        base.appendingPathComponent(path)
    }

    // MARK: - Process helpers

    private static func runSudo(_ executablePath: String, _ arguments: [String]) throws -> Data {
        guard geteuid() != 0 else { return try runProcess(executablePath, arguments) }
        do {
            return try runProcess("/usr/bin/sudo", ["-n", executablePath] + arguments)
        } catch {
            throw EnrollmentError(
                "Root privileges are required for this step. Re-run with sudo or grant passwordless sudo: "
                    + error.localizedDescription
            )
        }
    }

    private static func runProcess(_ executablePath: String, _ arguments: [String]) throws -> Data {
        let task = Process()
        task.executableURL = URL(fileURLWithPath: executablePath)
        task.arguments = arguments
        // Tailscale.app uses TERM to select its CLI when invoked by a GUI app.
        var environment = ProcessInfo.processInfo.environment
        environment["TERM"] = "dumb"
        task.environment = environment
        task.standardInput = FileHandle.nullDevice
        let outputPipe = Pipe()
        task.standardOutput = outputPipe
        let errorPipe = Pipe()
        task.standardError = errorPipe
        do {
            try task.run()
        } catch {
            throw EnrollmentError("Could not run " + executablePath + ": " + error.localizedDescription)
        }
        let errorBox = LockedOutput()
        let errorDone = DispatchSemaphore(value: 0)
        DispatchQueue.global(qos: .userInitiated).async {
            errorBox.set(errorPipe.fileHandleForReading.readDataToEndOfFile())
            errorDone.signal()
        }
        let output = outputPipe.fileHandleForReading.readDataToEndOfFile()
        errorDone.wait()
        let detail = errorBox.get()
        task.waitUntilExit()
        guard task.terminationStatus == 0 else {
            let message = String(decoding: detail + output, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
            throw EnrollmentError(
                message.isEmpty
                    ? executablePath + " exited with code \(task.terminationStatus)."
                    : message
            )
        }
        return output
    }
}

private final class LockedOutput: @unchecked Sendable {
    private let lock = NSLock()
    private var data = Data()
    func set(_ value: Data) { lock.withLock { data = value } }
    func get() -> Data { lock.withLock { data } }
}
