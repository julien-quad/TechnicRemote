#include "Enroll.h"
#include "HttpClient.h"
#include "I18n.h"
#include "SettingsStore.h"
#include "Tailnet.h"
#include "WinFs.h"
#include "updater/Updater.h"
#include <windows.h>
#include <winhttp.h>
#include <ctime>
#include <string.h>
#include <vector>

namespace tv::enroll {
namespace {

std::string trimAscii(std::string_view s) {
    const size_t first = s.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) return {};
    const size_t last = s.find_last_not_of(" \t\r\n");
    return std::string(s.substr(first, last - first + 1));
}

std::string toLowerAscii(std::string s) {
    for (auto& c : s) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return s;
}

bool isHexChar(unsigned char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

struct ServerEndpoint {
    std::wstring host;
    std::wstring path;
    uint16_t port = 443;
    bool secure = true;
};

bool splitServerUrl(const std::string& server, ServerEndpoint& out) {
    const std::wstring url = i18n::toWide(server);
    URL_COMPONENTSW uc{};
    uc.dwStructSize = sizeof(uc);
    wchar_t hostBuf[512]{};
    wchar_t pathBuf[2048]{};
    wchar_t extraBuf[64]{};
    uc.lpszHostName = hostBuf;
    uc.dwHostNameLength = ARRAYSIZE(hostBuf);
    uc.lpszUrlPath = pathBuf;
    uc.dwUrlPathLength = ARRAYSIZE(pathBuf);
    uc.lpszExtraInfo = extraBuf;
    uc.dwExtraInfoLength = ARRAYSIZE(extraBuf);
    if (!WinHttpCrackUrl(url.c_str(), 0, 0, &uc)) return false;
    if (uc.nScheme != INTERNET_SCHEME_HTTPS && uc.nScheme != INTERNET_SCHEME_HTTP) return false;
    out.host.assign(uc.lpszHostName, uc.dwHostNameLength);
    out.path.assign(uc.lpszUrlPath, uc.dwUrlPathLength);
    if (uc.dwExtraInfoLength > 0) out.path.append(uc.lpszExtraInfo, uc.dwExtraInfoLength);
    while (!out.path.empty() && out.path.back() == L'/') out.path.pop_back();
    if (out.path.empty()) out.path = L"/";
    out.port = uc.nPort;
    out.secure = (uc.nScheme == INTERNET_SCHEME_HTTPS);
    return !out.host.empty();
}

// Returns the endpoint for <base>/v1/<action> while preserving a path prefix
// in the configured server URL (e.g. https://host/enroll-api).
ServerEndpoint actionEndpoint(const ServerEndpoint& base, const wchar_t* action) {
    ServerEndpoint out = base;
    if (out.path == L"/") {
        out.path = std::wstring(L"/v1/") + action;
    } else {
        out.path += std::wstring(L"/v1/") + action;
    }
    return out;
}

tv::http::ClientResponse postRequest(const ServerEndpoint& ep, const std::wstring& headers,
                                     std::string_view body) {
    tv::http::RequestOptions opts;
    opts.method = L"POST";
    opts.path = ep.path.c_str();
    opts.headers = headers.c_str();
    opts.body = body;
    opts.secure = ep.secure;
    opts.followRedirects = true;
    opts.maxBytes = 1024 * 1024;
    return tv::http::requestDirect(ep.host.c_str(), ep.port, opts, 10000, 10000, 10000, 30000);
}

std::wstring enrollKeyHeaders(const std::string& key) {
    return L"Content-Type: application/json\r\nX-Enroll-Key: " + i18n::toWide(key) + L"\r\n";
}

std::wstring deviceHeaders(const std::string& deviceId, const std::string& deviceSecret) {
    return L"Content-Type: application/json\r\nX-Device-Id: " + i18n::toWide(deviceId) +
           L"\r\nX-Device-Secret: " + i18n::toWide(deviceSecret) + L"\r\n";
}

std::string responseError(const tv::http::ClientResponse& resp, const char* fallback) {
    auto doc = JsonDoc::parse(resp.body);
    if (doc.isObject()) {
        auto err = doc.root().str("error");
        if (!err.empty()) return err;
    }
    return std::string(fallback) + " (HTTP " + std::to_string(resp.status) + ")";
}

std::string currentAppVersion() {
    auto v = updater::currentVersion();
    return v.empty() ? std::string("0.0.0") : v;
}

// Name of the Tailscale profile currently active on this machine ("" if none).
// `tailscale switch --list` marks the active profile with '*'.
std::string activeTailscaleProfile() {
    std::string raw, runErr;
    if (!tailscale(L"switch --list", raw, runErr, nullptr)) return {};
    size_t pos = 0;
    while (pos <= raw.size()) {
        size_t eol = raw.find('\n', pos);
        std::string line = raw.substr(pos, eol == std::string::npos ? std::string::npos : eol - pos);
        std::string trimmed = trimAscii(line);
        if (!trimmed.empty() && trimmed[0] == '*') {
            std::string rest = trimAscii(trimmed.substr(1));
            const size_t end = rest.find_first_of(" \t");
            return end == std::string::npos ? rest : rest.substr(0, end);
        }
        if (eol == std::string::npos) break;
        pos = eol + 1;
    }
    return {};
}

// True when tailscaled is currently authenticated to a tailnet (any profile).
bool tailscaleLoggedIn() {
    std::string raw, runErr;
    if (!tailscale(L"status --json", raw, runErr, nullptr)) return false;
    auto doc = JsonDoc::parse(raw);
    return doc.isObject() && doc.root().str("BackendState") == "Running";
}

bool readTailscaleSelf(std::string& tailscaleDeviceId, std::string& ip, std::string& err) {
    std::string raw, runErr;
    if (!tailscale(L"status --json", raw, runErr, nullptr)) {
        err = "Could not read Tailscale status" + (runErr.empty() ? std::string() : (": " + runErr));
        return false;
    }
    auto doc = JsonDoc::parse(raw);
    if (!doc.isObject()) {
        err = "Invalid Tailscale status output";
        return false;
    }
    auto root = doc.root();
    if (root.str("BackendState") != "Running") {
        err = "Tailscale is not running after enrollment";
        return false;
    }
    auto self = root["Self"];
    tailscaleDeviceId = self.str("ID");
    if (tailscaleDeviceId.empty()) {
        err = "Tailscale status has no device ID";
        return false;
    }
    self["TailscaleIPs"].forEachArray([&](JsonVal item) {
        auto v = item.str();
        if (ip.empty() && !v.empty() && v.find(':') == std::string::npos) ip = std::move(v);
    });
    if (ip.empty()) {
        err = "Tailscale IPv4 unavailable after enrollment";
        return false;
    }
    return true;
}

} // namespace

std::string normalizeServerUrl(std::string_view server) {
    auto trimmed = trimAscii(server);
    if (trimmed.empty()) return {};
    const size_t schemeEnd = trimmed.find("://");
    if (schemeEnd == std::string_view::npos || schemeEnd == 0) return {};
    std::string scheme = toLowerAscii(trimmed.substr(0, schemeEnd));
    if (scheme != "http" && scheme != "https") return {};
    if (trimmed.size() <= schemeEnd + 3) return {}; // no host part
    while (trimmed.size() > schemeEnd + 3 + 1 && trimmed.back() == '/') trimmed.pop_back();
    return scheme + trimmed.substr(schemeEnd);
}

bool isValidServerUrl(std::string_view server) {
    auto s = normalizeServerUrl(server);
    if (s.empty()) return false;
    const size_t schemeEnd = s.find("://");
    std::string_view hostPort = std::string_view(s).substr(schemeEnd + 3);
    const size_t slash = hostPort.find('/');
    if (slash != std::string_view::npos) hostPort = hostPort.substr(0, slash);
    if (hostPort.empty()) return false;
    for (unsigned char c : hostPort) {
        if (c <= ' ' || c == 0x7F) return false;
    }
    return true;
}

bool isValidDeviceSecret(std::string_view secret) {
    if (secret.size() != kDeviceSecretHexLen) return false;
    for (unsigned char c : secret) {
        if (!isHexChar(c)) return false;
    }
    return true;
}

bool parseEnrollResponse(std::string_view body, EnrollResponse& out) {
    out = EnrollResponse{};
    auto doc = JsonDoc::parse(body);
    if (!doc.isObject()) {
        out.error = "Invalid enrollment response";
        return false;
    }
    auto root = doc.root();
    out.deviceId = root.str("device_id");
    out.deviceSecret = root.str("device_secret");
    out.authKey = root.str("auth_key");
    out.tailnet = root.str("tailnet");
    out.heartbeatTtlSeconds = root.i64("heartbeat_ttl_seconds", kDefaultHeartbeatTtlSeconds);
    if (out.deviceId.empty()) {
        out.error = "Enrollment response is missing device_id";
        return false;
    }
    if (!isValidDeviceSecret(out.deviceSecret)) {
        out.error = "Enrollment response has an invalid device_secret";
        return false;
    }
    if (out.authKey.empty()) {
        out.error = "Enrollment response is missing auth_key";
        return false;
    }
    if (out.tailnet.empty()) {
        out.error = "Enrollment response is missing tailnet";
        return false;
    }
    if (out.heartbeatTtlSeconds < 60) {
        out.error = "Enrollment response has an invalid heartbeat_ttl_seconds";
        return false;
    }
    out.ok = true;
    return true;
}

bool parseOkResponse(std::string_view body) {
    auto doc = JsonDoc::parse(body);
    return doc.isObject() && doc.root().boolean("ok", false);
}

std::string buildEnrollPayload(std::string_view hostname, std::string_view os,
                               std::string_view arch, std::string_view appVersion) {
    MutJsonDoc doc = MutJsonDoc::object();
    doc.root().set("hostname", std::string(hostname))
        .set("os", std::string(os))
        .set("arch", std::string(arch))
        .set("app_version", std::string(appVersion));
    return doc.dump();
}

std::string buildHeartbeatPayload(std::string_view tailscaleDeviceId,
                                  std::string_view hostname,
                                  std::string_view appVersion) {
    MutJsonDoc doc = MutJsonDoc::object();
    doc.root().set("tailscale_device_id", std::string(tailscaleDeviceId))
        .set("hostname", std::string(hostname))
        .set("app_version", std::string(appVersion));
    return doc.dump();
}

std::string buildLeavePayload(std::string_view reason) {
    MutJsonDoc doc = MutJsonDoc::object();
    doc.root().set("reason", std::string(reason));
    return doc.dump();
}

EnrollmentSettings loadEnrollmentSettings() {
    EnrollmentSettings out;
    auto doc = settings::read();
    auto e = doc.root()["enrollment"];
    if (!e.isObject()) return out;
    out.enabled = e.boolean("enabled", false);
    out.server = e.str("server");
    out.deviceId = e.str("device_id");
    out.deviceSecret = e.str("device_secret");
    out.tailscaleDeviceId = e.str("tailscale_device_id");
    out.priorTailscaleProfile = e.str("prior_tailscale_profile");
    out.lastHeartbeat = e.i64("last_heartbeat", 0);
    return out;
}

bool saveEnrollmentSettings(const EnrollmentSettings& cfg, std::string* err) {
    return settings::update([&](MutJsonVal root) {
        root.ensureObj("enrollment")
            .set("enabled", cfg.enabled)
            .set("server", cfg.server)
            .set("device_id", cfg.deviceId)
            .set("device_secret", cfg.deviceSecret)
            .set("tailscale_device_id", cfg.tailscaleDeviceId)
            .set("prior_tailscale_profile", cfg.priorTailscaleProfile)
            .set("last_heartbeat", cfg.lastHeartbeat);
    }, err);
}

void clearEnrollmentSettings() {
    std::string err;
    settings::update([&](MutJsonVal root) { root.erase("enrollment"); }, &err);
}

// Registry marker: TailRemote installed Tailscale itself. Only then may the
// uninstaller remove Tailscale (never a Tailscale the user had before).
inline constexpr wchar_t kMarkerKey[] = L"SOFTWARE\\TailRemote";
inline constexpr wchar_t kMarkerValue[] = L"InstalledTailscale";

void markTailscaleInstalledByUs() {
    HKEY key = nullptr;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, kMarkerKey, 0, nullptr, REG_OPTION_NON_VOLATILE,
                        KEY_WRITE, nullptr, &key, nullptr) != ERROR_SUCCESS)
        return;
    DWORD one = 1;
    RegSetValueExW(key, kMarkerValue, 0, REG_DWORD, reinterpret_cast<const BYTE*>(&one), sizeof(one));
    RegCloseKey(key);
}

bool tailscaleInstalledByUs() {
    DWORD value = 0, size = sizeof(value), type = 0;
    LONG rc = RegGetValueW(HKEY_LOCAL_MACHINE, kMarkerKey, kMarkerValue, RRF_RT_REG_DWORD,
                           &type, &value, &size);
    return rc == ERROR_SUCCESS && type == REG_DWORD && value == 1;
}

void clearTailscaleMarker() {
    HKEY key = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, kMarkerKey, 0, KEY_SET_VALUE | KEY_QUERY_VALUE, &key) != ERROR_SUCCESS)
        return;
    RegDeleteValueW(key, kMarkerValue);
    RegCloseKey(key);
}

std::wstring systemDirectory() {
    wchar_t sysDir[MAX_PATH]{};
    UINT n = GetSystemDirectoryW(sysDir, ARRAYSIZE(sysDir));
    if (n == 0 || n >= ARRAYSIZE(sysDir)) return L"";
    return std::wstring(sysDir, n);
}

// Finds the MSI product code of the installed Tailscale package by scanning
// the per-machine uninstall registry ("Tailscale" is an MSI product, so the
// uninstall key is its ProductCode).
std::wstring findTailscaleProductCode() {
    HKEY uninstall = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                      L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
                      0, KEY_READ, &uninstall) != ERROR_SUCCESS)
        return {};
    std::wstring found;
    DWORD index = 0;
    wchar_t name[256]{};
    DWORD nameLen = ARRAYSIZE(name);
    while (RegEnumKeyExW(uninstall, index++, name, &nameLen, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS) {
        nameLen = ARRAYSIZE(name);
        HKEY sub = nullptr;
        if (RegOpenKeyExW(uninstall, name, 0, KEY_READ, &sub) == ERROR_SUCCESS) {
            wchar_t display[256]{};
            DWORD displayLen = sizeof(display);
            DWORD type = 0;
            if (RegQueryValueExW(sub, L"DisplayName", nullptr, &type,
                                 reinterpret_cast<BYTE*>(display), &displayLen) == ERROR_SUCCESS &&
                type == REG_SZ && _wcsicmp(display, L"Tailscale") == 0) {
                found.assign(name);
            }
            RegCloseKey(sub);
        }
        if (!found.empty()) break;
    }
    RegCloseKey(uninstall);
    return found;
}

// Last path component, or the whole string when there is no separator.
std::wstring exeDisplayName(const std::wstring& path) {
    const size_t pos = path.find_last_of(L"\\/");
    return pos == std::wstring::npos ? path : path.substr(pos + 1);
}

// Runs an executable and waits for it to exit (hidden). Returns true when the
// process was launched and finished with one of the accepted exit codes.
bool runAndWait(const std::wstring& exe, const std::wstring& args,
                const std::vector<DWORD>& okCodes, std::wstring& err, DWORD timeoutMs = 15 * 60 * 1000) {
    std::wstring cmd = L"\"" + exe + L"\" " + args;
    STARTUPINFOW si{sizeof(si)};
    PROCESS_INFORMATION pi{};
    std::vector<wchar_t> buf(cmd.begin(), cmd.end());
    buf.push_back(L'\0');
    if (!CreateProcessW(nullptr, buf.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
                        nullptr, nullptr, &si, &pi)) {
        err = L"Could not launch " + exeDisplayName(exe);
        return false;
    }
    HANDLE proc = pi.hProcess;
    CloseHandle(pi.hThread);
    DWORD wait = WaitForSingleObject(proc, timeoutMs);
    if (wait != WAIT_OBJECT_0) {
        TerminateProcess(proc, 1);
        CloseHandle(proc);
        err = exeDisplayName(exe) + L" timed out";
        return false;
    }
    DWORD code = 1;
    GetExitCodeProcess(proc, &code);
    CloseHandle(proc);
    for (DWORD ok : okCodes) {
        if (code == ok) return true;
    }
    err = exeDisplayName(exe) + L" exited with code " + std::to_wstring(code);
    return false;
}

bool uninstallTailscaleIfNeeded(std::wstring& err) {
    err.clear();
    if (!tailscaleInstalledByUs()) return true; // never touch a user-installed Tailscale
    // Make sure the machine left the tailnet before the client is removed.
    std::string out, logoutErr;
    tailscale(L"logout", out, logoutErr, nullptr);
    const std::wstring product = findTailscaleProductCode();
    if (product.empty()) {
        // Not an MSI install (or already removed): wipe the marker and bail out.
        clearTailscaleMarker();
        return true;
    }
    std::wstring msiexec = systemDirectory();
    if (msiexec.empty()) msiexec = L"msiexec";
    else msiexec = fs::join(msiexec, L"msiexec.exe");
    std::wstring args = L"/x " + product + L" /qn /norestart";
    if (!runAndWait(msiexec, args, {0, 3010}, err, 15 * 60 * 1000)) return false;
    clearTailscaleMarker();
    return true;
}

bool ensureTailscaleInstalled(std::string& err) {
    if (isTailscaleInstalled()) return true;
    // Use the MSI (msiexec /qn): fully headless, never launches the Tailscale
    // GUI, so the machine never sees a Tailscale login window. The login
    // happens non-interactively later via `tailscale up --authkey=<key>`.
    auto dest = fs::join(fs::tempDirectory(), L"tailscale-setup-latest.msi");
    std::string dlErr;
    constexpr uint64_t kMaxInstallerBytes = 512ULL * 1024ULL * 1024ULL;
    if (!tv::http::downloadFile(kTailscaleSetupUrl, dest, dlErr, L"TailRemote-Enroll/1.0",
                                kMaxInstallerBytes, 15000, 60000)) {
        err = "Could not download the Tailscale installer" + (dlErr.empty() ? std::string() : (": " + dlErr));
        fs::removePath(dest);
        return false;
    }
    std::wstring msiexec = systemDirectory();
    if (msiexec.empty()) msiexec = L"msiexec";
    else msiexec = fs::join(msiexec, L"msiexec.exe");
    std::wstring args = L"/i \"" + dest + L"\" /qn /norestart";
    std::wstring runErr;
    // 0 = installed, 3010 = installed (reboot required) - both fine.
    if (!runAndWait(msiexec, args, {0, 3010}, runErr)) {
        err = "Tailscale installation failed" + (runErr.empty() ? std::string() : (": " + i18n::toUtf8(runErr)));
        fs::removePath(dest);
        return false;
    }
    fs::removePath(dest);
    if (!isTailscaleInstalled()) {
        err = "Tailscale installation did not complete";
        return false;
    }
    // Remember that TailRemote installed Tailscale so the uninstaller removes it.
    markTailscaleInstalledByUs();
    return true;
}

EnrollOutcome Run(const std::string& server, const std::string& key, std::string hostname) {
    EnrollOutcome out;
    const std::string normalized = normalizeServerUrl(server);
    if (!isValidServerUrl(normalized)) {
        out.error = "Invalid enrollment server URL";
        return out;
    }
    if (trimAscii(key).empty()) {
        out.error = "Missing enrollment key";
        return out;
    }
    std::string host = sanitizeTailscaleHostname(hostname);
    if (host.empty()) host = sanitizeTailscaleHostname(deviceName());
    if (host.empty()) {
        out.error = "Could not determine a valid hostname";
        return out;
    }

    ServerEndpoint base;
    if (!splitServerUrl(normalized, base)) {
        out.error = "Invalid enrollment server URL";
        return out;
    }

    // (a) Locate tailscale.exe; auto-install when missing.
    if (!ensureTailscaleInstalled(out.error)) return out;

    // (b) POST /v1/enroll
    const std::string payload = buildEnrollPayload(host, "windows", "amd64", currentAppVersion());
    auto resp = postRequest(actionEndpoint(base, L"enroll"), enrollKeyHeaders(key), payload);
    if (!resp.transportOk) {
        out.error = "Could not reach the enrollment server";
        return out;
    }
    if (resp.status != 200) {
        out.error = responseError(resp, "The enrollment server rejected the request");
        return out;
    }
    EnrollResponse enroll;
    if (!parseEnrollResponse(resp.body, enroll)) {
        out.error = enroll.error.empty() ? "Invalid enrollment response" : enroll.error;
        return out;
    }

    // (c) Join OUR tailnet on a dedicated Tailscale profile. Any Tailscale
    // configuration that already exists on this machine is preserved untouched:
    // we never log it out, we add a separate profile and switch to it.
    auto existing = loadEnrollmentSettings();
    std::string priorProfile;
    if (existing.enabled) {
        // Already enrolled by us before (e.g. reinstall): keep the profile we
        // recorded on the first enrollment.
        priorProfile = existing.priorTailscaleProfile;
    } else {
        std::string listOut, listErr;
        const bool profilesSupported = tailscale(L"switch --list", listOut, listErr, nullptr);
        if (profilesSupported) {
            priorProfile = activeTailscaleProfile();
        } else if (tailscaleLoggedIn()) {
            // Old Tailscale without profile support, already in use: do NOT
            // touch it, we would destroy the user's configuration.
            out.error = "Tailscale is already in use on this machine but is too old "
                        "to coexist with TailRemote (no profile support). "
                        "Update Tailscale, then retry enrollment.";
            return out;
        }
    }
    std::string loginOut, loginErr;
    const std::wstring loginArgs = L"login --authkey=" + i18n::toWide(enroll.authKey);
    if (!tailscale(loginArgs, loginOut, loginErr, nullptr)) {
        out.error = "Tailscale login failed" + (loginErr.empty() ? std::string() : (": " + loginErr));
        return out;
    }
    // Apply prefs to OUR profile only (no authkey: already authenticated).
    std::string upOut, upErr;
    const std::wstring upArgs = L"up --hostname=" + i18n::toWide(host) +
                                L" --accept-dns=false";
    if (!tailscale(upArgs, upOut, upErr, nullptr)) {
        out.error = "Tailscale up failed" + (upErr.empty() ? std::string() : (": " + upErr));
        return out;
    }

    // (d) tailscale status --json -> self device ID + IP
    if (!readTailscaleSelf(out.tailscaleDeviceId, out.ip, out.error)) return out;

    // (f) Persist enrollment settings before the initial heartbeat so the
    // scheduled heartbeat task can recover if this process is interrupted.
    EnrollmentSettings cfg;
    cfg.enabled = true;
    cfg.server = normalized;
    cfg.deviceId = enroll.deviceId;
    cfg.deviceSecret = enroll.deviceSecret;
    cfg.tailscaleDeviceId = out.tailscaleDeviceId;
    cfg.priorTailscaleProfile = priorProfile;
    std::string saveErr;
    if (!saveEnrollmentSettings(cfg, &saveErr)) {
        out.error = saveErr.empty() ? "Could not save enrollment settings" : saveErr;
        return out;
    }

    // (e) Initial POST /v1/heartbeat
    out.deviceId = enroll.deviceId;
    out.tailnet = enroll.tailnet;
    const std::string hbPayload =
        buildHeartbeatPayload(out.tailscaleDeviceId, host, currentAppVersion());
    auto hb = postRequest(actionEndpoint(base, L"heartbeat"),
                          deviceHeaders(cfg.deviceId, cfg.deviceSecret), hbPayload);
    if (!hb.transportOk) {
        out.error = "Enrolled, but the initial heartbeat could not be sent";
        return out;
    }
    if (hb.status != 200 || !parseOkResponse(hb.body)) {
        out.error = responseError(hb, "The enrollment server rejected the initial heartbeat");
        return out;
    }
    cfg.lastHeartbeat = static_cast<int64_t>(std::time(nullptr));
    saveEnrollmentSettings(cfg);

    out.ok = true;
    return out;
}

bool Heartbeat(std::string& err) {
    auto cfg = loadEnrollmentSettings();
    if (!cfg.enabled || cfg.server.empty() || cfg.deviceId.empty() || cfg.deviceSecret.empty()) {
        err = "Enrollment is not configured";
        return false;
    }
    ServerEndpoint base;
    if (!splitServerUrl(cfg.server, base)) {
        err = "Invalid enrollment server URL";
        return false;
    }
    const std::string payload =
        buildHeartbeatPayload(cfg.tailscaleDeviceId, deviceName(), currentAppVersion());
    auto resp = postRequest(actionEndpoint(base, L"heartbeat"),
                            deviceHeaders(cfg.deviceId, cfg.deviceSecret), payload);
    if (!resp.transportOk) {
        err = "Could not reach the enrollment server";
        return false;
    }
    if (resp.status == 404) {
        err = "The enrollment server does not know this device";
        return false;
    }
    if (resp.status != 200 || !parseOkResponse(resp.body)) {
        err = responseError(resp, "The enrollment server rejected the heartbeat");
        return false;
    }
    cfg.lastHeartbeat = static_cast<int64_t>(std::time(nullptr));
    saveEnrollmentSettings(cfg);
    return true;
}

bool Leave(std::string& err) {
    auto cfg = loadEnrollmentSettings();
    bool serverOk = true;
    if (cfg.enabled && !cfg.server.empty() && !cfg.deviceId.empty() && !cfg.deviceSecret.empty()) {
        ServerEndpoint base;
        if (splitServerUrl(cfg.server, base)) {
            const std::string payload = buildLeavePayload("uninstall");
            auto resp = postRequest(actionEndpoint(base, L"leave"),
                                    deviceHeaders(cfg.deviceId, cfg.deviceSecret), payload);
            serverOk = resp.transportOk && resp.status == 200 && parseOkResponse(resp.body);
            if (!serverOk) {
                err = resp.transportOk ? responseError(resp, "The enrollment server rejected the leave request")
                                       : "Could not reach the enrollment server";
            }
        } else {
            serverOk = false;
            err = "Invalid enrollment server URL";
        }
    }
    // Best-effort logout of OUR profile; ignore failures (the machine may not
    // be joined). Then restore the machine's previous Tailscale profile, if
    // there was one, so a pre-existing configuration is back exactly as before.
    std::string out, logoutErr;
    tailscale(L"logout", out, logoutErr, nullptr);
    if (!cfg.priorTailscaleProfile.empty()) {
        std::string swOut, swErr;
        tailscale(L"switch --profile=" + i18n::toWide(cfg.priorTailscaleProfile),
                  swOut, swErr, nullptr);
    }
    clearEnrollmentSettings();
    return serverOk;
}

} // namespace tv::enroll
