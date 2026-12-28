#pragma once
#include "Json.h"
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace tv::enroll {

// Name of the SYSTEM scheduled task that keeps the enrollment heartbeat running.
inline constexpr wchar_t kHeartbeatTaskName[] = L"TechnicRemoteHeartbeat";
inline constexpr const wchar_t* kTailscaleSetupUrl =
    L"https://pkgs.tailscale.com/stable/tailscale-setup-latest-amd64.msi";
inline constexpr size_t kDeviceSecretHexLen = 64;
inline constexpr int64_t kDefaultHeartbeatTtlSeconds = 86400;

// Parsed body of a successful POST /v1/enroll response.
struct EnrollResponse {
    bool ok = false;
    std::string error;
    std::string deviceId;        // enrollment server uuid
    std::string deviceSecret;    // 64 hex chars
    std::string authKey;         // tskey-auth-... (never persisted)
    std::string tailnet;         // e.g. "xxx.ts.net"
    int64_t heartbeatTtlSeconds = kDefaultHeartbeatTtlSeconds;
};

// Subset of settings.json "enrollment" managed by this module.
struct EnrollmentSettings {
    bool enabled = false;
    std::string server;
    std::string deviceId;
    std::string deviceSecret;
    std::string tailscaleDeviceId;
    int64_t lastHeartbeat = 0;
    // Tailscale profile that was active on this machine BEFORE TailRemote
    // enrolled it ("" = none). Restored on leave/uninstall so a pre-existing
    // Tailscale configuration is left exactly as we found it.
    std::string priorTailscaleProfile;
};

// Result of Enroll::Run.
struct EnrollOutcome {
    bool ok = false;
    std::string error;
    std::string tailnet;
    std::string deviceId;         // enrollment server uuid
    std::string tailscaleDeviceId;
    std::string ip;               // first Tailscale IPv4 of this machine
};

// ---- Pure helpers (unit-testable, no Win32 calls) ----

// Trims whitespace, strips trailing slashes, lower-cases the scheme.
// Returns "" for inputs that are not plausible http(s) URLs.
std::string normalizeServerUrl(std::string_view server);

bool isValidServerUrl(std::string_view server);

// 64 lowercase/uppercase hex characters.
bool isValidDeviceSecret(std::string_view secret);

bool parseEnrollResponse(std::string_view body, EnrollResponse& out);
bool parseOkResponse(std::string_view body); // {"ok":true}

std::string buildEnrollPayload(std::string_view hostname, std::string_view os,
                               std::string_view arch, std::string_view appVersion);
std::string buildHeartbeatPayload(std::string_view tailscaleDeviceId,
                                  std::string_view hostname,
                                  std::string_view appVersion);
std::string buildLeavePayload(std::string_view reason);

// ---- Settings persistence (uses the ACL-hardened SettingsStore) ----

EnrollmentSettings loadEnrollmentSettings();
bool saveEnrollmentSettings(const EnrollmentSettings& cfg, std::string* err = nullptr);
void clearEnrollmentSettings();

// ---- Runtime API ----

// Full enrollment flow: locate/auto-install tailscale.exe, POST /v1/enroll,
// `tailscale up` with the returned auth key, read `tailscale status --json`,
// send the initial heartbeat and persist the enrollment settings.
// The master enroll key and the Tailscale auth key are never persisted.
EnrollOutcome Run(const std::string& server, const std::string& key, std::string hostname);

// Silent POST /v1/heartbeat using the persisted enrollment settings.
// Updates last_heartbeat in settings on success.
bool Heartbeat(std::string& err);

// POST /v1/leave (best-effort), `tailscale logout` (best-effort) and purge
// the persisted enrollment settings. Always purges settings.
bool Leave(std::string& err);

// Downloads and silently installs Tailscale (MSI, no UI, no login window)
// if it is missing, then re-checks. Marks the install in the registry so the
// uninstaller knows it may remove Tailscale again.
bool ensureTailscaleInstalled(std::string& err);

// Silently uninstalls Tailscale (msiexec /x /qn) but ONLY when TailRemote
// installed it itself (registry marker). Never touches a pre-existing
// Tailscale install the user set up before TailRemote.
bool uninstallTailscaleIfNeeded(std::wstring& err);

} // namespace tv::enroll
