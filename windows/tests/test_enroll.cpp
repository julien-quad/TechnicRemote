#include "../host/Enroll.h"

#include <cstdio>
#include <cstdlib>
#include <string>

using namespace tv;
using namespace tv::enroll;

static int g_checks = 0;

#define CHECK(cond)                                                                      \
    do {                                                                                 \
        ++g_checks;                                                                      \
        if (!(cond)) {                                                                   \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);         \
            std::exit(1);                                                                \
        }                                                                                \
    } while (0)

static void testNormalizeServerUrl() {
    CHECK(normalizeServerUrl("https://enroll.example.com") == "https://enroll.example.com");
    CHECK(normalizeServerUrl("  https://enroll.example.com/  ") == "https://enroll.example.com");
    CHECK(normalizeServerUrl("HTTPS://ENROLL.Example.COM///") == "https://ENROLL.Example.COM");
    CHECK(normalizeServerUrl("http://10.0.0.5:8080") == "http://10.0.0.5:8080");
    CHECK(normalizeServerUrl("https://enroll.example.com/base/") == "https://enroll.example.com/base");
    // Invalid inputs normalize to "".
    CHECK(normalizeServerUrl("") == "");
    CHECK(normalizeServerUrl("   ") == "");
    CHECK(normalizeServerUrl("enroll.example.com") == "");
    CHECK(normalizeServerUrl("ftp://enroll.example.com") == "");
    CHECK(normalizeServerUrl("https://") == "");

    CHECK(isValidServerUrl("https://enroll.example.com"));
    CHECK(isValidServerUrl("http://10.0.0.5:8080/enroll"));
    CHECK(isValidServerUrl("  https://enroll.example.com  "));
    CHECK(!isValidServerUrl("https://"));
    CHECK(!isValidServerUrl("ftp://enroll.example.com"));
    CHECK(!isValidServerUrl("enroll.example.com"));
    CHECK(!isValidServerUrl("https://en roll.example.com"));
    CHECK(!isValidServerUrl(""));
}

static void testIsValidDeviceSecret() {
    CHECK(isValidDeviceSecret(std::string(64, 'a')));
    CHECK(isValidDeviceSecret("0123456789abcdef0123456789abcdef0123456789abcdef0123456789ABCDEF"));
    CHECK(!isValidDeviceSecret(std::string(63, 'a')));
    CHECK(!isValidDeviceSecret(std::string(65, 'a')));
    CHECK(!isValidDeviceSecret(std::string(64, 'g')));
    CHECK(!isValidDeviceSecret(""));
}

static void testBuildEnrollPayload() {
    auto payload = buildEnrollPayload("DEV-WIN11", "windows", "amd64", "1.2.3");
    auto doc = JsonDoc::parse(payload);
    CHECK(static_cast<bool>(doc));
    CHECK(doc.isObject());
    CHECK(doc.root().str("hostname") == "DEV-WIN11");
    CHECK(doc.root().str("os") == "windows");
    CHECK(doc.root().str("arch") == "amd64");
    CHECK(doc.root().str("app_version") == "1.2.3");

    // JSON escaping must survive special characters.
    auto escaped = buildEnrollPayload("weird\"host\\name", "windows", "amd64", "1.0");
    auto doc2 = JsonDoc::parse(escaped);
    CHECK(static_cast<bool>(doc2));
    CHECK(doc2.root().str("hostname") == "weird\"host\\name");
}

static void testBuildHeartbeatPayload() {
    auto payload = buildHeartbeatPayload("n12345", "DEV-WIN11", "1.2.3");
    auto doc = JsonDoc::parse(payload);
    CHECK(static_cast<bool>(doc));
    CHECK(doc.root().str("tailscale_device_id") == "n12345");
    CHECK(doc.root().str("hostname") == "DEV-WIN11");
    CHECK(doc.root().str("app_version") == "1.2.3");

    // Empty tailscale_device_id is allowed (machine not yet joined).
    auto empty = buildHeartbeatPayload("", "DEV-WIN11", "1.2.3");
    auto doc2 = JsonDoc::parse(empty);
    CHECK(static_cast<bool>(doc2));
    CHECK(doc2.root().str("tailscale_device_id") == "");
}

static void testBuildLeavePayload() {
    auto payload = buildLeavePayload("uninstall");
    auto doc = JsonDoc::parse(payload);
    CHECK(static_cast<bool>(doc));
    CHECK(doc.root().str("reason") == "uninstall");
}

static void testParseEnrollResponse() {
    const std::string valid = R"({
        "device_id": "3f6b1a2e-8c4d-4e5f-9a7b-1c2d3e4f5a6b",
        "device_secret": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "auth_key": "tskey-auth-k1234567890abcdef-abcdef1234567890",
        "tailnet": "example.ts.net",
        "heartbeat_ttl_seconds": 3600
    })";
    EnrollResponse resp;
    CHECK(parseEnrollResponse(valid, resp));
    CHECK(resp.ok);
    CHECK(resp.deviceId == "3f6b1a2e-8c4d-4e5f-9a7b-1c2d3e4f5a6b");
    CHECK(resp.deviceSecret.size() == 64);
    CHECK(resp.authKey.substr(0, 10) == "tskey-auth");
    CHECK(resp.tailnet == "example.ts.net");
    CHECK(resp.heartbeatTtlSeconds == 3600);

    // Defaults are applied for missing optional fields.
    const std::string minimal = R"({
        "device_id": "d1",
        "device_secret": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "auth_key": "tskey-auth-x",
        "tailnet": "example.ts.net"
    })";
    EnrollResponse minimalResp;
    CHECK(parseEnrollResponse(minimal, minimalResp));
    CHECK(minimalResp.ok);
    CHECK(minimalResp.heartbeatTtlSeconds == kDefaultHeartbeatTtlSeconds);

    // Missing required fields.
    EnrollResponse bad;
    CHECK(!parseEnrollResponse(R"({"device_secret":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","auth_key":"tskey-auth-x","tailnet":"t"})", bad));
    CHECK(!bad.ok);
    CHECK(!bad.error.empty());
    CHECK(!parseEnrollResponse(R"({"device_id":"d1","auth_key":"tskey-auth-x","tailnet":"t"})", bad));
    CHECK(!parseEnrollResponse(R"({"device_id":"d1","device_secret":"short","auth_key":"tskey-auth-x","tailnet":"t"})", bad));
    CHECK(!parseEnrollResponse(R"({"device_id":"d1","device_secret":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","tailnet":"t"})", bad));
    CHECK(!parseEnrollResponse(R"({"device_id":"d1","device_secret":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","auth_key":"tskey-auth-x"})", bad));
    CHECK(!parseEnrollResponse(R"({"device_id":"d1","device_secret":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","auth_key":"tskey-auth-x","tailnet":"t","heartbeat_ttl_seconds":10})", bad));

    // Non-object bodies.
    CHECK(!parseEnrollResponse("", bad));
    CHECK(!parseEnrollResponse("not json", bad));
    CHECK(!parseEnrollResponse("[]", bad));
    CHECK(!bad.ok);
}

static void testParseOkResponse() {
    CHECK(parseOkResponse(R"({"ok":true})"));
    CHECK(parseOkResponse(R"({"ok":true,"extra":1})"));
    CHECK(!parseOkResponse(R"({"ok":false})"));
    CHECK(!parseOkResponse("{}"));
    CHECK(!parseOkResponse("garbage"));
    CHECK(!parseOkResponse(""));
}

int main() {
    testNormalizeServerUrl();
    testIsValidDeviceSecret();
    testBuildEnrollPayload();
    testBuildHeartbeatPayload();
    testBuildLeavePayload();
    testParseEnrollResponse();
    testParseOkResponse();
    std::fprintf(stdout, "test_enroll: %d checks passed\n", g_checks);
    return 0;
}
