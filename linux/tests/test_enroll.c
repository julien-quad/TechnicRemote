#include "tr_enroll.h"

#include <stdio.h>
#include <string.h>

#define CHECK(cond)                                                             \
    do {                                                                        \
        if (!(cond)) {                                                          \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);     \
            return 1;                                                           \
        }                                                                       \
    } while (0)

static const char *k_valid_response =
    "{\"device_id\":\"123e4567-e89b-12d3-a456-426614174000\","
    "\"device_secret\":\"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\","
    "\"auth_key\":\"tskey-auth-k1234567890abcdef-abcDEF0123456789\","
    "\"tailnet\":\"example.ts.net\","
    "\"heartbeat_ttl_seconds\":86400,"
    "\"extra\":\"ignored\"}";

static int test_parse_valid(void) {
    tr_enroll_response_t r;
    CHECK(tr_enroll_parse_response(k_valid_response, strlen(k_valid_response), &r));
    CHECK(strcmp(r.device_id, "123e4567-e89b-12d3-a456-426614174000") == 0);
    CHECK(strlen(r.device_secret) == 64);
    CHECK(strcmp(r.auth_key, "tskey-auth-k1234567890abcdef-abcDEF0123456789") == 0);
    CHECK(strcmp(r.tailnet, "example.ts.net") == 0);
    CHECK(r.heartbeat_ttl_seconds == 86400);
    return 0;
}

static int test_parse_invalid(void) {
    tr_enroll_response_t r;
    const char *not_json = "not json at all";
    CHECK(!tr_enroll_parse_response(not_json, strlen(not_json), &r));

    const char *array_json = "[1,2,3]";
    CHECK(!tr_enroll_parse_response(array_json, strlen(array_json), &r));

    CHECK(!tr_enroll_parse_response(NULL, 0, &r));

    /* Missing device_secret. */
    const char *missing_secret =
        "{\"device_id\":\"123e4567-e89b-12d3-a456-426614174000\","
        "\"auth_key\":\"tskey-auth-k123-abc\",\"tailnet\":\"example.ts.net\"}";
    CHECK(!tr_enroll_parse_response(missing_secret, strlen(missing_secret), &r));

    /* Secret must be exactly 64 hex chars. */
    char bad_json[512];
    snprintf(bad_json, sizeof(bad_json),
             "{\"device_id\":\"123e4567-e89b-12d3-a456-426614174000\","
             "\"device_secret\":\"%s\",\"auth_key\":\"tskey-auth-k123-abc\","
             "\"tailnet\":\"example.ts.net\"}", "xyz");
    CHECK(!tr_enroll_parse_response(bad_json, strlen(bad_json), &r));

    /* auth_key with whitespace/control chars is rejected. */
    snprintf(bad_json, sizeof(bad_json),
             "{\"device_id\":\"123e4567-e89b-12d3-a456-426614174000\","
             "\"device_secret\":\"%s\",\"auth_key\":\"tskey auth\","
             "\"tailnet\":\"example.ts.net\"}",
             "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    CHECK(!tr_enroll_parse_response(bad_json, strlen(bad_json), &r));

    /* Missing tailnet is rejected (field required by protocol v1). */
    snprintf(bad_json, sizeof(bad_json),
             "{\"device_id\":\"123e4567-e89b-12d3-a456-426614174000\","
             "\"device_secret\":\"%s\",\"auth_key\":\"tskey-auth-k123-abc\"}",
             "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    CHECK(!tr_enroll_parse_response(bad_json, strlen(bad_json), &r));

    /* Truncated response must not parse. */
    CHECK(!tr_enroll_parse_response(k_valid_response, 40, &r));
    return 0;
}

static int test_parse_ttl_default(void) {
    tr_enroll_response_t r;
    char json[512];
    snprintf(json, sizeof(json),
             "{\"device_id\":\"123e4567-e89b-12d3-a456-426614174000\","
             "\"device_secret\":\"%s\",\"auth_key\":\"tskey-auth-k123-abc\","
             "\"tailnet\":\"example.ts.net\"}",
             "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    CHECK(tr_enroll_parse_response(json, strlen(json), &r));
    CHECK(r.heartbeat_ttl_seconds == TR_ENROLL_HEARTBEAT_TTL_DEFAULT);
    return 0;
}

static int test_build_request(void) {
    char buf[512];
    CHECK(tr_enroll_build_request("pc1", "linux", "amd64", "1.2.3", buf, sizeof(buf)));
    CHECK(strcmp(buf, "{\"hostname\":\"pc1\",\"os\":\"linux\",\"arch\":\"amd64\","
                      "\"app_version\":\"1.2.3\"}") == 0);

    /* JSON escaping in hostname. */
    CHECK(tr_enroll_build_request("a\"b\\c", "linux", "arm64", "", buf, sizeof(buf)));
    CHECK(strcmp(buf, "{\"hostname\":\"a\\\"b\\\\c\",\"os\":\"linux\",\"arch\":\"arm64\","
                      "\"app_version\":\"\"}") == 0);

    /* NULL os falls back to linux; NULL/empty arch stays empty. */
    CHECK(tr_enroll_build_request("pc2", NULL, NULL, "9.9.9", buf, sizeof(buf)));
    CHECK(strcmp(buf, "{\"hostname\":\"pc2\",\"os\":\"linux\",\"arch\":\"\","
                      "\"app_version\":\"9.9.9\"}") == 0);

    /* Empty hostname is invalid. */
    CHECK(!tr_enroll_build_request("", "linux", "amd64", "1.2.3", buf, sizeof(buf)));
    CHECK(!tr_enroll_build_request(NULL, "linux", "amd64", "1.2.3", buf, sizeof(buf)));

    /* Buffer too small. */
    char tiny[8];
    CHECK(!tr_enroll_build_request("pc1", "linux", "amd64", "1.2.3", tiny, sizeof(tiny)));
    return 0;
}

static int test_build_heartbeat(void) {
    char buf[512];
    CHECK(tr_enroll_build_heartbeat("12345", "pc1", "1.2.3", buf, sizeof(buf)));
    CHECK(strcmp(buf, "{\"tailscale_device_id\":\"12345\",\"hostname\":\"pc1\","
                      "\"app_version\":\"1.2.3\"}") == 0);

    /* Empty tailscale_device_id is allowed by protocol v1. */
    CHECK(tr_enroll_build_heartbeat("", "pc1", "1.2.3", buf, sizeof(buf)));
    CHECK(strcmp(buf, "{\"tailscale_device_id\":\"\",\"hostname\":\"pc1\","
                      "\"app_version\":\"1.2.3\"}") == 0);

    CHECK(!tr_enroll_build_heartbeat("1", "", "1.2.3", buf, sizeof(buf)));
    return 0;
}

static int test_server_url(void) {
    CHECK(tr_enroll_is_valid_server_url("https://enroll.example.com"));
    CHECK(tr_enroll_is_valid_server_url("https://enroll.example.com/v1"));
    CHECK(tr_enroll_is_valid_server_url("http://10.0.0.5:8080"));
    CHECK(!tr_enroll_is_valid_server_url(NULL));
    CHECK(!tr_enroll_is_valid_server_url(""));
    CHECK(!tr_enroll_is_valid_server_url("ftp://enroll.example.com"));
    CHECK(!tr_enroll_is_valid_server_url("https://"));
    CHECK(!tr_enroll_is_valid_server_url("enroll.example.com"));
    CHECK(!tr_enroll_is_valid_server_url("https://enroll.example.com/a b"));
    CHECK(!tr_enroll_is_valid_server_url("https://enroll.example.com/$(id)"));
    CHECK(!tr_enroll_is_valid_server_url("https://enroll.example.com/`id`"));
    return 0;
}

static int test_detect_arch(void) {
    const char *arch = tr_enroll_detect_arch();
    CHECK(arch && (strcmp(arch, "amd64") == 0 || strcmp(arch, "arm64") == 0));
    return 0;
}

int main(void) {
    int rc = 0;
    rc |= test_parse_valid();
    rc |= test_parse_invalid();
    rc |= test_parse_ttl_default();
    rc |= test_build_request();
    rc |= test_build_heartbeat();
    rc |= test_server_url();
    rc |= test_detect_arch();
    if (rc == 0) {
        printf("test_enroll: all checks passed\n");
    }
    return rc;
}
