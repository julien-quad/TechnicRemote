#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define TR_ENROLL_HEARTBEAT_TTL_DEFAULT 86400

/* Parsed response body of POST /v1/enroll. */
typedef struct {
    char device_id[64];
    char device_secret[65];      /* 64 hex chars */
    char auth_key[128];          /* tskey-auth-... (never persisted) */
    char tailnet[256];
    int64_t heartbeat_ttl_seconds;
} tr_enroll_response_t;

/* Detect the enroll-protocol architecture tag ("amd64" or "arm64"); NULL if unknown. */
const char *tr_enroll_detect_arch(void);

/* Accept http:// or https:// URLs with printable, shell-safe characters only. */
bool tr_enroll_is_valid_server_url(const char *url);

/* Parse and validate a /v1/enroll JSON response (device_id, device_secret, auth_key). */
bool tr_enroll_parse_response(const char *json, size_t len, tr_enroll_response_t *out);

/* Build {"hostname":...,"os":"linux","arch":...,"app_version":...}. */
bool tr_enroll_build_request(const char *hostname, const char *os, const char *arch,
                             const char *app_version, char *out, size_t cap);

/* Build {"tailscale_device_id":...,"hostname":...,"app_version":...}. */
bool tr_enroll_build_heartbeat(const char *tailscale_device_id, const char *hostname,
                               const char *app_version, char *out, size_t cap);

/*
 * Full enrollment flow (must run as root):
 *   1. resolve the tailscale CLI, auto-installing Tailscale if missing
 *   2. POST /v1/enroll with the enrollment key
 *   3. record the currently active Tailscale profile (if any), then
 *      `tailscale login --authkey=...` to add a dedicated profile for OUR
 *      tailnet (any pre-existing Tailscale configuration stays untouched)
 *   4. `tailscale up --hostname=... --accept-dns=false` on our profile
 *   5. read `tailscale status --json` for the self device ID and IP
 *   6. POST /v1/heartbeat (initial) and persist credentials in settings
 * Returns 0 on success; err_out receives a human-readable message otherwise.
 */
int tr_enroll_run(const char *server, const char *key, const char *hostname,
                  char *err_out, size_t err_cap);

/* Silent POST /v1/heartbeat using persisted credentials. Returns 0 when acknowledged. */
int tr_enroll_heartbeat(void);

/* POST /v1/leave, `tailscale logout` (best-effort), clear persisted enrollment state. */
int tr_enroll_leave(void);

#ifdef __cplusplus
}
#endif
