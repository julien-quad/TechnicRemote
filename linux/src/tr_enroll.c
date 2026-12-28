#include "tr_enroll.h"
#include "tr_json.h"
#include "tr_proc.h"
#include "tr_settings.h"
#include "tr_tailscale.h"
#include "util/tr_curl.h"

#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>

#ifndef TAILREMOTE_VERSION
#define TAILREMOTE_VERSION "2.0.0"
#endif

enum {
    TR_ENROLL_HTTP_TIMEOUT_MS = 15000,
    TR_ENROLL_UP_TIMEOUT_MS   = 120000,
    TR_ENROLL_INSTALL_TIMEOUT_MS = 300000,
    TR_ENROLL_LOGOUT_TIMEOUT_MS  = 30000,
    TR_ENROLL_OUTPUT_MAX_BYTES   = 64 * 1024,
};

const char *tr_enroll_detect_arch(void) {
    struct utsname uts;
    if (uname(&uts) != 0) return NULL;
    if (strcmp(uts.machine, "x86_64") == 0 || strcmp(uts.machine, "amd64") == 0) {
        return "amd64";
    }
    if (strcmp(uts.machine, "aarch64") == 0 || strcmp(uts.machine, "arm64") == 0) {
        return "arm64";
    }
    return NULL;
}

bool tr_enroll_is_valid_server_url(const char *url) {
    if (!url) return false;
    size_t len = strlen(url);
    size_t prefix = 0;
    if (strncmp(url, "https://", 8) == 0) {
        prefix = 8;
    } else if (strncmp(url, "http://", 7) == 0) {
        prefix = 7;
    } else {
        return false;
    }
    if (len <= prefix || len >= 512) return false;
    for (size_t i = prefix; i < len; ++i) {
        unsigned char c = (unsigned char)url[i];
        if (c <= 0x20 || c >= 0x7F) return false;
        switch (c) {
        case '\'': case '"': case '`': case '$': case '\\':
        case '<':  case '>': case '|': case '^':
        case '{':  case '}': case ';': case '&':
            return false;
        default:
            break;
        }
    }
    return true;
}

static bool is_hex64(const char *s) {
    if (!s || strlen(s) != 64) return false;
    for (size_t i = 0; i < 64; ++i) {
        unsigned char c = (unsigned char)s[i];
        bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        if (!ok) return false;
    }
    return true;
}

static bool is_printable_token(const char *s, size_t max_len) {
    if (!s || !s[0]) return false;
    size_t len = strlen(s);
    if (len >= max_len) return false;
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)s[i];
        if (c <= 0x20 || c >= 0x7F) return false;
    }
    return true;
}

bool tr_enroll_parse_response(const char *json, size_t len, tr_enroll_response_t *out) {
    if (!out) return false;
    memset(out, 0, sizeof(*out));
    if (!json || len == 0) return false;

    tr_jv_t *root = tr_json_parse(json, len);
    if (!tr_jv_is_obj(root)) {
        tr_json_free(root);
        return false;
    }

    const char *device_id = tr_jv_str(tr_jv_get(root, "device_id"), NULL);
    const char *device_secret = tr_jv_str(tr_jv_get(root, "device_secret"), NULL);
    const char *auth_key = tr_jv_str(tr_jv_get(root, "auth_key"), NULL);
    const char *tailnet = tr_jv_str(tr_jv_get(root, "tailnet"), "");
    int64_t ttl = tr_jv_i64(tr_jv_get(root, "heartbeat_ttl_seconds"), 0);

    bool ok = device_id && tr_settings_is_valid_device_id(device_id) &&
              is_hex64(device_secret) &&
              is_printable_token(auth_key, sizeof(out->auth_key)) &&
              is_printable_token(tailnet, sizeof(out->tailnet));
    if (ok) {
        snprintf(out->device_id, sizeof(out->device_id), "%s", device_id);
        snprintf(out->device_secret, sizeof(out->device_secret), "%s", device_secret);
        snprintf(out->auth_key, sizeof(out->auth_key), "%s", auth_key);
        snprintf(out->tailnet, sizeof(out->tailnet), "%s", tailnet);
        out->heartbeat_ttl_seconds = ttl > 0 ? ttl : TR_ENROLL_HEARTBEAT_TTL_DEFAULT;
    }
    tr_json_free(root);
    return ok;
}

static bool take_json_builder(tr_jb_t *jb, char *out, size_t cap) {
    size_t len = 0;
    char *s = tr_jb_take(jb, &len);
    if (!s) return false;
    bool ok = (len + 1 <= cap);
    if (ok) memcpy(out, s, len + 1);
    free(s);
    return ok;
}

bool tr_enroll_build_request(const char *hostname, const char *os, const char *arch,
                             const char *app_version, char *out, size_t cap) {
    if (!out || cap == 0 || !hostname || !hostname[0]) return false;
    tr_jb_t jb;
    tr_jb_init(&jb, 256);
    tr_jb_obj_begin(&jb);
    tr_jb_kv_str(&jb, "hostname", hostname);
    tr_jb_kv_str(&jb, "os", os && os[0] ? os : "linux");
    tr_jb_kv_str(&jb, "arch", arch && arch[0] ? arch : "");
    tr_jb_kv_str(&jb, "app_version", app_version ? app_version : "");
    tr_jb_obj_end(&jb);
    return take_json_builder(&jb, out, cap);
}

bool tr_enroll_build_heartbeat(const char *tailscale_device_id, const char *hostname,
                               const char *app_version, char *out, size_t cap) {
    if (!out || cap == 0 || !hostname || !hostname[0]) return false;
    tr_jb_t jb;
    tr_jb_init(&jb, 256);
    tr_jb_obj_begin(&jb);
    tr_jb_kv_str(&jb, "tailscale_device_id",
                 tailscale_device_id ? tailscale_device_id : "");
    tr_jb_kv_str(&jb, "hostname", hostname);
    tr_jb_kv_str(&jb, "app_version", app_version ? app_version : "");
    tr_jb_obj_end(&jb);
    return take_json_builder(&jb, out, cap);
}

static bool enroll_http_post(const char *server, const char *path,
                             const char *const *headers, const char *body,
                             char *response, size_t resp_cap, size_t *resp_len,
                             long *http_code) {
    char url[576];
    size_t srv_len = strlen(server);
    while (srv_len > 0 && server[srv_len - 1] == '/') srv_len--;
    int n = snprintf(url, sizeof(url), "%.*s%s", (int)srv_len, server, path);
    if (n <= 0 || (size_t)n >= sizeof(url)) return false;

    tr_curl_request_t req;
    memset(&req, 0, sizeof(req));
    req.url = url;
    req.body = body;
    req.headers = headers;
    req.timeout_ms = TR_ENROLL_HTTP_TIMEOUT_MS;

    if (!tr_curl_post_json(&req)) return false;
    if (http_code) *http_code = req.http_code;
    if (resp_len) *resp_len = req.response_len;
    if (response && resp_cap > 0) {
        size_t copy = req.response_len < resp_cap - 1 ? req.response_len : resp_cap - 1;
        memcpy(response, req.response, copy);
        response[copy] = '\0';
    }
    return true;
}

static void set_err(char *err_out, size_t err_cap, const char *fmt, ...)
    __attribute__((format(printf, 3, 4)));
static void set_err(char *err_out, size_t err_cap, const char *fmt, ...) {
    if (!err_out || err_cap == 0) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err_out, err_cap, fmt, ap);
    va_end(ap);
}

static bool is_valid_enroll_key(const char *key) {
    return is_printable_token(key, 200);
}

static void trim_output(char *s) {
    if (!s) return;
    size_t len = strlen(s);
    while (len > 0 && (s[len - 1] == '\n' || s[len - 1] == '\r' ||
                       s[len - 1] == ' ' || s[len - 1] == '\t')) {
        s[--len] = '\0';
    }
}

static bool has_executable(const char *path) {
    return access(path, X_OK) == 0;
}

static void read_os_release_id(char *out, size_t cap) {
    out[0] = '\0';
    FILE *f = fopen("/etc/os-release", "r");
    if (!f) return;
    char line[256];
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "ID=", 3) == 0) {
            char *v = line + 3;
            size_t len = strlen(v);
            while (len > 0 && (v[len - 1] == '\n' || v[len - 1] == '\r' ||
                               v[len - 1] == '"' || v[len - 1] == ' ')) {
                v[--len] = '\0';
            }
            if (v[0] == '"') v++;
            snprintf(out, cap, "%s", v);
            break;
        }
    }
    fclose(f);
}

/* Best-effort Tailscale install using the official install.sh (apt/dnf) or
 * pacman (Arch/Omarchy). Caller must be root. Returns 0 on success. */
static int enroll_install_tailscale(char *err_out, size_t err_cap) {
    bool has_apt = has_executable("/usr/bin/apt-get");
    bool has_dnf = has_executable("/usr/bin/dnf") || has_executable("/usr/bin/dnf5");
    bool has_pacman = has_executable("/usr/bin/pacman");

    char os_id[64];
    read_os_release_id(os_id, sizeof(os_id));
    bool arch_like = strstr(os_id, "arch") || strstr(os_id, "omarchy") ||
                     strstr(os_id, "manjaro") || strstr(os_id, "garuda") ||
                     strstr(os_id, "cachyos");

    char *out = NULL;
    size_t out_len = 0;
    int exit_code = -1;
    const char *argv[8];

    if ((has_apt || has_dnf) && tr_proc_find_in_path("curl")) {
        const char *script = "curl -fsSL https://tailscale.com/install.sh | sh";
        argv[0] = "/bin/sh";
        argv[1] = "-c";
        argv[2] = script;
        argv[3] = NULL;
    } else if (has_pacman || (arch_like && !has_apt && !has_dnf)) {
        if (!has_pacman) {
            set_err(err_out, err_cap,
                    "Arch-like system (%s) without pacman; install Tailscale manually",
                    os_id[0] ? os_id : "unknown");
            return -1;
        }
        argv[0] = "/usr/bin/pacman";
        argv[1] = "-S";
        argv[2] = "--noconfirm";
        argv[3] = "--needed";
        argv[4] = "tailscale";
        argv[5] = NULL;
    } else {
        set_err(err_out, err_cap,
                "Could not detect a supported package manager (apt-get/dnf/pacman); "
                "install Tailscale manually from https://tailscale.com/download");
        return -1;
    }

    int rc = tr_proc_capture(argv, TR_ENROLL_INSTALL_TIMEOUT_MS,
                             TR_ENROLL_OUTPUT_MAX_BYTES, true, &out, &out_len, &exit_code);
    free(out);
    if (rc != 0 || exit_code != 0) {
        set_err(err_out, err_cap,
                "Automatic Tailscale installation failed (exit %d). "
                "Install Tailscale manually from https://tailscale.com/download",
                exit_code);
        return -1;
    }
    return 0;
}

static void persist_enrollment(const char *server, const tr_enroll_response_t *resp,
                               const char *ts_device_id, const char *prior_profile) {
    tr_enroll_settings_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.enabled = true;
    snprintf(cfg.server, sizeof(cfg.server), "%s", server);
    snprintf(cfg.device_id, sizeof(cfg.device_id), "%s", resp->device_id);
    snprintf(cfg.device_secret, sizeof(cfg.device_secret), "%s", resp->device_secret);
    snprintf(cfg.tailscale_device_id, sizeof(cfg.tailscale_device_id), "%s",
             ts_device_id ? ts_device_id : "");
    snprintf(cfg.prior_tailscale_profile, sizeof(cfg.prior_tailscale_profile), "%s",
             prior_profile ? prior_profile : "");
    cfg.last_heartbeat = (int64_t)time(NULL);
    (void)tr_settings_save_enrollment(&cfg);
}

/* Name of the Tailscale profile currently active on this machine ("" = none).
 * `tailscale switch --list` marks the active profile with '*'.
 * *supported_out is false when the tailscale binary predates profile support. */
static void active_ts_profile(char *out, size_t cap, const char *ts_bin, bool *supported_out) {
    out[0] = '\0';
    if (supported_out) *supported_out = false;
    const char *argv[] = { ts_bin, "switch", "--list", NULL };
    char *output = NULL;
    size_t olen = 0;
    int exit_code = -1;
    int rc = tr_proc_capture(argv, TR_ENROLL_LOGOUT_TIMEOUT_MS, TR_ENROLL_OUTPUT_MAX_BYTES,
                             true, &output, &olen, &exit_code);
    if (rc != 0 || exit_code != 0) {
        free(output);
        return;
    }
    if (supported_out) *supported_out = true;
    if (output) {
        char *saveptr = NULL;
        for (char *line = strtok_r(output, "\n", &saveptr); line;
             line = strtok_r(NULL, "\n", &saveptr)) {
            char *p = line;
            while (*p == ' ' || *p == '\t' || *p == '\r') p++;
            if (*p == '*') {
                p++;
                while (*p == ' ' || *p == '\t') p++;
                char *end = p;
                while (*end && *end != ' ' && *end != '\t' && *end != '\r') end++;
                size_t len = (size_t)(end - p);
                if (len >= cap) len = cap - 1;
                memcpy(out, p, len);
                out[len] = '\0';
                break;
            }
        }
    }
    free(output);
}

int tr_enroll_run(const char *server, const char *key, const char *hostname,
                  char *err_out, size_t err_cap) {
    if (err_out && err_cap > 0) err_out[0] = '\0';

    if (!tr_enroll_is_valid_server_url(server)) {
        set_err(err_out, err_cap, "Invalid enrollment server URL: %s",
                server && server[0] ? server : "(empty)");
        return -1;
    }
    if (!is_valid_enroll_key(key)) {
        set_err(err_out, err_cap, "Invalid enrollment key");
        return -1;
    }
    if (!hostname || !hostname[0] || strlen(hostname) > 255) {
        set_err(err_out, err_cap, "Invalid hostname");
        return -1;
    }
    if (geteuid() != 0) {
        set_err(err_out, err_cap,
                "Enrollment must run as root (sudo tailremote enroll ...)");
        return -1;
    }

    char ts_bin[PATH_MAX];
    if (!tr_tailscale_resolve_bin(ts_bin, sizeof(ts_bin))) {
        if (enroll_install_tailscale(err_out, err_cap) != 0) {
            return -1;
        }
        if (!tr_tailscale_resolve_bin(ts_bin, sizeof(ts_bin))) {
            set_err(err_out, err_cap,
                    "Tailscale was installed but the tailscale CLI is still not available");
            return -1;
        }
    }

    const char *arch = tr_enroll_detect_arch();
    char body[512];
    if (!tr_enroll_build_request(hostname, "linux", arch ? arch : "",
                                 TAILREMOTE_VERSION, body, sizeof(body))) {
        set_err(err_out, err_cap, "Failed to build enrollment request");
        return -1;
    }

    char key_header[256];
    snprintf(key_header, sizeof(key_header), "X-Enroll-Key: %s", key);
    const char *headers[] = {
        "Content-Type: application/json",
        key_header,
        NULL,
    };

    char response[4096];
    size_t resp_len = 0;
    long http_code = 0;
    if (!enroll_http_post(server, "/v1/enroll", headers, body,
                          response, sizeof(response), &resp_len, &http_code)) {
        set_err(err_out, err_cap, "Cannot reach enrollment server %s", server);
        return -1;
    }
    if (http_code == 401) {
        set_err(err_out, err_cap, "Enrollment key rejected by server (401)");
        return -1;
    }
    if (http_code != 200) {
        set_err(err_out, err_cap, "Enrollment server returned HTTP %ld", http_code);
        return -1;
    }

    tr_enroll_response_t resp;
    if (!tr_enroll_parse_response(response, resp_len, &resp)) {
        set_err(err_out, err_cap, "Invalid enrollment server response");
        return -1;
    }

    char authkey_arg[160];
    char hostname_arg[288];
    snprintf(authkey_arg, sizeof(authkey_arg), "--authkey=%s", resp.auth_key);
    snprintf(hostname_arg, sizeof(hostname_arg), "--hostname=%s", hostname);

    /* Preserve any existing Tailscale configuration on this machine: record
     * the profile active right now, then join OUR tailnet on a dedicated
     * profile. The user's own tailnet/logged-in state is never touched. */
    tr_enroll_settings_t existing;
    memset(&existing, 0, sizeof(existing));
    tr_settings_load_enrollment(&existing);
    char prior_profile[128] = "";
    if (existing.enabled) {
        /* Machine already enrolled by us (reinstall): keep the profile we
         * recorded on the first enrollment. */
        snprintf(prior_profile, sizeof(prior_profile), "%s", existing.prior_tailscale_profile);
    } else {
        bool profiles_supported = false;
        active_ts_profile(prior_profile, sizeof(prior_profile), ts_bin, &profiles_supported);
        if (!profiles_supported) {
            /* Old tailscale without profile support: only proceed when it is
             * not already logged in, otherwise we would destroy its state. */
            tr_ts_status_t pre;
            memset(&pre, 0, sizeof(pre));
            bool logged_in = (tr_tailscale_query(&pre, TR_TS_DEFAULT_HTTPS_PORT) == 0 &&
                              pre.self_id[0] != '\0');
            tr_ts_status_free(&pre);
            if (logged_in) {
                set_err(err_out, err_cap,
                        "Tailscale is already in use on this machine but is too old "
                        "to coexist with TailRemote (no profile support). "
                        "Update Tailscale, then retry enrollment.");
                return -1;
            }
        }
    }

    /* login --authkey adds a NEW profile for our tailnet (existing profiles
     * stay untouched) and switches the active profile to ours. */
    const char *login_argv[] = {
        ts_bin, "login", authkey_arg, NULL,
    };
    char *login_out = NULL;
    size_t login_len = 0;
    int login_exit = -1;
    int lrc = tr_proc_capture(login_argv, TR_ENROLL_UP_TIMEOUT_MS, TR_ENROLL_OUTPUT_MAX_BYTES,
                              true, &login_out, &login_len, &login_exit);
    if (lrc != 0 || login_exit != 0) {
        if (login_out) trim_output(login_out);
        set_err(err_out, err_cap, "tailscale login failed (exit %d)%s%s",
                login_exit, login_out && login_out[0] ? ": " : "",
                login_out && login_out[0] ? login_out : "");
        free(login_out);
        return -1;
    }
    free(login_out);

    /* Apply prefs to OUR profile only (no authkey: already authenticated). */
    const char *up_argv[] = {
        ts_bin, "up", hostname_arg, "--accept-dns=false", NULL,
    };
    char *up_out = NULL;
    size_t up_len = 0;
    int up_exit = -1;
    int rc = tr_proc_capture(up_argv, TR_ENROLL_UP_TIMEOUT_MS, TR_ENROLL_OUTPUT_MAX_BYTES,
                             true, &up_out, &up_len, &up_exit);
    if (rc != 0 || up_exit != 0) {
        if (up_out) trim_output(up_out);
        set_err(err_out, err_cap, "tailscale up failed (exit %d)%s%s",
                up_exit, up_out && up_out[0] ? ": " : "",
                up_out && up_out[0] ? up_out : "");
        free(up_out);
        return -1;
    }
    free(up_out);

    tr_ts_status_t status;
    memset(&status, 0, sizeof(status));
    if (tr_tailscale_query(&status, TR_TS_DEFAULT_HTTPS_PORT) != 0) {
        set_err(err_out, err_cap, "Enrolled but failed to read Tailscale status: %s",
                status.error[0] ? status.error : "unknown error");
        tr_ts_status_free(&status);
        return -1;
    }
    persist_enrollment(server, &resp, status.self_id, prior_profile);

    const char *hb_headers[] = {
        "Content-Type: application/json",
        NULL,
    };
    char hb_body[512];
    if (tr_enroll_build_heartbeat(status.self_id, hostname, TAILREMOTE_VERSION,
                                  hb_body, sizeof(hb_body)) &&
        enroll_http_post(server, "/v1/heartbeat", hb_headers, hb_body,
                         NULL, 0, NULL, &http_code) &&
        http_code == 200) {
        /* Initial heartbeat acknowledged. */
    } else {
        fprintf(stderr, "Warning: initial heartbeat failed; the heartbeat timer will retry\n");
    }

    tr_ts_status_free(&status);
    return 0;
}

static void local_hostname(char *out, size_t cap) {
    out[0] = '\0';
    if (gethostname(out, cap - 1) != 0) out[0] = '\0';
    out[cap - 1] = '\0';
    if (!out[0]) snprintf(out, cap, "unknown");
}

int tr_enroll_heartbeat(void) {
    tr_enroll_settings_t cfg;
    tr_settings_load_enrollment(&cfg);
    if (!cfg.enabled || !cfg.server[0] || !cfg.device_id[0] || !cfg.device_secret[0]) {
        return 1;
    }

    char id_header[96];
    char secret_header[112];
    snprintf(id_header, sizeof(id_header), "X-Device-Id: %s", cfg.device_id);
    snprintf(secret_header, sizeof(secret_header), "X-Device-Secret: %s", cfg.device_secret);
    const char *headers[] = {
        "Content-Type: application/json",
        id_header,
        secret_header,
        NULL,
    };

    char hostname[128];
    local_hostname(hostname, sizeof(hostname));
    char body[512];
    if (!tr_enroll_build_heartbeat(cfg.tailscale_device_id, hostname,
                                   TAILREMOTE_VERSION, body, sizeof(body))) {
        return 1;
    }

    long http_code = 0;
    if (!enroll_http_post(cfg.server, "/v1/heartbeat", headers, body,
                          NULL, 0, NULL, &http_code) || http_code != 200) {
        return 1;
    }

    cfg.last_heartbeat = (int64_t)time(NULL);
    (void)tr_settings_save_enrollment(&cfg);
    return 0;
}

int tr_enroll_leave(void) {
    tr_enroll_settings_t cfg;
    tr_settings_load_enrollment(&cfg);
    bool was_enrolled = cfg.enabled && cfg.server[0] && cfg.device_id[0] && cfg.device_secret[0];

    int rc = 0;
    if (was_enrolled) {
        char id_header[96];
        char secret_header[112];
        snprintf(id_header, sizeof(id_header), "X-Device-Id: %s", cfg.device_id);
        snprintf(secret_header, sizeof(secret_header), "X-Device-Secret: %s", cfg.device_secret);
        const char *headers[] = {
            "Content-Type: application/json",
            id_header,
            secret_header,
            NULL,
        };
        const char *body = "{\"reason\":\"uninstall\"}";

        long http_code = 0;
        if (!enroll_http_post(cfg.server, "/v1/leave", headers, body,
                              NULL, 0, NULL, &http_code) || http_code != 200) {
            rc = 1;
        }
    }

    char ts_bin[PATH_MAX];
    if (was_enrolled && tr_tailscale_resolve_bin(ts_bin, sizeof(ts_bin))) {
        /* Log out OUR profile, then restore the profile that was active on
         * this machine before TailRemote enrolled it, so any pre-existing
         * Tailscale configuration is back exactly as we found it. */
        const char *logout_argv[] = { ts_bin, "logout", NULL };
        (void)tr_proc_capture(logout_argv, TR_ENROLL_LOGOUT_TIMEOUT_MS,
                              4096, true, NULL, NULL, NULL);
        if (cfg.prior_tailscale_profile[0]) {
            char prof_arg[160];
            snprintf(prof_arg, sizeof(prof_arg), "--profile=%s", cfg.prior_tailscale_profile);
            const char *switch_argv[] = { ts_bin, "switch", prof_arg, NULL };
            (void)tr_proc_capture(switch_argv, TR_ENROLL_LOGOUT_TIMEOUT_MS,
                                  4096, true, NULL, NULL, NULL);
        }
    }

    (void)tr_settings_clear_enrollment();
    return rc;
}
