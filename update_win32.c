/*
 * In-app update for the Windows dashboard.
 *
 * Updating by hand (download a zip, extract it, replace the files) is what this
 * replaces: the dashboard checks the public release feed, downloads the new zip,
 * extracts it and restarts through a small helper batch file - a running .exe
 * cannot replace itself.
 *
 * The Windows update feed belongs to wxcvm/AdAway-Windows, not to the
 * Android parent repository. The fixed win11-latest manifest is fetched as
 * a public release asset and the REST API is only a fallback.
 */
#include "update_win32.h"
#include "gui_win32.h"
#include "update_feed.h"
#include "update_transport_policy.h"
#ifdef UPDATE_FEED_TEST_HTTP
char *update_fixture_get(const wchar_t *, const wchar_t *, size_t *, DWORD *);
#endif
#ifndef ADBLOCK_UPDATE_BUILD
#define ADBLOCK_UPDATE_BUILD "0"
#endif

#include <winhttp.h>
#include <bcrypt.h>   /* SHA-256 of the downloaded update package */
/* Posted by the dashboard to really quit (defined in gui_win32.c). */
#ifndef WM_APP_EXIT
#define WM_APP_EXIT (WM_USER + 2)
#endif
#include <wintrust.h>
#include <softpub.h>
#include <shellapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#define UPDATE_API_HOST L"api.github.com"
/* Query up to 100 releases so the fallback still finds Windows versions
   after historical tags and auxiliary manifest releases accumulate. */
#define UPDATE_API_PATH L"/repos/wxcvm/AdAway-Windows/releases?per_page=100"
#define UPDATE_MAX_BYTES (8u * 1024u * 1024u)   /* API JSON answer only */
/* Hard cap for the downloaded update package: without it a hostile or broken
   release could stream until the disk is full (phase-2 audit, item A). */
#define UPDATE_DOWNLOAD_MAX_BYTES (64u * 1024u * 1024u)
/* Extraction budget (entries / total bytes) - see the staging check. */
#define UPDATE_EXTRACT_MAX_ENTRIES 4000u
#define UPDATE_EXTRACT_MAX_BYTES (256u * 1024u * 1024u)

static HWND s_update_hwnd;

/*
 * ── update state (audit item 36) ───────────────────────────────────
 * The updater had no busy flag, so every click started another check thread -
 * and update threads shared mutable HTTP route decisions with subscriptions.
 * Update state serializes the update pipeline; HTTP route/config snapshots
 * below are request-local so subscriptions can run independently.
 */
#define UPDATE_STATE_IDLE        0
#define UPDATE_STATE_CHECKING    1
#define UPDATE_STATE_DOWNLOADING 2
#define UPDATE_STATE_VERIFYING   3   /* SHA-256 of the downloaded package */
#define UPDATE_STATE_INSTALLING  4
static volatile LONG s_update_state = UPDATE_STATE_IDLE;

/* Current pipeline state (see update_state() in update_win32.h). */
int update_state(void) {
    return (int) InterlockedCompareExchange(&s_update_state, 0, 0);
}

/*
 * How a package is applied (webserver.ini [settings] update_mode):
 *   auto (default) - try the installer, fall back to the portable in-place
 *                    update when the installer cannot be started;
 *   installer      - installer only (fail loudly, no fallback);
 *   portable       - never start the installer, always replace in place.
 * The dashboard exposes a reversible preference; changing it does not start
 * an update or bypass the version/digest checks.
 */
#define UPDATE_MODE_AUTO 0
#define UPDATE_MODE_INSTALLER 1
#define UPDATE_MODE_PORTABLE 2
#include "update_package_policy.h"
#include "update_install_path.h"
#include "update_portable_script.h"

/* Defined further down (the proxy/ini helpers); declared here because the mode
   reader above needs it. */
static int ini_path(wchar_t *out, size_t cap);

static int update_mode_pref(void) {
    wchar_t ini[MAX_PATH], value[32];
    if (!ini_path(ini, MAX_PATH)) return UPDATE_MODE_AUTO;
    value[0] = 0;
    GetPrivateProfileStringW(L"settings", L"update_mode", L"auto", value, 32, ini);
    if (_wcsicmp(value, L"portable") == 0) return UPDATE_MODE_PORTABLE;
    if (_wcsicmp(value, L"installer") == 0) return UPDATE_MODE_INSTALLER;
    return UPDATE_MODE_AUTO;
}

int update_portable_mode(void) { return update_mode_pref() == UPDATE_MODE_PORTABLE; }

int update_set_portable_mode(int enabled) {
    wchar_t ini[MAX_PATH];
    if (update_state() != UPDATE_STATE_IDLE || !ini_path(ini, MAX_PATH)) return 0;
    return WritePrivateProfileStringW(L"settings", L"update_mode",
                                     enabled ? L"portable" : L"auto", ini) != 0;
}

int update_include_preview(void) {
    wchar_t ini[MAX_PATH];
    return ini_path(ini, MAX_PATH) && GetPrivateProfileIntW(L"settings", L"include_preview", 0, ini) == 1;
}

int update_set_include_preview(int enabled) {
    wchar_t ini[MAX_PATH];
    if (update_state() != UPDATE_STATE_IDLE || !ini_path(ini, MAX_PATH)) return 0;
    return WritePrivateProfileStringW(L"settings", L"include_preview", enabled ? L"1" : L"0", ini) != 0;
}

int update_automatic(void) {
    wchar_t ini[MAX_PATH];
    return ini_path(ini, MAX_PATH) &&
        GetPrivateProfileIntW(L"settings", L"automatic_update", 1, ini) == 1;
}

int update_set_automatic(int enabled) {
    wchar_t ini[MAX_PATH];
    if (update_state() != UPDATE_STATE_IDLE || !ini_path(ini, MAX_PATH)) return 0;
    return WritePrivateProfileStringW(L"settings", L"automatic_update",
                                     enabled ? L"1" : L"0", ini) != 0;
}

/* Copy text to the clipboard (used by the failure dialogs' "复制诊断信息"). */
static void clipboard_set(const wchar_t *text) {
    if (text == NULL) return;
    size_t bytes = (wcslen(text) + 1) * sizeof(wchar_t);
    HGLOBAL mem = GlobalAlloc(GMEM_MOVEABLE, bytes);
    if (mem == NULL) return;
    void *dst = GlobalLock(mem);
    if (dst != NULL) {
        memcpy(dst, text, bytes);
        GlobalUnlock(mem);
    }
    if (OpenClipboard(NULL)) {
        EmptyClipboard();
        if (SetClipboardData(CF_UNICODETEXT, mem) == NULL) GlobalFree(mem);
        CloseClipboard();
    } else {
        GlobalFree(mem);
    }
}

/*
 * One place for every apply-stage failure: a flushed WARN line (WARN is written
 * immediately in every build), the dialog, and the option to put the whole
 * story on the clipboard. The 1.45 report ("安装程序没能启动" with no trace
 * anywhere) is exactly what this avoids.
 */
static void update_fail_report(const wchar_t *stage, const wchar_t *detail,
                               const wchar_t *diag) {
    win32_log_line("update: FAILED at %ls%s%s", stage,
                   detail != NULL && detail[0] != 0 ? ": " : "",
                   detail != NULL ? detail : L"");
    wchar_t msg[1200];
    swprintf(msg, 1200,
             L"更新失败（阶段：%ls）\n\n%ls\n\n"
             L"诊断信息：\n%ls\n\n"
             L"要把这些信息复制到剪贴板吗？（可粘贴给我定位）",
             stage, detail != NULL ? detail : L"", diag != NULL ? diag : L"");
    if (MessageBoxW(NULL, msg, L"更新安装失败", MB_YESNO | MB_ICONERROR) == IDYES)
        clipboard_set(msg);
}

/* Request-local routing. Explicit INI/environment proxies are obligations,
 * never hints: neither a failed configuration nor a network failure may
 * cause a direct/system/local fallback. Unconfigured requests retain the
 * legacy direct -> system -> common local proxy discovery order, using the
 * actual request rather than a separate GitHub probe (which provided the
 * wrong route for local subscription servers).
 */
#define LOG_INFO(...) win32_log_line(__VA_ARGS__)
#define LOG_WARN(...) win32_log_line(__VA_ARGS__)

struct update_route {
    bool explicit_proxy;
    wchar_t proxy[UPDATE_PROXY_CAP];
};
static const wchar_t *const local_proxies[] = {
    L"127.0.0.1:7890", L"127.0.0.1:7891", L"127.0.0.1:10809",
    L"127.0.0.1:10808", L"127.0.0.1:1080", L"127.0.0.1:8888"
};

/* webserver.ini next to the exe (the dashboard writes it). */
static int ini_path(wchar_t *out, size_t cap) {
    wchar_t exe[MAX_PATH];
    DWORD length = GetModuleFileNameW(NULL, exe, MAX_PATH);
    if (!length || length >= MAX_PATH) return 0;
    wchar_t *slash = wcsrchr(exe, L'\\');
    if (!slash) return 0;
    *slash = 0;
    int written = swprintf(out, cap, L"%ls\\webserver.ini", exe);
    return written > 0 && (size_t)written < cap;
}

/* A too-long setting is an error, not equivalent to an unset setting. */
static bool read_network_setting(const wchar_t *name, wchar_t *out, DWORD cap) {
    wchar_t ini[MAX_PATH];
    out[0] = 0;
    if (!ini_path(ini, MAX_PATH)) return false;
    return GetPrivateProfileStringW(L"settings", name, L"", out, cap, ini) < cap - 1;
}

static bool load_route(bool secure, struct update_route *route) {
    wchar_t configured[512];
    memset(route, 0, sizeof(*route));
    if (!read_network_setting(L"proxy", configured, 512)) {
        LOG_WARN("network: proxy setting unavailable or too long; request stopped");
        return false;
    }
    const wchar_t *value = configured;
    if (!*value) {
        value = _wgetenv(secure ? L"HTTPS_PROXY" : L"HTTP_PROXY");
        if (!value || !*value) value = _wgetenv(secure ? L"HTTP_PROXY" : L"HTTPS_PROXY");
    }
    if (!value || !*value) return true;
    route->explicit_proxy = true;
    if (!update_proxy_endpoint(value, route->proxy)) {
        LOG_WARN("network: explicit proxy invalid/unsupported; request stopped without direct fallback");
        return false;
    }
    return true;
}

static unsigned route_count(const struct update_route *route) {
    return route->explicit_proxy ? 1u :
        2u + (unsigned)(sizeof(local_proxies) / sizeof(local_proxies[0]));
}

/* Native WinHTTP does not honor WinINet's <-loopback> override on the
   tested Windows runner. Never assume a named route alone prevents bypass. */
static bool route_target_allowed(const struct update_route *route,
                                 const struct update_endpoint *endpoint) {
    if (!route->explicit_proxy || update_explicit_target_allowed(endpoint)) return true;
    LOG_WARN("network: target may bypass mandatory WinHTTP proxy; no request sent");
    return false;
}
static HINTERNET open_route(const struct update_route *route, unsigned index) {
    DWORD access = WINHTTP_ACCESS_TYPE_NO_PROXY;
    const wchar_t *proxy = WINHTTP_NO_PROXY_NAME;
    if (route->explicit_proxy) {
        if (index != 0) return NULL;
        access = WINHTTP_ACCESS_TYPE_NAMED_PROXY;
        proxy = route->proxy;
    } else if (index == 1) {
        access = WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY;
    } else if (index > 1 && index < route_count(route)) {
        access = WINHTTP_ACCESS_TYPE_NAMED_PROXY;
        proxy = local_proxies[index - 2];
    } else if (index != 0) return NULL;
    LOG_INFO("network: route %s", route->explicit_proxy ? "explicit proxy" :
        index == 0 ? "direct" : index == 1 ? "system" : "local proxy candidate");
    HINTERNET session = WinHttpOpen(L"ADBlock-WebServer", access, proxy,
                                    WINHTTP_NO_PROXY_BYPASS, 0);
    if (!session) LOG_WARN("network: route session open failed (Win32 %lu)", (unsigned long)GetLastError());
    return session;
}

/* Keep explicit proxy policy on the request itself as well as its parent
   session. Setting WINHTTP_OPTION_PROXY is documented for request handles.
   A rejected option is a failed request, never permission to use a direct
   connection. The named session above is retained as defense in depth. */
static bool apply_explicit_proxy(HINTERNET request, const struct update_route *route) {
    if (!route->explicit_proxy) return true;
    WINHTTP_PROXY_INFO policy;
    policy.dwAccessType = WINHTTP_ACCESS_TYPE_NAMED_PROXY;
    policy.lpszProxy = (LPWSTR)route->proxy;
    policy.lpszProxyBypass = WINHTTP_NO_PROXY_BYPASS;
    if (WinHttpSetOption(request, WINHTTP_OPTION_PROXY, &policy, sizeof(policy))) return true;
    LOG_WARN("network: explicit request proxy configuration failed (Win32 %lu)",
             (unsigned long)GetLastError());
    return false;
}

/* Numerical failure evidence without exposing a subscription URL or credentials. */
static bool winhttp_success(BOOL result, const char *stage) {
    if (result) return true;
    DWORD error = GetLastError();
    LOG_WARN("network: %s failed (Win32 %lu)", stage, (unsigned long)error);
    return false;
}

/* Network settings snapshot for this package only. A mirror is never used
   for release manifests, API metadata or user subscription URLs. */
static bool package_endpoint(const struct update_endpoint *origin,
                             struct update_endpoint *dest) {
    wchar_t value[512];
    *dest = *origin;
    if (!read_network_setting(L"mirror", value, 512)) return false;
    if (!*value) return true;
    struct update_endpoint mirror;
    if (!update_mirror_endpoint(value, &mirror) ||
        !update_mirror_request(origin, &mirror, dest)) {
        LOG_WARN("update: invalid/non-HTTPS mirror; package request stopped");
        return false;
    }
    LOG_INFO("update: release package uses configured mirror; digest is from the official feed");
    return true;
}

/* Synchronous WinHTTP may consume several per-stage timeouts in one call.
   Bound each blocking operation by the time left and reject late success.
   This is a completion deadline, not a promise of hard cancellation. */
static bool request_timeouts(HINTERNET h, unsigned long long start, unsigned budget) {
    unsigned left = update_remaining_ms(GetTickCount64(), start, budget);
    if (!left) {
        LOG_WARN("network: request deadline exhausted");
        return false;
    }
    int quick = (int)(left < 15000u ? left : 15000u);
    int send = (int)(left < 20000u ? left : 20000u);
    int recv = (int)(left < 45000u ? left : 45000u);
    return winhttp_success(WinHttpSetTimeouts(h, quick, quick, send, recv), "WinHttpSetTimeouts");
}

static bool strict_redirects(HINTERNET request, const struct update_route *route) {
    DWORD policy = route->explicit_proxy ? WINHTTP_OPTION_REDIRECT_POLICY_NEVER
        : WINHTTP_OPTION_REDIRECT_POLICY_DISALLOW_HTTPS_TO_HTTP;
    return winhttp_success(WinHttpSetOption(request, WINHTTP_OPTION_REDIRECT_POLICY, &policy, sizeof(policy)),
                           "strict redirect policy");
}

/* Metadata is trusted only from an authenticated GitHub HTTPS endpoint,
   including the official signed asset redirect. Reject an unexpected final
   authority before reading a byte of the manifest/API response. */
static bool official_response(HINTERNET request) {
    wchar_t url[UPDATE_HOST_CAP + UPDATE_PATH_CAP + 32] = L"";
    DWORD size = sizeof(url);
    struct update_endpoint e;
    return WinHttpQueryOption(request, WINHTTP_OPTION_URL, url, &size) &&
           size >= sizeof(wchar_t) && size < sizeof(url) &&
           wmemchr(url, 0, sizeof(url) / sizeof(url[0])) != NULL &&
           update_endpoint_parse(url, &e) && update_official_endpoint(&e);
}

/* Keep the whole explicit proxy chain on the caller's single named route.
   Re-validate every Location before a new connection/request. Windows'
   automatic redirection can otherwise follow an attacker-chosen loopback
   URL and reach the origin directly despite the named proxy. Unconfigured
   routes retain the existing native redirect policy. */
static bool get_response(HINTERNET session, const struct update_route *route,
                         const struct update_endpoint *initial,
                         const wchar_t *headers, unsigned long long start,
                         unsigned budget, bool official,
                         HINTERNET *connect, HINTERNET *request, DWORD *status) {
    struct update_endpoint endpoint = *initial;
    for (unsigned hop = 0; hop <= 10; ++hop) {
        if (!route_target_allowed(route, &endpoint) ||
            (official && !update_official_endpoint(&endpoint)) ||
            !request_timeouts(session, start, budget)) return false;
        *connect = WinHttpConnect(session, endpoint.host, (INTERNET_PORT)endpoint.port, 0);
        if (!*connect) return winhttp_success(FALSE, "WinHttpConnect");
        *request = WinHttpOpenRequest(*connect, L"GET", endpoint.path, NULL,
                                     WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                     endpoint.secure ? WINHTTP_FLAG_SECURE : 0);
        if (!*request) return winhttp_success(FALSE, "WinHttpOpenRequest");
        if (!apply_explicit_proxy(*request, route) || !strict_redirects(*request, route) ||
            !request_timeouts(*request, start, budget) ||
            !winhttp_success(WinHttpSendRequest(*request,
                         headers && *headers ? headers : WINHTTP_NO_ADDITIONAL_HEADERS,
                         headers && *headers ? (DWORD)-1L : 0,
                         WINHTTP_NO_REQUEST_DATA, 0, 0, 0), "WinHttpSendRequest") ||
            !request_timeouts(*request, start, budget) ||
            !winhttp_success(WinHttpReceiveResponse(*request, NULL), "WinHttpReceiveResponse") ||
            !request_timeouts(*request, start, budget)) return false;
        DWORD current = 0, size = sizeof(current);
        if (!winhttp_success(WinHttpQueryHeaders(*request,
                 WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                 WINHTTP_HEADER_NAME_BY_INDEX, &current, &size, WINHTTP_NO_HEADER_INDEX),
                 "WinHttpQueryHeaders status")) return false;
        bool redirect = current == 301 || current == 302 || current == 303 ||
                        current == 307 || current == 308;
        if (!route->explicit_proxy || !redirect) {
            if (official && !official_response(*request)) return false;
            *status = current;
            return true;
        }
        wchar_t location[UPDATE_HOST_CAP + UPDATE_PATH_CAP + 32] = L"";
        size = sizeof(location);
        struct update_endpoint next;
        if (hop == 10 || !WinHttpQueryHeaders(*request, WINHTTP_QUERY_LOCATION,
                      WINHTTP_HEADER_NAME_BY_INDEX, location, &size, WINHTTP_NO_HEADER_INDEX) ||
            !size || size >= sizeof(location) ||
            !wmemchr(location, 0, sizeof(location)/sizeof(location[0])) ||
            !update_redirect_endpoint(&endpoint, location, &next) ||
            !route_target_allowed(route, &next) ||
            (official && !update_official_endpoint(&next))) {
            LOG_WARN("network: explicit-proxy redirect rejected before next request");
            *status = current; /* terminal policy rejection, not a route retry */
            return false;
        }
        WinHttpCloseHandle(*request); *request = NULL;
        WinHttpCloseHandle(*connect); *connect = NULL;
        endpoint = next;
    }
    return false;
}

/* ── helpers ──────────────────────────────────────────────────── */

/* Declared here because http_get() below logs its own outcome (the request
   helpers themselves come right after it). */
static void log_http_line(const char *what, const wchar_t *host, const wchar_t *path,
                          DWORD status, unsigned long long ms, int attempt);
static void log_http_failure(const wchar_t *host, const wchar_t *path, DWORD status);
static char *http_get_retry(const wchar_t *host, const wchar_t *path, size_t *out_len,
                            DWORD *out_status, int attempts, const char *what);

static void utf8_to_wide(const char *in, wchar_t *out, size_t cap) {
    if (cap == 0) return;
    out[0] = 0;
    MultiByteToWideChar(CP_UTF8, 0, in, -1, out, (int) cap);
    out[cap - 1] = 0;
}

/* Value of "key": "..." at or after `from`. */
static int json_string(const char *json, const char *key, const char *from, char *out, size_t cap) {
    (void)json;
    const char *p = strstr(from, key);
    if (!p) return 0;
    p = strchr(p + strlen(key), ':');
    if (!p) return 0;
    p++;
    while (*p == ' ' || *p == '\t') p++;
    if (*p != '"') return 0;
    p++;
    size_t n = 0;
    while (*p && *p != '"' && n + 1 < cap) {
        if (*p == '\\' && p[1]) p++;
        out[n++] = *p++;
    }
    out[n] = 0;
    return n > 0;
}

static char *http_get(const wchar_t *host, const wchar_t *path, size_t *out_len,
                      DWORD *out_status);

/* ── Zero-API update path + on-disk answer cache ────────────────────
 * The unauthenticated REST API allows 60 requests/hour PER IP and a PC behind
 * NAT shares that budget, so 检查更新 returned 403 although the network was
 * fine. Fix: (1) the fixed tag win11-latest always carries
 * windows-manifest.json, fetched as a plain release download (no API at all);
 * (2) if that is unreachable, the API answer is cached on disk - a successful
 * metadata is checked live before offering an installation; a 403/429
 * is not repeated before UPDATE_COOLDOWN_SEC. */
#define UPDATE_MANIFEST_HOST L"github.com"
#define UPDATE_MANIFEST_PATH L"/wxcvm/AdAway-Windows/releases/download/win11-latest/windows-manifest.json"
#define UPDATE_COOLDOWN_SEC    (30u * 60u)

struct update_cache {
    int   rc;
    DWORD status;
    DWORD checked_at;
    char  tag[128];
    char  url[1024];
    char  api_url[1024];
    char  sha256[128];
};

static void update_cache_path(char *out, size_t cap) {
    wchar_t exe[MAX_PATH] = L"";
    out[0] = 0;
    if (!GetModuleFileNameW(NULL, exe, MAX_PATH)) return;
    wchar_t *slash = wcsrchr(exe, L'\\');
    if (slash) *slash = 0;
    char dir[MAX_PATH * 3] = "";
    WideCharToMultiByte(CP_UTF8, 0, exe, -1, dir, sizeof(dir), NULL, NULL);
    snprintf(out, cap, "%s/resources/update_cache-official-v2-%d-%d-%s-%s.json", dir, update_include_preview(), update_portable_mode(), ADBLOCK_APP_VERSION, ADBLOCK_UPDATE_BUILD);
}

static bool update_cache_load(struct update_cache *c) {
    char path[MAX_PATH * 3];
    memset(c, 0, sizeof(*c));
    update_cache_path(path, sizeof(path));
    if (!path[0]) return false;
    FILE *f = fopen(path, "r");
    if (!f) return false;
    char buf[4096];
    size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    buf[n] = 0;
    fclose(f);
    char tmp[32] = "";
    if (json_string(buf, "\"rc\"", buf, tmp, sizeof(tmp))) c->rc = atoi(tmp);
    if (json_string(buf, "\"status\"", buf, tmp, sizeof(tmp))) c->status = (DWORD) atoi(tmp);
    if (json_string(buf, "\"checked_at\"", buf, tmp, sizeof(tmp))) c->checked_at = (DWORD) atoi(tmp);
    json_string(buf, "\"tag\"", buf, c->tag, sizeof(c->tag));
    json_string(buf, "\"url\"", buf, c->url, sizeof(c->url));
    json_string(buf, "\"api_url\"", buf, c->api_url, sizeof(c->api_url));
    json_string(buf, "\"sha256\"", buf, c->sha256, sizeof(c->sha256));
    return c->checked_at != 0;
}

static void update_cache_save(const struct update_cache *c) {
    char path[MAX_PATH * 3];
    update_cache_path(path, sizeof(path));
    if (!path[0]) return;
    FILE *f = fopen(path, "w");
    if (!f) return;
    fprintf(f, "{\n  \"rc\": \"%d\",\n  \"status\": \"%lu\",\n  \"checked_at\": \"%lu\",\n"
               "  \"tag\": \"%s\",\n  \"url\": \"%s\",\n  \"api_url\": \"%s\",\n"
               "  \"sha256\": \"%s\"\n}\n",
            c->rc, (unsigned long) c->status, (unsigned long) c->checked_at,
            c->tag, c->url, c->api_url, c->sha256);
    fclose(f);
}

/* One release as published: the installer is the normal package, the portable
   zip is both the fallback and the in-place update of a hand-extracted copy. */
/* Folder the running executable lives in. */
static int exe_dir(wchar_t *out, size_t cap) {
    wchar_t exe[MAX_PATH];
    if (cap == 0) return 0;
    out[0] = 0;
    DWORD length = GetModuleFileNameW(NULL, exe, MAX_PATH);
    if (!length || length >= MAX_PATH) return 0;
    wchar_t *slash = wcsrchr(exe, L'\\');
    if (!slash) return 0;
    *slash = 0;
    // A truncated directory must not accidentally match an installed path.
    if (wcslen(exe) >= cap) return 0;
    wcsncpy(out, exe, cap - 1);
    out[cap - 1] = 0;
    return out[0] != 0;
}

/* Compare complete install locations using the tested path helper. */
static int read_install_location(REGSAM view, wchar_t *out, size_t cap) {
    static const wchar_t *sub =
        L"Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\"
        L"{8F2A61D4-6C0B-4B3E-9E77-ADB10C1A5F27}_is1";
    HKEY key = NULL;
    DWORD type = 0, size = (DWORD) (cap * sizeof(wchar_t));
    LONG rc;
    out[0] = 0;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, sub, 0, KEY_QUERY_VALUE | view, &key) != ERROR_SUCCESS)
        return 0;
    rc = RegQueryValueExW(key, L"InstallLocation", NULL, &type, (LPBYTE) out, &size);
    RegCloseKey(key);
    if (rc != ERROR_SUCCESS || type != REG_SZ || size < sizeof(wchar_t)) {
        out[0] = 0;
        return 0;
    }
    out[cap - 1] = 0;
    return out[0] != 0;
}

/*
 * Did the Inno Setup installer create the copy we are running from?
 *
 * The installer records its destination in
 * HKCU\...\Uninstall\<AppId>_is1\InstallLocation. When the running exe lives
 * somewhere else the user is using the portable zip: letting the installer
 * "update" would install a SECOND copy under %LOCALAPPDATA%\Programs\ADBlock
 * and leave the folder the user actually runs completely untouched - the
 * classic "updated but still the old version" report.
 */
static int running_copy_is_installed(void) {
    wchar_t installed[MAX_PATH] = L"", here[MAX_PATH] = L"";
    if (!exe_dir(here, MAX_PATH)) return 0;   /* unknown identity is not proof of an installer copy */
    if (!read_install_location(0, installed, MAX_PATH) &&
        !read_install_location(KEY_WOW64_64KEY, installed, MAX_PATH) &&
        !read_install_location(KEY_WOW64_32KEY, installed, MAX_PATH)) {
        return 0;                              /* no install record: portable */
    }
    return update_install_path_equal(installed, here);
}

/*
 * Pick the package for THIS machine and hand back the plain download URL, the
 * published digest and (when the API answered) the /releases/assets/<id>
 * fallback URL.
 */
static void release_pick_choose(const struct release_pick *p, wchar_t *url, size_t url_cap,
                                char *sha, size_t sha_cap, wchar_t *api_url, size_t api_cap,
                                wchar_t *alt_url, size_t alt_url_cap,
                                char *alt_sha, size_t alt_sha_cap,
                                wchar_t *alt_api, size_t alt_api_cap) {
    /* Automatic mode prefers the installer; an explicit ZIP choice is honored
       before downloading anything. Both use the same release's digest. */
    int installed_copy = running_copy_is_installed();   /* 仅用于日志，不再决定选包 */
    int portable = update_portable_mode();
    win32_log_line("update: package preference=%s installed_copy=%d", portable ? "ZIP" : "automatic", installed_copy);
    int primary=update_primary_package(p->exe_url[0]!=0,p->zip_url[0]!=0,portable);
    const char *u = primary==1 ? p->exe_url : primary==2 ? p->zip_url : "";
    const char *s = primary==1 ? p->exe_sha : primary==2 ? p->zip_sha : "";
    const char *a = primary==1 ? p->exe_api_url : primary==2 ? p->zip_api_url : "";
    /* The other package of the same release, as a second chance when the first
       one cannot be fetched at all. */
    int alternate=update_alternate_package(p->exe_url[0]!=0,p->zip_url[0]!=0,portable);
    const char *au = alternate==2 ? p->zip_url : NULL;
    const char *as = alternate==2 ? p->zip_sha : NULL;
    const char *aa = alternate==2 ? p->zip_api_url : NULL;
    if (url && url_cap) url[0] = 0;
    if (api_url && api_cap) api_url[0] = 0;
    if (sha && sha_cap) sha[0] = 0;
    if (alt_url && alt_url_cap) alt_url[0] = 0;
    if (alt_api && alt_api_cap) alt_api[0] = 0;
    if (alt_sha && alt_sha_cap) alt_sha[0] = 0;
    if (u && u[0] && url && url_cap) utf8_to_wide(u, url, url_cap);
    if (a && a[0] && api_url && api_cap) utf8_to_wide(a, api_url, api_cap);
    if (s && s[0] && sha && sha_cap) snprintf(sha, sha_cap, "%s", s);
    if (au && au[0] && alt_url && alt_url_cap) utf8_to_wide(au, alt_url, alt_url_cap);
    if (aa && aa[0] && alt_api && alt_api_cap) utf8_to_wide(aa, alt_api, alt_api_cap);
    if (as && as[0] && alt_sha && alt_sha_cap) snprintf(alt_sha, alt_sha_cap, "%s", as);
}

/* Fixed-tag manifest: 1 newer, 0 up to date (no API needed), -1 unavailable. */
static int manifest_channel_check(struct release_pick *p, DWORD *status, int preview) {
    size_t len = 0;
    DWORD st = 0;
    /*
     * Cache-busted manifest URL. The fixed tag's asset is served through
     * GitHub's CDN, and a clobbered release asset keeps answering with the
     * previous copy for a few minutes - measured right after 1.42 was
     * published: the manifest still said 1.41 for about three minutes, so the
     * dashboard would have reported "up to date". A unique query string makes
     * every check a new URL for the CDN while staying a plain asset download
     * (no REST quota involved).
     */
    wchar_t path[600];
    swprintf(path, 600, L"%ls?t=%llu", preview
             ? L"/wxcvm/AdAway-Windows/releases/download/win11-preview/windows-manifest.json" : UPDATE_MANIFEST_PATH,
             (unsigned long long) GetTickCount64());
    memset(p, 0, sizeof(*p));
    /* Three attempts: one hiccup on the asset host must not push the check onto
       the rate-limited REST API. */
    char *json = http_get_retry(UPDATE_MANIFEST_HOST, path, &len, &st,
                                3, "manifest");
    if (status) *status = st;
    if (!json) {
        return -1;
    }
    int valid = update_feed_manifest(json, preview, NULL, p);
    free(json);
    if (!valid) return -1;
    struct release_pick current = {0};
    snprintf(current.ver, sizeof(current.ver), "%s", ADBLOCK_APP_VERSION);
    snprintf(current.build, sizeof(current.build), "%s", ADBLOCK_UPDATE_BUILD);
    return update_feed_cmp(p, &current) > 0;
}

static int manifest_check(struct release_pick *pick, DWORD *status) {
    int stable = manifest_channel_check(pick, status, 0);
    if (!update_include_preview()) return stable;
    struct release_pick preview;
    DWORD preview_status = 0;
    int beta = manifest_channel_check(&preview, &preview_status, 1);
    // A stable response must not suppress a preview query or hide its failure.
    if (beta < 0 || stable < 0) { if (status) *status = preview_status; return -1; }
    if (update_feed_cmp(&preview, pick) > 0) { *pick = preview; return beta; }
    return stable;
}

/* Official metadata: directly authenticated HTTPS, regardless of configured
   package mirror. Caller frees the complete bounded response. */
static char *http_get(const wchar_t *host, const wchar_t *path, size_t *out_len,
                      DWORD *out_status) {
#ifdef UPDATE_FEED_TEST_HTTP
    return update_fixture_get(host, path, out_len, out_status);
#else
    struct update_endpoint endpoint;
    struct update_route route;
    wchar_t url[UPDATE_HOST_CAP + UPDATE_PATH_CAP + 16];
    int url_n = swprintf(url, sizeof(url) / sizeof(url[0]), L"https://%ls%ls", host, path);
    if (out_status) *out_status = 0;
    if (out_len) *out_len = 0;
    if (url_n < 0 || (size_t)url_n >= sizeof(url) / sizeof(url[0]) ||
        !update_endpoint_parse(url, &endpoint) ||
        !update_official_endpoint(&endpoint) || !load_route(true, &route) ||
        !route_target_allowed(&route,&endpoint)) return NULL;
    unsigned long long start = GetTickCount64();
    const unsigned budget = 120000u;
    for (unsigned index = 0; index < route_count(&route); ++index) {
        HINTERNET session = NULL, connect = NULL, request = NULL;
        char *body = NULL;
        size_t total = 0, cap = 0;
        DWORD status = 0, declared = 0;
        DWORD declared_size = sizeof(declared);
        if (!update_remaining_ms(GetTickCount64(), start, budget)) break;
        session = open_route(&route, index);
        if (!session || !get_response(session, &route, &endpoint,
                    L"User-Agent: ADBlock-WebServer\r\nAccept: application/vnd.github+json\r\n",
                    start, budget, true, &connect, &request, &status)) goto done;
        if (out_status) *out_status = status;
        if (status != 200) goto done;
        WinHttpQueryHeaders(request, WINHTTP_QUERY_CONTENT_LENGTH | WINHTTP_QUERY_FLAG_NUMBER,
                            WINHTTP_HEADER_NAME_BY_INDEX, &declared, &declared_size,
                            WINHTTP_NO_HEADER_INDEX);
        int read_error = declared > UPDATE_MAX_BYTES;
        while (!read_error) {
            DWORD avail = 0, read = 0;
            if (!request_timeouts(request, start, budget) ||
                !WinHttpQueryDataAvailable(request, &avail)) { read_error = 1; break; }
            if (!avail) break;
            if (avail > UPDATE_MAX_BYTES - total) { read_error = 1; break; }
            if (total + avail + 1 > cap) {
                size_t want = (total + avail + 1) * 2;
                char *grown = (char *)realloc(body, want);
                if (!grown) { read_error = 1; break; }
                body = grown;
                cap = want;
            }
            if (!request_timeouts(request, start, budget) ||
                !WinHttpReadData(request, body + total, avail, &read) || !read || read > avail) {
                read_error = 1; break;
            }
            total += read;
        }
        if (read_error || (declared > 0 && total != declared) ||
            !update_remaining_ms(GetTickCount64(), start, budget)) {
            free(body);
            body = NULL;
        } else if (body) {
            body[total] = 0;
            if (out_len) *out_len = total;
        }
done:
        if (!body) log_http_failure(host, path, status);
        if (request) WinHttpCloseHandle(request);
        if (connect) WinHttpCloseHandle(connect);
        if (session) WinHttpCloseHandle(session);
        if (body) return body;
        /* A real official HTTP response is not an unknown route: do not
           retry over other automatic routes to circumvent a server status. */
        if (status) break;
    }
    return NULL;
#endif
}

/* One log line per request outcome. Both this and the failure line below are
   needed: "检查更新失败" used to leave nothing at all in webserver.log, so a
   failed check could not be explained afterwards. */
static void log_http_line(const char *what, const wchar_t *host, const wchar_t *path,
                          DWORD status, unsigned long long ms, int attempt) {
    char narrow[512];
    wchar_t wide[512];
    swprintf(wide, 512, L"https://%ls%ls", host, path);
    if (WideCharToMultiByte(CP_UTF8, 0, wide, -1, narrow, (int) sizeof(narrow),
                            NULL, NULL) <= 0) {
        narrow[0] = 0;
    }
    win32_log_line("update: %s %s -> HTTP %lu in %llu ms (attempt %d)",
                   what, narrow, (unsigned long) status, ms, attempt);
}

static void log_http_failure(const wchar_t *host, const wchar_t *path, DWORD status) {
    log_http_line("GET failed", host, path, status, 0ULL, 0);
    win32_log_line("update: last WinHTTP error %lu", (unsigned long) GetLastError());
}

/*
 * http_get with retries. The release asset host occasionally answers 503/429 or
 * drops the connection; the old code treated the very first failure as "no
 * manifest", fell through to the REST API and - because that one is limited to
 * 60 requests/hour per IP - reported a rate limit as the reason for an update
 * failure, with nothing in the log explaining it.
 */
static char *http_get_retry(const wchar_t *host, const wchar_t *path, size_t *out_len,
                            DWORD *out_status, int attempts, const char *what) {
    char *body = NULL;
    if (attempts < 1) attempts = 1;
    for (int attempt = 1; attempt <= attempts; attempt++) {
        DWORD st = 0;
        ULONGLONG started = GetTickCount64();
        body = http_get(host, path, out_len, &st);
        unsigned long long ms = (unsigned long long) (GetTickCount64() - started);
        if (body != NULL) {
            log_http_line(what, host, path, st, ms, attempt);
            if (out_status) *out_status = st;
            return body;
        }
        if (out_status) *out_status = st;
        if (attempt < attempts) Sleep(1000u * (unsigned) attempt);
    }
    return NULL;
}

/* Bytes already sitting in an interrupted download (0 when there is none). */
static unsigned long long partial_size(const wchar_t *path) {
    WIN32_FILE_ATTRIBUTE_DATA fad;
    if (!GetFileAttributesExW(path, GetFileExInfoStandard, &fad)) return 0;
    return ((unsigned long long) fad.nFileSizeHigh << 32) | (unsigned long long) fad.nFileSizeLow;
}

/* Tell the dashboard how far the download got (wParam = percent). */
static void post_progress(int percent) {
    if (s_update_hwnd != NULL) PostMessageW(s_update_hwnd, WM_APP_UPDATE_PROGRESS, (WPARAM) percent, 0);
}

/*
 * Download a (redirecting) release asset to a local file.
 *
 * This is the step that decides whether "update" works at all on a slow line.
 * Measured from the maintainer's network GitHub's asset CDN delivered ~16 KB/s,
 * i.e. four minutes for the 4 MB portable package; the old code opened a fresh
 * connection, always wrote from byte zero and gave up on the first stall. The
 * release package still supports Range resume, with a measured time budget and
 * percentage. A subscription is a fresh, independently bounded request and
 * never publishes a partial response. The caller verifies release SHA-256.
 */
#define UPDATE_DOWNLOAD_ATTEMPTS 5
/*
 * Completion budget. Each synchronous WinHTTP operation uses the remaining
 * time (bounded by its per-operation cap), and late results are rejected.
 * Name resolution, redirects and network stack delays may still finish late.
 * Measured on the affected machine: 5.3 MB in 34 s, so 8 minutes is generous.
 */
#define UPDATE_DOWNLOAD_BUDGET_MS 480000u
/*
 * Paths for the log. win32_log_line() is a *narrow* printf and MinGW does not
 * honour %ls there: the wide argument was printed byte-wise and stopped at the
 * first NUL, so every logged path came out as garbage like
 * "Cadblock-update-16084-359153296." - the real path was fine, only the log was
 * unreadable. Convert to UTF-8 and print with %s instead.
 */
static const char *narrow_path(const wchar_t *path) {
    static _Thread_local char buf[1400];
    buf[0] = 0;
    if (path != NULL)
        WideCharToMultiByte(CP_UTF8, 0, path, -1, buf, (int) sizeof(buf), NULL, NULL);
    return buf;
}

static int http_download_to_file_limit(const wchar_t *url, const wchar_t *file,
                                 const wchar_t *extra_headers, unsigned long long max_bytes,
                                 unsigned budget_ms, bool package) {
    struct update_endpoint origin, endpoint;
    struct update_route route;
    if (!file || !*file || !max_bytes || !budget_ms ||
        !update_endpoint_parse(url, &origin)) return 0;
    endpoint = origin;
    /* Only release bytes (which must pass the independent official SHA-256)
       can use a package mirror or resume an unverified partial file. */
    if (package && (!update_official_endpoint(&origin) ||
                    !package_endpoint(&origin, &endpoint))) return 0;
    if (!load_route(origin.secure, &route) || !route_target_allowed(&route,&endpoint)) return 0;
    unsigned long long have = package ? partial_size(file) : 0;
    if (have > max_bytes) return 0;
    unsigned long long started = GetTickCount64();
    unsigned index = 0, retries = 0, attempt = 0;
    while (index < route_count(&route) && retries < UPDATE_DOWNLOAD_ATTEMPTS) {
        if (!update_remaining_ms(GetTickCount64(), started, budget_ms)) {
            LOG_WARN("network: download budget exhausted (%llu bytes on disk)", have);
            break;
        }
        ++attempt;
        HINTERNET session = NULL, connect = NULL, request = NULL;
        FILE *out = NULL;
        DWORD status = 0, declared = 0, clen_size = sizeof(declared);
        int complete = 0;
        bool received = false;
        session = open_route(&route, index);
        if (!session) goto cleanup;
        wchar_t hdrs[512] = L"";
        if (have > 0 && swprintf(hdrs, 512, L"Range: bytes=%llu-\r\n", have) < 0) goto cleanup;
        if (extra_headers && *extra_headers) {
            if (wcslen(hdrs) + wcslen(extra_headers) >= 512) goto cleanup;
            wcscat(hdrs, extra_headers);
        }
        if (!get_response(session, &route, &endpoint, hdrs, started, budget_ms,
                          false, &connect, &request, &status)) goto cleanup;
        received = true;
        bool has_length = WinHttpQueryHeaders(request,
                                WINHTTP_QUERY_CONTENT_LENGTH | WINHTTP_QUERY_FLAG_NUMBER,
                                WINHTTP_HEADER_NAME_BY_INDEX, &declared, &clen_size,
                                WINHTTP_NO_HEADER_INDEX) != 0;
        LOG_INFO("network: download HTTP %lu, Content-Length %lu, resuming from %llu",
                 (unsigned long)status, (unsigned long)declared, have);
        if (status == 200) have = 0;
        /* 416 only returns existing bytes to the separately verified update
           installer; a subscription never trusts Range or a partial output. */
        if (package && status == 416 && have > 0) complete = 1;
        if ((status == 200 || (package && status == 206 && have > 0)) &&
            (!has_length || declared <= max_bytes - have)) {
            out = _wfopen(file, have > 0 ? L"ab" : L"wb");
            if (!out) {
                LOG_WARN("network: cannot open output for writing (Win32 %lu)",
                         (unsigned long)GetLastError());
                goto cleanup;
            }
            unsigned long long total = has_length ? have + declared : 0;
            int io_ok = 1;
            for (;;) {
                DWORD avail = 0, read = 0;
                char buffer[65536];
                if (!request_timeouts(request, started, budget_ms) ||
                    !WinHttpQueryDataAvailable(request, &avail)) { io_ok = 0; break; }
                if (!avail) break;
                if (avail > sizeof(buffer)) avail = (DWORD)sizeof(buffer);
                if (!request_timeouts(request, started, budget_ms) ||
                    !WinHttpReadData(request, buffer, avail, &read) || !read || read > avail ||
                    read > max_bytes - have || fwrite(buffer, 1, read, out) != read) {
                    io_ok = 0; break;
                }
                have += read;
                if (package && total > 0) post_progress(have >= total ? 100 : (int)(have * 100ULL / total));
            }
            complete = io_ok && (!has_length || have == total);
        }
cleanup:
        if (out && fclose(out) != 0) complete = 0;
        if (request) WinHttpCloseHandle(request);
        if (connect) WinHttpCloseHandle(connect);
        if (session) WinHttpCloseHandle(session);
        if (complete && update_remaining_ms(GetTickCount64(), started, budget_ms)) {
            if (package) post_progress(100);
            LOG_INFO("network: download complete (%llu bytes, attempt %u)", have, attempt);
            return 1;
        }
        have = package ? partial_size(file) : 0;
        /* If the request actually reached an HTTP origin, preserve its route
           when retrying a transient response/read failure. Before any reply,
           test the next unconfigured route instead of repeatedly contacting
           the same unavailable proxy. Explicit proxy routes can only retry
           themselves. */
        if (!received && !route.explicit_proxy) ++index;
        else ++retries;
        if (route.explicit_proxy && status >= 300 && status < 400) break;
        if (received && status >= 400 && status < 500 &&
            status != 408 && status != 429 && status != 416) break;
        unsigned left = update_remaining_ms(GetTickCount64(), started, budget_ms);
        if (left && index < route_count(&route) && retries < UPDATE_DOWNLOAD_ATTEMPTS) {
            unsigned delay = 1000u * (retries ? retries : 1u);
            Sleep(left < delay ? left : delay);
        }
    }
    if (package) post_progress(-1);
    return 0;
}

static int http_download_to_file(const wchar_t *url, const wchar_t *file, const wchar_t *extra_headers) {
    return http_download_to_file_limit(url, file, extra_headers, UPDATE_DOWNLOAD_MAX_BYTES, UPDATE_DOWNLOAD_BUDGET_MS, true);
}

/* API fallback uses complete objects and published package digests. */
static int find_latest_update(struct release_pick *pick, DWORD *http_status) {
    size_t len = 0; DWORD st = 0; int answered = 0;
    char *json = http_get(UPDATE_API_HOST, UPDATE_API_PATH, &len, &st);
    if (http_status) *http_status = st;
    if (!json) return -1;
    memset(pick, 0, sizeof(*pick));
    for (unsigned i = 0; i < 100; i++) {
        struct release_pick one;
        int rc = update_feed_release(json, i, update_include_preview(), &one);
        if (rc < 0) break;
        if (rc == 0) continue;
        if (rc == 2) {
            wchar_t path[512], release_tag[128];
            utf8_to_wide(one.tag, release_tag, 128);
            swprintf(path, 512, L"/wxcvm/AdAway-Windows/releases/download/%ls/windows-manifest.json", release_tag);
            char *manifest = http_get(UPDATE_MANIFEST_HOST, path, &len, &st);
            struct release_pick preview = {0};
            int valid = manifest && update_feed_manifest(manifest, 1, one.tag, &preview);
            free(manifest);
            if (!valid) continue;
            one = preview;
        }
        answered = 1;
        if (!pick->ver[0] || update_feed_cmp(&one, pick) > 0) *pick = one;
    }
    free(json);
    if (!answered) return -1;
    struct release_pick current = {0};
    snprintf(current.ver, sizeof(current.ver), "%s", ADBLOCK_APP_VERSION);
    snprintf(current.build, sizeof(current.build), "%s", ADBLOCK_UPDATE_BUILD);
    return update_feed_cmp(pick, &current) > 0;
}

/* Last failure reason, shown by the dashboard (see update_last_error()). */
static wchar_t s_check_error[192] = L"";

const wchar_t *update_last_error(void) { return s_check_error; }

/* Set by update_check_async(): a check the user asked for must not be answered
   from the "HTTP 403, do not ask again for 30 minutes" cooldown cache. */
static int s_force_check;
static int s_background_check;

/* HTTP status of the last manifest attempt (0 = the download itself failed);
   the dashboard message names both routes, which is what made "检查更新失败"
   impossible to explain before. */
static DWORD s_manifest_status;

static DWORD WINAPI check_thread(LPVOID param) {
    HWND hwnd = (HWND) param;
    struct release_pick pick;
    wchar_t tag[128] = L"", url[1024] = L"", api_url[1024] = L"";
    wchar_t alt_url[1024] = L"", alt_api[1024] = L"";
    char digest[128] = "";
    char alt_digest[128] = "";
    struct update_info *info = NULL;
    DWORD st = 0;
    int force = s_force_check;
    int background = s_background_check;
    s_force_check = 0;
    /* 1) fixed-tag manifest: no REST API, therefore no rate limit at all. */
    int rc = manifest_check(&pick, &st);
    s_manifest_status = st;
    if (rc > 0) {
        /* The manifest itself is the release: choose the package for this
           machine (installer copy vs. hand-extracted portable copy). */
        utf8_to_wide(pick.tag[0] ? pick.tag : pick.ver, tag, 128);
        release_pick_choose(&pick, url, 1024, digest, sizeof(digest), api_url, 1024,
                            alt_url, 1024, alt_digest, sizeof(alt_digest), alt_api, 1024);
    }
    if (rc < 0) {
        /* 2) API fallback, always mediated by the on-disk answer cache. */
        struct update_cache c;
        bool have = update_cache_load(&c);
        DWORD now = (DWORD) (GetTickCount64() / 1000ULL);
        /* An unreachable official authority cannot authorize a new automatic
           installation using an old on-disk offer. Cache only the rate-limit
           cooldown; positive offers require current authenticated metadata. */
        bool cooling = !force && have && c.rc < 0 && (c.status == 403 || c.status == 429) &&
                       (now - c.checked_at) < UPDATE_COOLDOWN_SEC;
        if (cooling) {
            st = c.status;
            rc = c.rc;
            utf8_to_wide(c.tag, tag, 128);
            utf8_to_wide(c.url, url, 1024);
            utf8_to_wide(c.api_url, api_url, 1024);
            snprintf(digest, sizeof(digest), "%s", c.sha256);
        } else {
            st = 0;
            rc = find_latest_update(&pick, &st);
            if (rc < 0 && st != 403 && st != 429) {
                /* retry only non-rate-limit failures: a 403 already consumed one
                   of the 60 requests/hour, a retry would waste another. */
                Sleep(1500);
                st = 0;
                rc = find_latest_update(&pick, &st);
            }
            if (rc > 0) {
                utf8_to_wide(pick.tag[0] ? pick.tag : pick.ver, tag, 128);
                release_pick_choose(&pick, url, 1024, digest, sizeof(digest), api_url, 1024,
                                    alt_url, 1024, alt_digest, sizeof(alt_digest), alt_api, 1024);
            }
            struct update_cache nc;
            char narrow[1024] = "";
            memset(&nc, 0, sizeof(nc));
            nc.rc = rc;
            nc.status = st;
            nc.checked_at = (DWORD) (GetTickCount64() / 1000ULL);
            /* Cache the decision, not the raw answer: it already says which
               package this copy of the program needs. */
            if (tag[0]) { WideCharToMultiByte(CP_UTF8, 0, tag, -1, narrow, sizeof(narrow), NULL, NULL); snprintf(nc.tag, sizeof(nc.tag), "%s", narrow); }
            if (url[0]) { WideCharToMultiByte(CP_UTF8, 0, url, -1, narrow, sizeof(narrow), NULL, NULL); snprintf(nc.url, sizeof(nc.url), "%s", narrow); }
            if (api_url[0]) { WideCharToMultiByte(CP_UTF8, 0, api_url, -1, narrow, sizeof(narrow), NULL, NULL); snprintf(nc.api_url, sizeof(nc.api_url), "%s", narrow); }
            if (digest[0]) snprintf(nc.sha256, sizeof(nc.sha256), "%s", digest);
            update_cache_save(&nc);
        }
    }
    if (rc > 0) {
        info = (struct update_info *) calloc(1, sizeof(*info));
        if (info) {
            wcsncpy(info->tag, tag, 127);
            wcsncpy(info->url, url, 1023);
            wcsncpy(info->api_url, api_url, 1023);
            utf8_to_wide(digest, info->sha256, 128);
            wcsncpy(info->alt_url, alt_url, 1023);
            wcsncpy(info->alt_api_url, alt_api, 1023);
            utf8_to_wide(alt_digest, info->alt_sha256, 128);
        } else {
            rc = -1;
            swprintf(s_check_error, 192, L"内存不足，未能准备更新信息；请稍后重试。");
        }
    } else if (rc < 0) {
        if (st == 403 || st == 429) {
            /* Rate limited: the manifest line is the one that must carry the
               check, so say which of the two failed and how. */
            if (s_manifest_status == 0)
                swprintf(s_check_error, 192,
                         L"更新清单下载失败（网络/代理），GitHub 接口也已限流（HTTP %lu）；"
                         L"稍后重试，或在 webserver.ini 里配置可访问官方清单的 proxy=",
                         (unsigned long) st);
            else
                swprintf(s_check_error, 192,
                         L"更新清单返回 HTTP %lu，GitHub 接口限流（HTTP %lu）；%lu 分钟后自动重试",
                         (unsigned long) s_manifest_status, (unsigned long) st,
                         (unsigned long) (UPDATE_COOLDOWN_SEC / 60));
        } else if (st > 0) {
            swprintf(s_check_error, 192, L"更新清单返回 HTTP %lu，GitHub 接口返回 HTTP %lu",
                     (unsigned long) s_manifest_status, (unsigned long) st);
        } else {
            swprintf(s_check_error, 192,
                     L"无法连接 GitHub（清单 HTTP %lu）：可在 webserver.ini 写 "
                     L"proxy=127.0.0.1:7890；镜像仅能加速已获官方摘要的更新包，详见 webserver.log",
                     (unsigned long) s_manifest_status);
        }
    } else {
        s_check_error[0] = 0;
    }
    /* The check is over; the GUI may now start a download (see apply_async). */
    InterlockedExchange(&s_update_state, UPDATE_STATE_IDLE);
    WPARAM result = rc > 0 ? 1 : (background ? 3 : (rc == 0 ? 0 : 2));
    if (!PostMessageW(hwnd, WM_APP_UPDATE_FOUND, result, (LPARAM) info)) free(info);
    return 0;
}

static void update_check_start(HWND hwnd, int background) {
#ifdef ADBLOCK_PREVIEW_BUILD
    MessageBoxW(hwnd, L"这是进度预览版。请从 GitHub 预览 Release 手动下载更新；不会使用正式版更新通道。", L"ADBlock Preview", MB_OK | MB_ICONINFORMATION);
    return;
#endif
    /*
     * One pipeline at a time: a second click while a check (or a download) is
     * running is ignored instead of starting a competing thread. HTTP route
     * settings are request-local.
     */
    if (InterlockedCompareExchange(&s_update_state, UPDATE_STATE_CHECKING,
                                   UPDATE_STATE_IDLE) != UPDATE_STATE_IDLE) {
        win32_log_line("update: %s is already running (state=%d) - click ignored",
                       update_state() == UPDATE_STATE_CHECKING ? "a check"
                       : (update_state() == UPDATE_STATE_DOWNLOADING ? "a download"
                       : (update_state() == UPDATE_STATE_VERIFYING ? "a verification"
                                                                   : "an installation")),
                       update_state());
        return;
    }
    /*
     * This is always a user action (the menu item and the toolbar button both
     * call it). Reset the route decision so the proxy is probed again, and let
     * the thread ignore the "HTTP 403, wait 30 minutes" cooldown: a click that
     * silently answers from a cached failure is indistinguishable from "the
     * update check is broken".
     */
    s_force_check = !background;
    s_background_check = background;
    /*
     * A failed CreateThread used to leave the state at CHECKING for the rest of
     * the process lifetime - every later click was then answered with "already
     * running", so 检查更新 looked permanently broken until the app restarted.
     * Give the state back and say what happened.
     */
    HANDLE th = CreateThread(NULL, 0, check_thread, (LPVOID) hwnd, 0, NULL);
    if (th == NULL) {
        win32_log_line("update: could not start the check thread (Win32 error %lu)",
                       (unsigned long) GetLastError());
        s_force_check = 0;
        InterlockedExchange(&s_update_state, UPDATE_STATE_IDLE);
        if (!background) MessageBoxW(hwnd, L"无法启动更新检查（系统暂时无法创建线程）。请稍后重试。",
                                    L"更新", MB_OK | MB_ICONWARNING);
        return;
    }
    CloseHandle(th);
}

void update_check_async(HWND hwnd) { update_check_start(hwnd, 0); }
void update_check_background_async(HWND hwnd) {
    if (update_automatic()) update_check_start(hwnd, 1);
}

void update_info_free(struct update_info *info) {
    free(info);
}

/* ── applying an update ───────────────────────────────────────── */

static int run_and_wait(const wchar_t *cmdline) {
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    wchar_t mutable_cmd[4096];
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    wcsncpy(mutable_cmd, cmdline, 4095);
    mutable_cmd[4095] = 0;
    if (!CreateProcessW(NULL, mutable_cmd, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi))
        return -1;
    WaitForSingleObject(pi.hProcess, 180000);
    DWORD code = (DWORD) -1;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return (int) code;
}

/* Embedded PowerShell helper is UTF-8, matching the executable under review. */
static int write_utf8_file(const wchar_t *path, const wchar_t *text) {
    int need = WideCharToMultiByte(CP_UTF8, 0, text, -1, NULL, 0, NULL, NULL);
    if (need <= 0) return 0;
    char *bytes = (char *) malloc((size_t) need);
    if (!bytes) return 0;
    WideCharToMultiByte(CP_UTF8, 0, text, -1, bytes, need, NULL, NULL);
    FILE *fp = _wfopen(path, L"wb");
    int ok = 0;
    if (fp) {
        ok = fwrite(bytes, 1, (size_t) need - 1, fp) == (size_t) need - 1;
        fclose(fp);
    }
    free(bytes);
    return ok;
}

/* SHA-256 of a file, lowercase hex (Bcrypt). Returns 0 on failure. */
static int file_sha256_hex(const wchar_t *path, char *out, size_t cap) {
    BCRYPT_ALG_HANDLE alg = NULL;
    BCRYPT_HASH_HANDLE hash = NULL;
    unsigned char *obj = NULL, *buf = NULL, digest[32];
    DWORD obj_len = 0, got = 0, hash_len = 0;
    int ok = 0;
    FILE *fp = _wfopen(path, L"rb");
    if (!fp) return 0;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, NULL, 0) != 0) goto done;
    if (BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH, (PUCHAR) &obj_len, sizeof(obj_len), &got, 0) != 0) goto done;
    obj = (unsigned char *) malloc(obj_len);
    buf = (unsigned char *) malloc(64 * 1024);
    if (!obj || !buf) goto done;
    if (BCryptCreateHash(alg, &hash, obj, obj_len, NULL, 0, 0) != 0) goto done;
    for (;;) {
        size_t n = fread(buf, 1, 64 * 1024, fp);
        if (n == 0) break;
        if (BCryptHashData(hash, buf, (ULONG) n, 0) != 0) goto done;
    }
    if (BCryptFinishHash(hash, digest, sizeof(digest), 0) != 0) goto done;
    if (BCryptGetProperty(alg, BCRYPT_HASH_LENGTH, (PUCHAR) &hash_len, sizeof(hash_len), &got, 0) != 0) goto done;
    if (hash_len != 32 || cap < 65) goto done;
    for (int i = 0; i < 32; i++) snprintf(out + i * 2, cap - i * 2, "%02x", digest[i]);
    ok = 1;
done:
    if (hash) BCryptDestroyHash(hash);
    if (alg) BCryptCloseAlgorithmProvider(alg, 0);
    free(obj);
    free(buf);
    fclose(fp);
    return ok;
}

/* Expected digest is "sha256:<hex>"; an empty expectation means "not published". */
static int digest_matches(const wchar_t *path, const wchar_t *expected) {
    /* An absent digest is NOT a pass: the caller decides (it then requires a
       valid Authenticode signature). Audit phase 2, item B. */
    if (!expected || !expected[0]) return 0;
    char want[128] = "", got[128] = "";
    {
        char narrow[128] = "";
        WideCharToMultiByte(CP_UTF8, 0, expected, -1, narrow, sizeof(narrow), NULL, NULL);
        snprintf(want, sizeof(want), "%s", narrow);
    }
    const char *hex = strchr(want, ':');
    hex = hex ? hex + 1 : want;
    if (!file_sha256_hex(path, got, sizeof(got))) return 0;
    return _stricmp(got, hex) == 0;
}

/* Authenticode check (best effort: unsigned packages are reported, not fatal,
   because the SHA-256 digest is verified separately). */
static int file_signature_trusted(const wchar_t *path) {
    WINTRUST_FILE_INFO file_info;
    WINTRUST_DATA data;
    GUID policy = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    memset(&file_info, 0, sizeof(file_info));
    file_info.cbStruct = sizeof(file_info);
    file_info.pcwszFilePath = path;
    memset(&data, 0, sizeof(data));
    data.cbStruct = sizeof(data);
    data.dwUIChoice = WTD_UI_NONE;
    data.fdwRevocationChecks = WTD_REVOKE_NONE;
    data.dwUnionChoice = WTD_CHOICE_FILE;
    data.pFile = &file_info;
    data.dwStateAction = WTD_STATEACTION_VERIFY;
    LONG rc = WinVerifyTrust(NULL, &policy, &data);
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(NULL, &policy, &data);
    return rc == ERROR_SUCCESS;
}

/* Is this downloaded package the installer? */
static int file_is_exe(const wchar_t *path) {
    size_t n = wcslen(path);
    if (n < 4) return 0;
    return _wcsicmp(path + n - 4, L".exe") == 0;
}

/* A downloaded portable update must really be a zip (PK\x03\x04) - never an APK. */
static int file_is_zip(const wchar_t *path) {
    FILE *fp = _wfopen(path, L"rb");
    if (!fp) return 0;
    unsigned char magic[4] = {0, 0, 0, 0};
    size_t got = fread(magic, 1, 4, fp);
    fclose(fp);
    return got == 4 && magic[0] == 'P' && magic[1] == 'K';
}

/* ── archive validation (audit A4) ─────────────────────────────────
 * An update archive is untrusted data: before extracting anything, every
 * entry name is checked so that no member can escape the staging directory
 * (absolute path, drive letter, UNC path, "..", alternate data stream) and
 * the number of entries is bounded. */
#define TAR_ENTRY_LIMIT 4000

static int tar_entry_is_safe(const char *line) {
    const char *p = line;
    if (!*p) return 1;                                  /* blank line */
    if (*p == '/' || *p == '\\') return 0;               /* absolute path */
    if (p[0] == '.' && p[1] == '.') return 0;            /* leading ".." */
    while (*p) {
        if (*p == ':') return 0;                        /* C: or file:stream */
        if (p[0] == '.' && p[1] == '.' && (p[2] == '/' || p[2] == '\\')) return 0;
        if (p[0] == '\\' && p[1] == '\\') return 0;       /* UNC inside the name */
        p++;
    }
    return 1;
}

/* 1 = listing is safe, 0 = hostile archive, -1 = could not list at all. */
static int tar_listing_is_safe(const wchar_t *zip, const wchar_t *listfile) {
    wchar_t cmd[4096];
    swprintf(cmd, 4096, L"cmd.exe /c tar.exe -tf \"%ls\" > \"%ls\"", zip, listfile);
    if (run_and_wait(cmd) != 0) return -1;
    FILE *fp = _wfopen(listfile, L"rb");
    if (!fp) return -1;
    static char line[8192];
    int count = 0, ok = 1;
    while (fgets(line, (int) sizeof(line), fp)) {
        size_t n = strlen(line);
        int complete = n > 0 && line[n - 1] == '\n';
        while (n && (line[n - 1] == '\n' || line[n - 1] == '\r')) line[--n] = 0;
        if (n == (size_t) sizeof(line) - 1 && !complete) { ok = 0; break; }  /* absurdly long name */
        if (line[0] == 0) continue;
        if (++count > TAR_ENTRY_LIMIT || !tar_entry_is_safe(line)) { ok = 0; break; }
    }
    fclose(fp);
    return ok && count > 0 ? 1 : 0;
}

/* Does this directory contain webserver.exe? */
static int dir_has_exe(const wchar_t *dir) {
    wchar_t probe[MAX_PATH];
    swprintf(probe, MAX_PATH, L"%ls\\webserver.exe", dir);
    return GetFileAttributesW(probe) != INVALID_FILE_ATTRIBUTES;
}

/* Find the directory holding webserver.exe inside the extracted zip. */
static int find_extracted_dir(const wchar_t *root, wchar_t *out, size_t cap) {
    /*
     * Never leave `out` untouched: the caller logs out[0] after a failed search
     * ("webserver.exe found/missing"), and reading it uninitialized is exactly
     * the "branch condition evaluates to a garbage value" that SonarCloud
     * c:S836 reported. cap == 0 must be handled first, out[cap - 1] would
     * underflow.
     */
    if (out == NULL || cap == 0) return 0;
    out[0] = 0;
    if (dir_has_exe(root)) {
        wcsncpy(out, root, cap - 1);
        out[cap - 1] = 0;
        return 1;
    }
    wchar_t pattern[MAX_PATH];
    swprintf(pattern, MAX_PATH, L"%ls\\*", root);
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(pattern, &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    int found = 0;
    do {
        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) && fd.cFileName[0] != L'.') {
            wchar_t sub[MAX_PATH];
            swprintf(sub, MAX_PATH, L"%ls\\%ls", root, fd.cFileName);
            if (dir_has_exe(sub)) {
                wcsncpy(out, sub, cap - 1);
                out[cap - 1] = 0;
                found = 1;
                break;
            }
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return found;
}

/*
 * Where the last interrupted download went. update_temp_file() deliberately
 * adds a per-attempt random part to the name (so another process of the same
 * user cannot pre-create it), which means the partial file from a previous
 * click can only be resumed if we remember its path - otherwise "keep the
 * partial" would just accumulate junk and every attempt would start at zero.
 */
static wchar_t s_resume_path[MAX_PATH];
static wchar_t s_resume_url[1024];

/* Unique temp file for one candidate package; the extension must follow the
   URL because it decides later whether the result is run as an installer or
   unpacked as a portable package. */
static void update_temp_file(const wchar_t *temp, DWORD pid, DWORD stamp,
                             const wchar_t *url, wchar_t *out, size_t cap) {
    size_t ulen = wcslen(url);
    const wchar_t *ext = (ulen > 4 && _wcsicmp(url + ulen - 4, L".exe") == 0) ? L".exe" : L".zip";
    swprintf(out, cap, L"%lsadblock-update-%lu-%lu%ls", temp,
             (unsigned long) pid, (unsigned long) stamp, ext);
}

/* Public entry point so the dashboard's subscription updater reuses exactly
   this HTTP client (proxy detection, resume, retries) instead of growing a
   second, differently-behaving one. */
int adblock_http_download(const wchar_t *url, const wchar_t *file) {
    if (url == NULL || file == NULL || url[0] == 0 || file[0] == 0) return 0;
    return adblock_http_download_bounded(url, file, UPDATE_DOWNLOAD_MAX_BYTES,
                                         UPDATE_DOWNLOAD_BUDGET_MS);
}

int adblock_http_download_bounded(const wchar_t *url, const wchar_t *file, unsigned long long max_bytes, unsigned budget_ms) {
    if (!url || !file || !url[0] || !file[0]) return 0;
    return http_download_to_file_limit(url, file, NULL, max_bytes, budget_ms, false);
}

static DWORD WINAPI apply_thread(LPVOID param) {
    struct update_info *info = (struct update_info *) param;
    wchar_t temp[MAX_PATH], zip[MAX_PATH], list[MAX_PATH], dir[MAX_PATH], src[MAX_PATH];
    wchar_t appdir[MAX_PATH], exe[MAX_PATH], cmd[4096], bat[MAX_PATH];
    src[0] = 0;   /* read by the failure log even when no search matched */
    DWORD pid = GetCurrentProcessId();
    DWORD stamp = GetTickCount();

    GetTempPathW(MAX_PATH, temp);
    /*
     * Prefer a folder we know is writable: a policy or an antivirus rule that
     * forbids writing executables to %TEMP% makes the download fail with
     * "0 bytes on disk" and also blocks the portable fallback (measured on a
     * user machine: %TEMP% writable for a signed shell, but the unsigned
     * webserver.exe could not even open the file there; the install directory's
     * own resources\ folder was writable, so use it).
     */
    {
        wchar_t mod[MAX_PATH], upd[MAX_PATH];
        if (GetModuleFileNameW(NULL, mod, MAX_PATH)) {
            wchar_t *slash = wcsrchr(mod, L'\\');
            if (slash != NULL) {
                *slash = 0;
                swprintf(upd, MAX_PATH, L"%ls\\resources\\update", mod);
                if (CreateDirectoryW(upd, NULL) ||
                    GetLastError() == ERROR_ALREADY_EXISTS) {
                    swprintf(temp, MAX_PATH, L"%ls\\", upd);
                    win32_log_line("update: package folder is %s", narrow_path(temp));
                }
            }
        }
    }
    /*
     * Keep the REAL extension of the downloaded asset: the feed ships either
     * the Inno Setup installer (.exe) or the portable zip. Naming everything
     * "adblock-update.zip" made file_is_exe() always false, so an installer
     * download then failed the PK check and reported "download failed" even
     * though the network was fine. The name also has to be unpredictable: a
     * fixed %TEMP% target could be pre-created by another process of the same
     * user (audit P0-1).
     */
    /*
     * Continue the download of the SAME package when an earlier click left a
     * partial behind: update_temp_file() produces a fresh unpredictable name
     * every time, so without this the remaining bytes of a broken attempt could
     * never be reused.
     */
    if (s_resume_url[0] != 0 && _wcsicmp(s_resume_url, info->url) == 0 &&
        partial_size(s_resume_path) > 0) {
        wcsncpy(zip, s_resume_path, MAX_PATH - 1);
        zip[MAX_PATH - 1] = 0;
        win32_log_line("update: resuming the earlier download (%llu bytes already on disk)",
                       (unsigned long long) partial_size(zip));
    } else {
        update_temp_file(temp, pid, stamp, info->url, zip, MAX_PATH);
        wcsncpy(s_resume_path, zip, MAX_PATH - 1);
        s_resume_path[MAX_PATH - 1] = 0;
        wcsncpy(s_resume_url, info->url, (sizeof(s_resume_url) / sizeof(wchar_t)) - 1);
        s_resume_url[(sizeof(s_resume_url) / sizeof(wchar_t)) - 1] = 0;
    }
    /*
     * Chance 1: the package this machine normally wants (installer for an
     * installed copy, portable zip for a hand-extracted one), first via the
     * plain release URL and then via the API asset endpoint
     * (/releases/assets/<id> with Accept: application/octet-stream) - the
     * download host (*.githubusercontent.com) is unreachable on some networks
     * while api.github.com answers fine.
     * Chance 2: the release's OTHER package. The installer is ~5.3 MB and the
     * portable zip ~4.1 MB; on a slow line that difference decides whether the
     * download finishes inside the timeout.
     */
    const wchar_t *sha_used = info->sha256;
    int got = 0;
    if (http_download_to_file(info->url, zip, NULL) ||
        (info->api_url[0] &&
         http_download_to_file(info->api_url, zip, L"Accept: application/octet-stream\r\n"))) {
        got = 1;
    } else if (info->alt_url[0]) {
        wchar_t alt[MAX_PATH];
        DeleteFileW(zip);
        update_temp_file(temp, pid, stamp, info->alt_url, alt, MAX_PATH);
        if (http_download_to_file(info->alt_url, alt, NULL) ||
            (info->alt_api_url[0] &&
             http_download_to_file(info->alt_api_url, alt, L"Accept: application/octet-stream\r\n"))) {
            wcscpy(zip, alt);
            sha_used = info->alt_sha256;
            got = 1;
        } else {
            DeleteFileW(alt);
        }
    }
    if (!got) {
        if (MessageBoxW(NULL,
                        L"下载更新失败：在时间预算内未能取回完整更新包。\n\n"
                        L"已经下载的部分会保留，下次点“检查更新”会从中断处继续，不会从头开始。\n"
                        L"提示：这条线路到 GitHub 资源节点可能只有十几 KB/s，4 MB 的包需要几分钟；\n"
                        L"如果一直失败，请检查代理设置，或改用浏览器手动下载。\n\n"
                        L"是否用浏览器打开下载页，手动下载安装？",
                        L"更新", MB_YESNO | MB_ICONWARNING) == IDYES) {
            ShellExecuteW(NULL, L"open", L"https://github.com/wxcvm/AdAway-Windows/releases",
                          NULL, NULL, SW_SHOWNORMAL);
        }
        /*
         * Keep what did arrive. http_download_to_file() resumes from
         * partial_size(), so the next click - or the next start of the app -
         * carries on where this attempt stopped instead of restarting a
         * multi-MB download from zero on a slow line. Only a package that fails
         * verification is deleted (see below); the old code threw the partial
         * away here, which made "断点续传" true within one run but a lie
         * between two of them.
         */
        win32_log_line("update: download incomplete, %llu bytes kept for the next attempt",
                       (unsigned long long) partial_size(zip));
        InterlockedExchange(&s_update_state, UPDATE_STATE_IDLE);   /* failure: the updater must stay usable */
        free(info);
        return 0;
    }
    /* The package is complete, so there is nothing left to resume for this URL
       (a later verification failure deletes the file anyway). */
    s_resume_url[0] = 0;
    /* Download finished: the package is verified before anything is replaced
       (audit items 49/50 - the dashboard shows "校验中…" for this step). */
    InterlockedExchange(&s_update_state, UPDATE_STATE_VERIFYING);
    /*
     * SECURITY: never execute a downloaded file blindly. The API publishes a
     * per-asset "sha256:<hex>" digest and we refuse anything that does not
     * match it (an empty digest - only old releases - falls back to the
     * PK / PE sanity check below).
     */
    /*
     * SECURITY (audit A2/A3): a package is accepted only when the published
     * SHA-256 digest matches, or - if the release publishes no digest - when
     * its Authenticode signature verifies. "No digest" never means "verified",
     * and the signature check is really executed here (it used to be dead
     * code).
     */
    if (sha_used[0] != 0) {
        if (!digest_matches(zip, sha_used)) {
            DeleteFileW(zip);
            MessageBoxW(NULL, L"更新包校验失败（SHA-256 与发布信息不一致），已删除，未执行。",
                        L"更新", MB_OK | MB_ICONERROR);
        InterlockedExchange(&s_update_state, UPDATE_STATE_IDLE);   /* failure: the updater must stay usable */
            free(info);
            return 0;
        }
    } else {
        /*
         * Audit item 48: without a published digest the old code accepted *any*
         * Authenticode-signed binary as "trusted", which is far weaker than it
         * sounds (any validly signed executable passes). The feed always
         * publishes a SHA-256, so "no digest" now means "do not install
         * automatically" - the user is pointed at the Releases page instead.
         * The signature is still checked and logged when present.
         */
        if (!file_signature_trusted(zip))
            win32_log_line("update: package has no valid Authenticode signature "
                           "(it will not be installed without a digest anyway)");
        DeleteFileW(zip);
        MessageBoxW(NULL, L"发布信息里没有 SHA-256 摘要，已拒绝自动更新。\n\n"
                          L"请在 Releases 页手动下载安装包，并自行核对发布说明里的摘要。",
                    L"更新", MB_OK | MB_ICONERROR);
        InterlockedExchange(&s_update_state, UPDATE_STATE_IDLE);   /* failure: the updater must stay usable */
        free(info);
        return 0;
    }
    /*
     * The preferred package is the Inno Setup installer: it stops the running
     * server (taskkill in its [Code] section), replaces the files, recreates
     * the shortcuts and restarts the server - no batch script needed.
     */
    if (file_is_exe(zip)) {
        int mode = update_mode_pref();
        GetModuleFileNameW(NULL, exe, MAX_PATH);
        wcsncpy(appdir, exe, MAX_PATH - 1);
        appdir[MAX_PATH - 1] = 0;
        {
            wchar_t *slash = wcsrchr(appdir, L'\\');
            if (slash) *slash = 0;
        }
        /*
         * update_mode=portable: never start the installer (the escape hatch for
         * machines where policy or antivirus blocks executables from %TEMP%).
         */
        if (mode == UPDATE_MODE_PORTABLE) {
            win32_log_line("update: update_mode=portable - skipping the installer");
            goto portable_fallback;
        }
        /*
         * Start the installer from the install directory instead of %TEMP%
         * (application-control policies commonly forbid executing from %TEMP%),
         * and drop the Mark-of-the-Web stream so SmartScreen does not step in:
         * the package is already SHA-256 verified at this point.
         */
        wchar_t staged[MAX_PATH], params[640], ilog[MAX_PATH];
        swprintf(staged, MAX_PATH, L"%ls\\adblock-update-%lu-%lu.exe", appdir,
                 (unsigned long) pid, (unsigned long) stamp);
        wchar_t zone[MAX_PATH + 32];
        swprintf(zone, MAX_PATH + 32, L"%ls:Zone.Identifier", staged);
        DeleteFileW(zone);
        if (!CopyFileW(zip, staged, FALSE)) wcscpy(staged, zip);
        swprintf(ilog, MAX_PATH, L"%ls\\adblock-install-%lu.log", appdir,
                 (unsigned long) pid);
        swprintf(params, 640,
                 L"/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /LOG=\"%ls\" /PID=%lu",
                 ilog, (unsigned long) pid);
        HINSTANCE started = ShellExecuteW(NULL, L"open", staged, params, NULL, SW_SHOWNORMAL);
        if ((INT_PTR) started <= 32) {
            wchar_t detail[600], diag[700];
            DWORD last = GetLastError();
            swprintf(detail, 600, L"安装程序没能启动（ShellExecute 返回 %d）。", (int) (INT_PTR) started);
            swprintf(diag, 700,
                     L"模式：%ls\n包路径：%ls\n包仍存在：%ls\n包签名有效：%ls\n"
                     L"Win32 错误码：%lu\n安装目录：%ls\n更新日志：%ls\\resources\\webserver.log",
                     mode == UPDATE_MODE_INSTALLER ? L"installer（不降级）" : L"auto",
                     staged,
                     GetFileAttributesW(staged) != INVALID_FILE_ATTRIBUTES ? L"是" : L"否（可能被杀软隔离）",
                     file_signature_trusted(staged) ? L"是" : L"否（未签名或自签名）",
                     (unsigned long) last, appdir, appdir);
            if (mode == UPDATE_MODE_INSTALLER) {
                update_fail_report(L"启动安装器", detail, diag);
                InterlockedExchange(&s_update_state, UPDATE_STATE_IDLE);
                free(info);
                return 0;
            }
            win32_log_line("update: installer could not be started (code=%d) - "
                           "falling back to the portable package", (int) (INT_PTR) started);
            InterlockedExchange(&s_update_state, UPDATE_STATE_DOWNLOADING);
            goto portable_fallback;
        }
        win32_log_line("update: installer started (ShellExecute ok)");
        win32_log_line("update: installer log: %ls", ilog);
        free(info);
        if (s_update_hwnd) PostMessageW(s_update_hwnd, WM_APP_EXIT, 0, 0);   /* WM_CLOSE only hides the window: a helper batch waiting for the PID would wait forever */
        return 0;
    }

portable_fallback:
    /*
     * Portable in-place update. Reached either because update_mode says so, or
     * because the installer could not be started (policy / antivirus / no
     * execution from %TEMP%). Downloads the zip from the manifest, verifies its
     * SHA-256 exactly like the installer, and then uses the 1.38 machinery:
     * rename the old directory aside, put the new build in place, copy the
     * user's data back, start it, roll back if it does not survive.
     */
    if (!file_is_zip(zip)) {
        wchar_t altfile[MAX_PATH];
        if (info->alt_url[0] == 0) {
            update_fail_report(L"下载便携包",
                               L"发布信息里没有便携包（zip）地址，无法降级更新。",
                               L"请到 Releases 页面手动下载 zip 覆盖安装。");
            InterlockedExchange(&s_update_state, UPDATE_STATE_IDLE);
            free(info);
            return 0;
        }
        update_temp_file(temp, pid, stamp + 1, info->alt_url, altfile, MAX_PATH);
        win32_log_line("update: portable fallback - downloading %s", narrow_path(info->alt_url));
        if (!(http_download_to_file(info->alt_url, altfile, NULL) ||
              (info->alt_api_url[0] &&
               http_download_to_file(info->alt_api_url, altfile,
                                     L"Accept: application/octet-stream\r\n")))) {
            update_fail_report(L"下载便携包", L"便携包在时间预算内未能下载完成。",
                               L"可到 Releases 页面手动下载 zip 覆盖安装。");
            DeleteFileW(altfile);
            InterlockedExchange(&s_update_state, UPDATE_STATE_IDLE);
            free(info);
            return 0;
        }
        if (info->alt_sha256[0] == 0 || !digest_matches(altfile, info->alt_sha256)) {
            wchar_t diag[300];
            swprintf(diag, 300, L"期望摘要：%ls\n文件：%ls", info->alt_sha256, altfile);
            update_fail_report(L"校验便携包", L"SHA-256 与发布信息不一致，已删除。", diag);
            DeleteFileW(altfile);
            InterlockedExchange(&s_update_state, UPDATE_STATE_IDLE);
            free(info);
            return 0;
        }
        DeleteFileW(zip);
        wcscpy(zip, altfile);
        win32_log_line("update: portable fallback verified - applying in place");
    }
    if (!file_is_zip(zip)) {
        DeleteFileW(zip);
        MessageBoxW(NULL, L"下载更新失败，请检查网络后重试（也可手动下载 zip 覆盖）。",
                    L"更新", MB_OK | MB_ICONWARNING);
        InterlockedExchange(&s_update_state, UPDATE_STATE_IDLE);   /* failure: the updater must stay usable */
        free(info);
        return 0;
    }
    /* Audit A4: validate the archive listing before extracting a single byte. */
    /* Digest/header verified; validate the archive before reserving its stage. */
    InterlockedExchange(&s_update_state, UPDATE_STATE_INSTALLING);
    /* Listing does not need an extraction directory. Keep it with the download
     * until the archive is accepted, so rejected/cancelled work has no stage. */
    swprintf(list, MAX_PATH, L"%lsadblock-update-%lu-%lu.list", temp,
             (unsigned long)pid, (unsigned long)stamp);
    int listing = tar_listing_is_safe(zip, list);
    DeleteFileW(list);
    if (listing < 0) {
        MessageBoxW(NULL, L"无法校验更新包内容（本机缺少 tar.exe，需要 Windows 10 1803 或更高版本）。\n\n请到 Releases 页面手动下载安装包。",
                    L"更新", MB_OK | MB_ICONWARNING);
        InterlockedExchange(&s_update_state, UPDATE_STATE_IDLE);   /* failure: the updater must stay usable */
        free(info);
        return 0;
    }
    if (listing == 0) {
        DeleteFileW(zip);
        MessageBoxW(NULL, L"更新包校验失败：压缩包内含越权路径（绝对路径或 ..），已拒绝执行。",
                    L"更新", MB_OK | MB_ICONERROR);
        InterlockedExchange(&s_update_state, UPDATE_STATE_IDLE);   /* failure: the updater must stay usable */
        free(info);
        return 0;
    }
    /* Reserve an exclusive stage only for a validated portable archive.
     * EXE/download/verification/listing failures must never create this tree.
     * Prefer a sibling on the install volume, outside the directory that the
     * helper will rename. If unavailable, retain its system-temp copy fallback.
     * Existing candidates are not ours: never reuse or remove them. */
    wchar_t stage_parent[MAX_PATH] = {0};
    bool stage_created = false;
    {
        wchar_t mod[MAX_PATH], appdir_now[MAX_PATH];
        appdir_now[0] = 0;
        if (GetModuleFileNameW(NULL, mod, MAX_PATH)) {
            wchar_t *slash = wcsrchr(mod, L'\\');
            if (slash != NULL) {
                *slash = 0;
                wcsncpy(appdir_now, mod, MAX_PATH - 1);
                appdir_now[MAX_PATH - 1] = 0;
            }
        }
        if (appdir_now[0] != 0 &&
            _wcsnicmp(temp, appdir_now, wcslen(appdir_now)) == 0) {
            wchar_t parent[MAX_PATH], probe[MAX_PATH];
            parent[0] = 0;
            wcsncpy(parent, appdir_now, MAX_PATH - 1);
            parent[MAX_PATH - 1] = 0;
            wchar_t *slash = wcsrchr(parent, L'\\');
            if (slash != NULL && slash != parent) {
                *(slash + 1) = 0;      /* "D:\ADBlock" -> "D:\" (keep the root) */
            } else {
                parent[0] = 0;
            }
            if (parent[0] != 0) {
                swprintf(probe, MAX_PATH, L"%lsadblock-update-%lu-%lu", parent,
                         (unsigned long) pid, (unsigned long) stamp);
                /* Reserve the actual fresh stage, not a leaked writability probe. */
                if (CreateDirectoryW(probe, NULL)) {
                    stage_created = true;
                    wcsncpy(stage_parent, parent, MAX_PATH - 1);
                    stage_parent[MAX_PATH - 1] = 0;
                    win32_log_line("update: staging beside the install directory (%s)",
                                   narrow_path(stage_parent));
                    goto stage_parent_ready;
                }
            }
            GetTempPathW(MAX_PATH, stage_parent);
            win32_log_line("update: sibling stage unavailable; using system temp (%s)",
                           narrow_path(stage_parent));
        } else {
            wcsncpy(stage_parent, temp, MAX_PATH - 1);
            stage_parent[MAX_PATH - 1] = 0;
        }
    }
stage_parent_ready:
    swprintf(dir, MAX_PATH, L"%lsadblock-update-%lu-%lu", stage_parent, (unsigned long) pid, (unsigned long) stamp);
    swprintf(bat, MAX_PATH, L"%lsadblock-update-%lu-%lu.ps1", stage_parent, (unsigned long) pid, (unsigned long) stamp);

    if (!stage_parent[0] || (!stage_created && !CreateDirectoryW(dir, NULL))) {
        update_fail_report(L"创建便携更新暂存目录",
                           L"无法创建新的独立暂存目录；已有目录未被复用或删除。",
                           dir);
        InterlockedExchange(&s_update_state, UPDATE_STATE_IDLE);
        free(info);
        return 0;
    }

    /*
     * Extraction with a fallback chain - and, for the first time, diagnostics.
     * "解压更新包失败或包内缺少 webserver.exe" was the one stage that logged
     * nothing at all, so it could only ever mean "something went wrong here":
     *  1. tar.exe (present since Windows 10 1803) - fast, no PowerShell start-up;
     *  2. powershell Expand-Archive - present on every supported build;
     *  3. System.IO.Compression - still works when the cmdlet is blocked by
     *     execution policy, which is how (2) fails on locked-down machines.
     */
    int rc = -1;
    /*
     * narrow_path() returns a SINGLE static buffer, so passing it twice in one
     * call printed the same path for both %s ("extracting X into X") - the log
     * line that was supposed to say where the package went was worthless
     * exactly when it was needed. Copy the first one out before asking for the
     * second.
     */
    {
        char zip_log[1400];
        snprintf(zip_log, sizeof(zip_log), "%s", narrow_path(zip));
        win32_log_line("update: extracting %s into %s", zip_log, narrow_path(dir));
    }
    swprintf(cmd, 4096, L"cmd.exe /c tar.exe -xf \"%ls\" -C \"%ls\"", zip, dir);
    rc = run_and_wait(cmd);
    win32_log_line("update: tar rc=%d", rc);
    if (rc != 0 || !find_extracted_dir(dir, src, MAX_PATH)) {
        swprintf(cmd, 4096,
                 L"powershell -NoProfile -ExecutionPolicy Bypass -Command "
                 L"\"Expand-Archive -LiteralPath '%ls' -DestinationPath '%ls' -Force\"",
                 zip, dir);
        rc = run_and_wait(cmd);
        win32_log_line("update: powershell Expand-Archive rc=%d", rc);
    }
    if (rc != 0 || !find_extracted_dir(dir, src, MAX_PATH)) {
        /* A clean directory first: the two-argument ExtractToDirectory merges
           but refuses to overwrite an existing file (PS 5.1 has no overwrite
           overload). */
        swprintf(cmd, 4096, L"cmd.exe /c rmdir /S /Q \"%ls\"", dir);
        run_and_wait(cmd);
        swprintf(cmd, 4096, L"cmd.exe /c mkdir \"%ls\"", dir);
        run_and_wait(cmd);
        swprintf(cmd, 4096,
                 L"powershell -NoProfile -ExecutionPolicy Bypass -Command "
                 L"\"Add-Type -AssemblyName System.IO.Compression.FileSystem; "
                 L"[System.IO.Compression.ZipFile]::ExtractToDirectory('%ls','%ls')\"",
                 zip, dir);
        rc = run_and_wait(cmd);
        win32_log_line("update: System.IO.Compression extract rc=%d", rc);
    }
    DeleteFileW(zip);              /* the batch script only needs the extracted tree */
    if (rc != 0 || !find_extracted_dir(dir, src, MAX_PATH)) {
        win32_log_line("update: apply aborted - last rc=%d, webserver.exe %s under %s",
                       rc, src[0] ? "found" : "missing", narrow_path(dir));
        /* The archive must really contain the server: the old fallback copied
           whatever was there and closed the app without installing anything. */
        swprintf(cmd, 4096, L"cmd.exe /c rmdir /S /Q \"%ls\"", dir);
        run_and_wait(cmd);
        MessageBoxW(NULL, L"解压更新包失败或包内缺少 webserver.exe，未做任何改动。\n\n请手动下载 zip 覆盖安装。",
                    L"更新", MB_OK | MB_ICONWARNING);
        InterlockedExchange(&s_update_state, UPDATE_STATE_IDLE);   /* failure: the updater must stay usable */
        free(info);
        return 0;
    }
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    wcsncpy(appdir, exe, MAX_PATH - 1);
    appdir[MAX_PATH - 1] = 0;
    wchar_t *slash = wcsrchr(appdir, L'\\');
    if (slash) *slash = 0;

    /*
     * Portable update, written as the audit asks (items 38/39/40):
     *
     *   wait for this process to exit
     *     -> rename the running installation aside  (one step, same volume)
     *     -> move the freshly extracted build in place
     *     -> copy the user's own data back (same list the Inno installer keeps)
     *     -> start the new build and health-check that it survives
     *     -> on failure: kill it, drop the directory, restore the backup,
     *        start the previous build again
     *
     * The old script ran "xcopy /E /I /Y staging appdir" over the live
     * directory: a failure halfway left half the files new and half old (there
     * was no rollback), and it overwrote the resources the installer is
     * explicitly told to keep - user certificate, stats, block/allow lists,
     * cosmetic.css, webserver.ini and the user's own placeholder images.
     */
    if (!write_utf8_file(bat, portable_update_script)) {
        InterlockedExchange(&s_update_state, UPDATE_STATE_IDLE);   /* failure: the updater must stay usable */
        free(info);
        return 0;
    }
    wchar_t powershell[MAX_PATH];
    UINT system_length = GetSystemDirectoryW(powershell, MAX_PATH);
    if (!system_length || system_length + 48 >= MAX_PATH) {
        DeleteFileW(bat);
        InterlockedExchange(&s_update_state, UPDATE_STATE_IDLE);
        free(info);
        return 0;
    }
    wcscat(powershell, L"\\WindowsPowerShell\\v1.0\\powershell.exe");
    swprintf(cmd, 4096, L"\"%ls\" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"%ls\" -Application \"%ls\" -Source \"%ls\" -Stage \"%ls\" -PreviousPid %lu",
             powershell, bat, appdir, src, dir, (unsigned long)pid);
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    wchar_t mutable_cmd[4096];
    wcsncpy(mutable_cmd, cmd, 4095);
    mutable_cmd[4095] = 0;
    wchar_t ready[MAX_PATH];
    swprintf(ready, MAX_PATH, L"%ls.ready", dir);
    DeleteFileW(ready);
    if (CreateProcessW(powershell, mutable_cmd, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, stage_parent, &si, &pi)) {
        bool prepared = false;
        for (unsigned attempt = 0; attempt < 100; attempt++) {
            if (GetFileAttributesW(ready) != INVALID_FILE_ATTRIBUTES) { prepared = true; break; }
            if (WaitForSingleObject(pi.hProcess, 100) == WAIT_OBJECT_0) break;
        }
        if (!prepared) {
            TerminateProcess(pi.hProcess, 1); /* The helper has not moved any files. */
            WaitForSingleObject(pi.hProcess, 2000);
            CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
            DeleteFileW(bat); DeleteFileW(ready);
            MessageBoxW(NULL, L"更新脚本未能完成准备；当前程序与文件保留。请查看暂存目录日志。", L"更新", MB_OK | MB_ICONERROR);
            InterlockedExchange(&s_update_state, UPDATE_STATE_IDLE);
            free(info); return 0;
        }
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
    } else {
        DeleteFileW(bat);
        MessageBoxW(NULL, L"无法启动更新脚本，未做任何改动。", L"更新", MB_OK | MB_ICONERROR);
        InterlockedExchange(&s_update_state, UPDATE_STATE_IDLE);   /* failure: the updater must stay usable */
        free(info);
        return 0;
    }
    free(info);
    if (s_update_hwnd) PostMessageW(s_update_hwnd, WM_APP_EXIT, 0, 0);   /* WM_CLOSE only hides the window: a helper batch waiting for the PID would wait forever */
    return 0;
}

void update_apply_async(HWND hwnd, const struct update_info *info) {
#ifdef ADBLOCK_PREVIEW_BUILD
    (void)info;
    MessageBoxW(hwnd, L"预览版请从 GitHub 预览 Release 手动更新。", L"ADBlock Preview", MB_OK | MB_ICONINFORMATION);
    return;
#endif
    if (!info || (wcsncmp(info->tag, L"progress-win-", 13) == 0 && !update_include_preview())) return;
    /* Never retrieve mirror bytes for an offer without an independently
       obtained digest. Feed parsing and the live official check create the
       offer; this is defense in depth at the execution boundary. */
    if (!update_digest_shape(info->sha256)) {
        LOG_WARN("update: offer missing valid independent SHA-256; refusing download");
        return;
    }
    if (InterlockedCompareExchange(&s_update_state, UPDATE_STATE_DOWNLOADING,
                                   UPDATE_STATE_IDLE) != UPDATE_STATE_IDLE) {
        win32_log_line("update: refusing to start a second download (state=%d)",
                       update_state());
        return;
    }
    s_update_hwnd = hwnd;
    struct update_info *copy = (struct update_info *) calloc(1, sizeof(*copy));
    if (!copy) {
        /* Returning here used to leave the state at DOWNLOADING forever, which
           locked the updater out until the next restart. */
        win32_log_line("update: out of memory - the download was not started");
        InterlockedExchange(&s_update_state, UPDATE_STATE_IDLE);
        MessageBoxW(hwnd, L"内存不足，未能开始下载更新包。请关闭一些程序后重试。",
                    L"更新", MB_OK | MB_ICONWARNING);
        return;
    }
    *copy = *info;
    if (!update_digest_shape(copy->alt_sha256)) {
        copy->alt_url[0] = 0;
        copy->alt_api_url[0] = 0;
        copy->alt_sha256[0] = 0;
    }
    HANDLE th = CreateThread(NULL, 0, apply_thread, (LPVOID) copy, 0, NULL);
    if (th == NULL) {
        win32_log_line("update: could not start the download thread (Win32 error %lu)",
                       (unsigned long) GetLastError());
        free(copy);
        InterlockedExchange(&s_update_state, UPDATE_STATE_IDLE);
        MessageBoxW(hwnd, L"无法启动下载（系统暂时无法创建线程）。请稍后重试。",
                    L"更新", MB_OK | MB_ICONWARNING);
        return;
    }
    CloseHandle(th);
}
