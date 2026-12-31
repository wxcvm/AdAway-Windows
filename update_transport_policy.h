#ifndef UPDATE_TRANSPORT_POLICY_H
#define UPDATE_TRANSPORT_POLICY_H

/* Pure endpoint/route policy shared by WinHTTP and its portable regression
   tests. Never silently truncate a URL, proxy, or mirror. */
#include <stdbool.h>
#include <stddef.h>
#include <wchar.h>
#include <stdint.h>

#define UPDATE_HOST_CAP 256
#define UPDATE_PATH_CAP 4096
#define UPDATE_PROXY_CAP 320

struct update_endpoint {
    wchar_t host[UPDATE_HOST_CAP];
    wchar_t path[UPDATE_PATH_CAP];
    unsigned port;
    bool secure;
};

static inline wchar_t update_ascii_lower(wchar_t c) {
    return c >= L'A' && c <= L'Z' ? (wchar_t)(c + L'a' - L'A') : c;
}
static inline bool update_prefix(const wchar_t *s, const wchar_t *prefix) {
    while (*prefix) {
        if (update_ascii_lower(*s) != update_ascii_lower(*prefix)) return false;
        ++s; ++prefix;
    }
    return true;
}
static inline bool update_ieq(const wchar_t *a, const wchar_t *b) {
    return update_prefix(a, b) && wcslen(a) == wcslen(b);
}
static inline bool update_copy_span(wchar_t *out, size_t cap,
                                    const wchar_t *begin, const wchar_t *end) {
    size_t n = (size_t)(end - begin);
    if (n >= cap) return false;
    wmemcpy(out, begin, n);
    out[n] = 0;
    return true;
}
static inline bool update_host_char(wchar_t c, bool ipv6) {
    if (ipv6)
        return (c >= L'0' && c <= L'9') || (update_ascii_lower(c) >= L'a' &&
               update_ascii_lower(c) <= L'f') || c == L':' || c == L'.';
    return (c >= L'0' && c <= L'9') || (update_ascii_lower(c) >= L'a' &&
           update_ascii_lower(c) <= L'z') || c == L'-' || c == L'.' ||
           c == L'_' || (unsigned)c >= 0x80u;
}
/* HTTP(S) endpoints only. Fragments belong to the caller, not the HTTP
   request target. Preserve path/query, support bare hosts and bracketed
   IPv6 literals, and reject credentials rather than misrouting them. */
static inline bool update_endpoint_parse(const wchar_t *url,
                                         struct update_endpoint *out) {
    if (!url || !out) return false;
    struct update_endpoint e = {0};
    const wchar_t *p;
    if (update_prefix(url, L"https://")) { e.secure = true; e.port = 443; p = url + 8; }
    else if (update_prefix(url, L"http://")) { e.port = 80; p = url + 7; }
    else return false;
    for (const wchar_t *q = p; *q; ++q)
        if (*q <= L' ' || *q == 127 || *q == L'\\') return false;

    const wchar_t *authority_end = p + wcscspn(p, L"/?#");
    const wchar_t *host_begin = p, *host_end;
    bool ipv6 = p < authority_end && *p == L'[';
    if (ipv6) {
        host_begin = ++p;
        while (p < authority_end && *p != L']') ++p;
        if (p == authority_end) return false;
        host_end = p++;
    } else {
        while (p < authority_end && *p != L':') ++p;
        host_end = p;
    }
    if (host_end == host_begin || !update_copy_span(e.host, UPDATE_HOST_CAP,
                                                  host_begin, host_end)) return false;
    bool has_colon = false;
    for (const wchar_t *q = host_begin; q < host_end; ++q) {
        if (!update_host_char(*q, ipv6)) return false;
        if (*q == L':') has_colon = true;
    }
    if (ipv6 && !has_colon) return false;
    if (p < authority_end) {
        if (*p++ != L':' || p == authority_end) return false;
        unsigned port = 0;
        while (p < authority_end) {
            if (*p < L'0' || *p > L'9') return false;
            port = port * 10u + (unsigned)(*p++ - L'0');
            if (port > 65535u) return false;
        }
        if (!port) return false;
        e.port = port;
    }
    const wchar_t *target_end = authority_end + wcscspn(authority_end, L"#");
    if (*authority_end == L'/') {
        if (!update_copy_span(e.path, UPDATE_PATH_CAP, authority_end, target_end)) return false;
    } else {
        e.path[0] = L'/';
        if (!update_copy_span(e.path + 1, UPDATE_PATH_CAP - 1, authority_end, target_end)) return false;
    }
    *out = e;
    return true;
}

static inline bool update_official_endpoint(const struct update_endpoint *e) {
    return e->secure && e->port == 443 &&
        (update_ieq(e->host, L"github.com") || update_ieq(e->host, L"api.github.com") ||
         update_ieq(e->host, L"release-assets.githubusercontent.com") ||
         update_ieq(e->host, L"objects.githubusercontent.com") ||
         update_ieq(e->host, L"github-releases.githubusercontent.com") ||
         update_ieq(e->host, L"raw.githubusercontent.com"));
}

/* The configured mirror is a download endpoint, not a release authority.
   No path, query, credential or plaintext mirror can be configured. */
static inline bool update_mirror_endpoint(const wchar_t *value,
                                           struct update_endpoint *out) {
    if (!value || !*value || wcschr(value, L'#') || wcschr(value, L'?')) return false;
    wchar_t url[UPDATE_PROXY_CAP + 8];
    const wchar_t *input = value;
    if (!wcsstr(value, L"://")) {
        if (wcslen(value) + 9 > sizeof(url) / sizeof(url[0])) return false;
        wcscpy(url, L"https://");
        wcscat(url, value);
        input = url;
    }
    return update_endpoint_parse(input, out) && out->secure && !wcscmp(out->path, L"/");
}

static inline bool update_mirror_request(const struct update_endpoint *origin,
                                        const struct update_endpoint *mirror,
                                        struct update_endpoint *out) {
    if (!update_official_endpoint(origin) || !mirror->secure) return false;
    struct update_endpoint e = *mirror;
    /* Canonical official endpoints have port 443 and no IPv6 authority. */
    size_t n = 9u + wcslen(origin->host) + wcslen(origin->path);
    if (n >= UPDATE_PATH_CAP) return false;
    wcscpy(e.path, L"/https://");
    wcscat(e.path, origin->host);
    wcscat(e.path, origin->path);
    *out = e;
    return true;
}

/* Explicit named HTTP proxy. Do not downgrade SOCKS/HTTPS proxy schemes to
   plaintext HTTP or omit their authentication details. Windows WinHTTP
   accepts single host:port proxies; reject URI credentials and extra paths. */
static inline bool update_proxy_endpoint(const wchar_t *value,
                                         wchar_t out[UPDATE_PROXY_CAP]) {
    wchar_t url[UPDATE_PROXY_CAP + 8];
    if (!value || !*value || wcschr(value, L'#') || wcschr(value, L'?')) return false;
    const wchar_t *input = value;
    if (!wcsstr(value, L"://")) {
        if (wcslen(value) + 8 > sizeof(url) / sizeof(url[0])) return false;
        wcscpy(url, L"http://");
        wcscat(url, value);
        input = url;
    }
    struct update_endpoint e;
    if (!update_endpoint_parse(input, &e) || e.secure || wcscmp(e.path, L"/")) return false;
    /* A bare explicit host retains HTTP's default port; never send proxy
       credentials to logs or silently truncate a proxy server name. */
    int n = swprintf(out, UPDATE_PROXY_CAP, wcschr(e.host, L':') ?
                    L"[%ls]:%u" : L"%ls:%u", e.host, e.port);
    return n > 0 && n < UPDATE_PROXY_CAP;
}

/* A mirror-download offer must have a digest before any bytes are fetched. */
static inline bool update_digest_shape(const wchar_t *s) {
    if (!s) return false;
    if (update_prefix(s, L"sha256:")) s += 7;
    if (wcslen(s) != 64) return false;
    while (*s) {
        wchar_t c = update_ascii_lower(*s++);
        if (!((c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'f'))) return false;
    }
    return true;
}

/* Remaining time for each blocking operation; never turn a depleted budget
   into WinHTTP's infinite timeout (zero). */
static inline unsigned update_remaining_ms(uint64_t now, uint64_t start, unsigned budget) {
    uint64_t elapsed = now - start;
    return elapsed < budget ? (unsigned)(budget - elapsed) : 0;
}
#endif
