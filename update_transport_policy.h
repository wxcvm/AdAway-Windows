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

/* Strict decimal IPv4 spelling: do not allow abbreviated, octal, hex,
   trailing-dot, or mixed legacy numeric forms which Windows can normalize. */
static inline bool update_ipv4(const wchar_t *host, unsigned octets[4]) {
    const wchar_t *p = host;
    for (unsigned i = 0; i < 4; ++i) {
        if (*p < L'0' || *p > L'9') return false;
        if (*p == L'0' && p[1] >= L'0' && p[1] <= L'9') return false;
        unsigned n = 0;
        do {
            n = n * 10u + (unsigned)(*p++ - L'0');
            if (n > 255u) return false;
        } while (*p >= L'0' && *p <= L'9');
        octets[i] = n;
        if (i < 3 && *p++ != L'.') return false;
    }
    return !*p;
}

static inline int update_hex(wchar_t c) {
    if (c >= L'0' && c <= L'9') return (int)(c - L'0');
    c = update_ascii_lower(c);
    return c >= L'a' && c <= L'f' ? (int)(c - L'a' + 10) : -1;
}

/* IPv6 literal parsing without DNS, including embedded IPv4. Expand a
   single :: run; reject ambiguous or malformed spellings. */
static inline bool update_ipv6(const wchar_t *host, uint16_t words[8]) {
    const wchar_t *p = host;
    unsigned count = 0;
    int gap = -1;
    if (*p == L':') {
        if (p[1] != L':') return false;
        gap = 0; p += 2;
    }
    while (*p) {
        if (count >= 8) return false;
        const wchar_t *begin = p;
        unsigned value = 0, digits = 0;
        int hex;
        while ((hex = update_hex(*p)) >= 0) {
            if (++digits > 4) return false;
            value = (value << 4) | (unsigned)hex;
            ++p;
        }
        if (*p == L'.') {
            unsigned v4[4];
            if (count > 6 || !update_ipv4(begin, v4)) return false;
            words[count++] = (uint16_t)((v4[0] << 8) | v4[1]);
            words[count++] = (uint16_t)((v4[2] << 8) | v4[3]);
            p += wcslen(p);
            break;
        }
        if (!digits) return false;
        words[count++] = (uint16_t)value;
        if (!*p) break;
        if (*p++ != L':' || !*p) return false;
        if (*p == L':') {
            if (gap >= 0) return false;
            gap = (int)count; ++p;
        }
    }
    if (gap < 0) return count == 8;
    if (count >= 8) return false;
    unsigned zeros = 8u - count;
    for (unsigned i = count; i > (unsigned)gap; --i)
        words[i + zeros - 1] = words[i - 1];
    for (unsigned i = (unsigned)gap; i < (unsigned)gap + zeros; ++i)
        words[i] = 0;
    return true;
}

static inline bool update_ipv4_proxy_target(const unsigned octets[4]) {
    return octets[0] != 0 && octets[0] != 127 &&
           !(octets[0] == 169 && octets[1] == 254);
}

static inline bool update_suffix(const wchar_t *host, const wchar_t *suffix) {
    size_t n = wcslen(host), m = wcslen(suffix);
    return n >= m && update_ieq(host + n - m, suffix);
}

/* Windows' native WinHTTP can silently bypass an explicit named proxy for
   localhost/loopback (demonstrated with a live origin and zero proxy hits).
   Do not attempt requests for such targets while a proxy is mandatory.
   This is lexical: do not resolve subscription hostnames locally. Allow
   unambiguous non-loopback IPs and DNS names; reject short/ambiguous names
   and local/link-local aliases rather than assuming they honor the proxy. */
static inline bool update_explicit_target_allowed(const struct update_endpoint *e) {
    unsigned v4[4];
    if (update_ipv4(e->host, v4)) return update_ipv4_proxy_target(v4);
    if (wcschr(e->host, L':')) {
        uint16_t w[8] = {0};
        if (!update_ipv6(e->host, w)) return false;
        if ((w[0] & 0xffc0u) == 0xfe80u) return false; /* link-local */
        bool first_five_zero = !(w[0] | w[1] | w[2] | w[3] | w[4]);
        if (first_five_zero && (w[5] == 0 || w[5] == 0xffff)) {
            unsigned mapped[4] = {w[6] >> 8, w[6] & 255u,
                                  w[7] >> 8, w[7] & 255u};
            return update_ipv4_proxy_target(mapped); /* ::, ::1, mapped */
        }
        return true;
    }
    wchar_t host[UPDATE_HOST_CAP];
    wcscpy(host, e->host);
    size_t n = wcslen(host);
    if (n && host[n - 1] == L'.') host[--n] = 0;
    /* Trailing-dot numeric forms must not become valid dotted IPv4. */
    if (update_ipv4(host, v4)) return false;
    if (!wcschr(host, L'.') || update_prefix(host,L"localhost.") ||
        update_prefix(host,L"loopback.") || update_suffix(host,L".localhost") ||
        update_suffix(host,L".local") || update_suffix(host,L".localdomain")) return false;
    const wchar_t *last = wcsrchr(host, L'.') + 1;
    /* Numeric last label is an IPv4 ambiguity (e.g. 127.1, 0177.0.0.1,
       0x7f.0x1), not a DNS hostname accepted by this strict route. */
    bool numeric = *last != 0;
    const wchar_t *q = last;
    bool hex = update_prefix(last, L"0x");
    if (hex) q += 2;
    for (; *q; ++q)
        if (hex ? update_hex(*q) < 0 : (*q < L'0' || *q > L'9')) numeric = false;
    if (numeric) return false;
    /* ASCII DNS labels only: Unicode lookalikes and alternative separators
       cannot be normalized by WinHTTP into a local or numeric hostname. */
    unsigned label = 0;
    for (const wchar_t *p = host; *p; ++p) {
        wchar_t c = update_ascii_lower(*p);
        if (c == L'.') {
            if (!label || p[-1] == L'-') return false;
            label = 0; continue;
        }
        if (!((c >= L'a' && c <= L'z') || (c >= L'0' && c <= L'9') ||
              (c == L'-' && label))) return false;
        if (++label > 63) return false;
    }
    return label && host[n - 1] != L'-';
}

/* Resolve Location against the actual request endpoint without asking
   WinHTTP to perform an automatic redirect that might bypass the proxy.
   Relative paths use the same authority; WinHTTP handles path escaping as
   for the initial request. Omit fragments before any request. */
static inline bool update_redirect_endpoint(const struct update_endpoint *base,
                                            const wchar_t *location,
                                            struct update_endpoint *out) {
    if (!location || !*location) return false;
    if (update_prefix(location, L"http://") || update_prefix(location, L"https://"))
        return update_endpoint_parse(location, out) && (!base->secure || out->secure);
    wchar_t url[UPDATE_HOST_CAP + UPDATE_PATH_CAP + 32];
    const size_t cap = sizeof(url) / sizeof(url[0]);
    const wchar_t *scheme = base->secure ? L"https" : L"http";
    int written;
    if (update_prefix(location,L"//")) {
        written = swprintf(url, cap, L"%ls:%ls", scheme, location);
    } else {
        /* Reject non-HTTP schemes and protocol ambiguity. Colons in query
           and absolute path are legal, but a relative first segment may
           not contain a colon. */
        if (*location != L'/' && *location != L'?' && *location != L'#') {
            for (const wchar_t *p = location; *p && *p != L'/' && *p != L'?' && *p != L'#'; ++p)
                if (*p == L':') return false;
        }
        written = swprintf(url, cap, wcschr(base->host,L':') ?
                           L"%ls://[%ls]:%u" : L"%ls://%ls:%u",
                           scheme, base->host, base->port);
        if (written < 0 || (size_t)written >= cap) return false;
        size_t offset = (size_t)written;
        size_t path = 0;
        if (*location != L'/') {
            path = wcscspn(base->path, L"?");
            if (*location == L'#') path = wcslen(base->path);
            else if (*location != L'?') {
                while (path && base->path[path - 1] != L'/') --path;
            }
        }
        if (offset + path + wcslen(location) >= cap) return false;
        wmemcpy(url + offset, base->path, path);
        wcscpy(url + offset + path, location);
    }
    return written >= 0 && (size_t)written < cap && update_endpoint_parse(url,out) &&
           (!base->secure || out->secure);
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
