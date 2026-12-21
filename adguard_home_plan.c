#include "adguard_home_plan.h"
#include <string.h>

enum ipv4_kind { IPV4_INVALID, IPV4_ANY, IPV4_LOOPBACK, IPV4_PRIVATE, IPV4_OTHER };

static enum ipv4_kind ipv4_kind(const char *p) {
    unsigned octets[4];
    for (unsigned i = 0; i < 4; i++) {
        if (*p < '0' || *p > '9' || (*p == '0' && p[1] >= '0' && p[1] <= '9'))
            return IPV4_INVALID;
        unsigned v = 0;
        do {
            v = v * 10 + (unsigned)(*p++ - '0');
            if (v > 255) return IPV4_INVALID;
        } while (*p >= '0' && *p <= '9');
        octets[i] = v;
        if (i < 3 && *p++ != '.') return IPV4_INVALID;
    }
    if (*p) return IPV4_INVALID;
    if (octets[0] == 0)
        return octets[1] || octets[2] || octets[3] ? IPV4_INVALID : IPV4_ANY;
    if (octets[0] == 127) return IPV4_LOOPBACK;
    if (octets[0] >= 224 || (octets[0] == 169 && octets[1] == 254))
        return IPV4_INVALID;
    if (octets[0] == 10 || (octets[0] == 172 && octets[1] >= 16 && octets[1] <= 31) ||
        (octets[0] == 192 && octets[1] == 168)) return IPV4_PRIVATE;
    return IPV4_OTHER;
}

bool adguard_home_private_ipv4(const char *ip) {
    return ip && ipv4_kind(ip) == IPV4_PRIVATE;
}

static bool primary(const struct listener_info *r, bool https) {
    return !wcscmp(r->name, https ? L"https" : L"http") ||
           !wcscmp(r->name, https ? L"https6" : L"http6");
}

enum adblock_response_state adguard_home_response_status(const struct listener_info *r,
                                                         size_t count, bool live) {
    if (!live) return ADBLOCK_RESPONSE_OFFLINE;
    bool reported = false, http = false, https = false, failed = false;
    for (size_t i = 0; r && i < count; i++) {
        const bool h = primary(&r[i], false), s = primary(&r[i], true);
        if (!h && !s) continue;
        reported = true;
        if (!r[i].bound) failed = true;
        else if (h) http = true;
        else https = true;
    }
    if (!reported) return ADBLOCK_RESPONSE_NOT_REPORTED;
    if (!http && !https) return ADBLOCK_RESPONSE_UNBOUND;
    return http && https && !failed ? ADBLOCK_RESPONSE_READY : ADBLOCK_RESPONSE_PARTIAL;
}

const wchar_t *adguard_home_reported_endpoint(const struct listener_info *r, size_t count,
                                               bool https) {
    const wchar_t *scheme = https ? L"https://" : L"http://";
    const size_t len = wcslen(scheme);
    for (size_t i = 0; r && i < count; i++) {
        if (r[i].bound && primary(&r[i], https) &&
            !wcsncmp(r[i].addr, scheme, len) && r[i].addr[len])
            return r[i].addr;
    }
    return NULL;
}

/* Constrain suggestions to a DNS-compatible IPv4 literal, not a decoded URI
 * or hostname. The actual listener array includes IPv6 and management rows. */
static int response_ipv4(const struct listener_info *r, bool https, char out[16]) {
    if (!r->bound || r->ipv6) return 0;
    const bool compatibility = !wcscmp(r->name, https ? L"mon443" : L"mon80");
    const wchar_t *scheme = https ? L"https://" : L"http://";
    const size_t len = wcslen(scheme);
    if ((!primary(r, https) && !compatibility) || wcsncmp(r->addr, scheme, len))
        return 0;
    const wchar_t *p = r->addr + len;
    size_t used = 0;
    while (*p != L':') {
        if (used == 15 || ((*p < L'0' || *p > L'9') && *p != L'.')) return 0;
        out[used++] = (char)*p++;
    }
    out[used] = '\0';
    const enum ipv4_kind kind = ipv4_kind(out);
    if (kind == IPV4_INVALID) return 0;
    int port = 0;
    for (++p; *p >= L'0' && *p <= L'9'; p++) {
        port = port * 10 + (int)(*p - L'0');
        if (port > 65535) return 0;
    }
    if (*p || !port) return 0;
    /* Compatibility listeners in the pinned core are local 80/443 only. */
    if (compatibility && (kind != IPV4_LOOPBACK || port != (https ? 443 : 80))) return 0;
    return port;
}

struct adguard_home_result adguard_home_preflight(const struct adguard_home_inputs *p,
                                                  adguard_home_lan_lookup find_lan_ipv4) {
    struct adguard_home_result result = {.warnings = ADGUARD_HOME_DNS_UNVERIFIED};
    if (!p || !p->ca_trusted_for_user) result.warnings |= ADGUARD_HOME_CA_TRUST;
    if (!p || !p->management_responding) {
        result.warnings |= ADGUARD_HOME_MANAGEMENT_UNAVAILABLE;
        return result;
    }
    bool compatible = false, standard = false;
    for (size_t i = 0; p->listeners && i < p->listener_count; i++) {
        char h[16];
        const int http = response_ipv4(&p->listeners[i], false, h);
        if (!http) continue;
        for (size_t j = 0; j < p->listener_count; j++) {
            char s[16];
            const int https = response_ipv4(&p->listeners[j], true, s);
            if (!https) continue;
            const bool http_any = !strcmp(h, "0.0.0.0");
            const bool https_any = !strcmp(s, "0.0.0.0");
            if (!http_any && !https_any && strcmp(h, s)) continue;
            compatible = true;
            if (http != 80 || https != 443) continue;
            standard = true;
            const char *target = http_any ? s : h;
            const bool any = http_any && https_any;
            if (!p->remote_clients) {
                strcpy(result.ipv4, any ? "127.0.0.1" : target);
                return result;
            }
            if (!find_lan_ipv4 || (!any && !adguard_home_private_ipv4(target))) continue;
            char lan[16] = {0};
            if (find_lan_ipv4(any ? NULL : target, lan, sizeof(lan)) != 0) continue;
            lan[sizeof(lan) - 1] = '\0';
            if (!adguard_home_private_ipv4(lan) || (!any && strcmp(target, lan))) continue;
            strcpy(result.ipv4, lan);
            return result;
        }
    }
    if (!compatible) result.warnings |= ADGUARD_HOME_IPV4_PAIR_UNCONFIRMED;
    else if (!standard) result.warnings |= ADGUARD_HOME_STANDARD_PORTS_MISSING;
    else result.warnings |= ADGUARD_HOME_LAN_UNCONFIRMED;
    return result;
}
