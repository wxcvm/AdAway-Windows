#ifndef ADAWAY_LISTENER_GUI_POLICY_H
#define ADAWAY_LISTENER_GUI_POLICY_H
#include "listen_address.h"
#include <stdbool.h>

/* Windows presentation/persistence only. Keep the shared Android listener
 * pair contract independent and byte-for-byte pinned. */
/* Saving the unchanged implicit default tuple must not discard its existing
 * optional loopback compatibility ports. Any changed address/port, explicit
 * pair, or legacy non-default binding is written as an explicit pair.
 * This never adds compatibility ports to a newly selected binding. */
static inline bool lp_keep_legacy_loopback(bool explicit_pair, const char *legacy,
        bool all, const char *ipv4, const char *ipv6, int old_http, int old_https,
        int http, int https) {
    return !explicit_pair && legacy && !*legacy && !all
        && !strcmp(ipv4,"127.0.0.1") && !strcmp(ipv6,"::1")
        && old_http==http && old_https==https;
}

/* Browser test page must use the active response listener, never the
 * management port. Localhost TLS leaf certificates cover 127.0.0.1 and ::1;
 * custom addresses use HTTP here rather than misrepresent certificate trust.
 * Strict per-domain HTTPS receipts are available in the arrival diagnostic. */
static inline bool lp_test_page_url(const char *ipv4,const char *ipv6,
        int http,int https,char out[128]) {
    const char *target=*ipv4 ? ipv4 : ipv6;
    char address[64];
    int family=la_normalize(target,address);
    if (!family || (family==4 && !*ipv4) || (family==6 && *ipv4)) return false;
    if (!strcmp(address,"0.0.0.0")) snprintf(address,64,"127.0.0.1");
    if (!strcmp(address,"::")) snprintf(address,64,"::1");
    bool tls=!strcmp(address,"127.0.0.1") || !strcmp(address,"::1");
    int port=tls ? https : http;
    if (port<1 || port>65535) return false;
    int length=snprintf(out,128,family==6 ? "%s://[%s]:%d/internal-test" : "%s://%s:%d/internal-test",
        tls ? "https" : "http",address,port);
    return length>0 && length<128;
}

#endif
