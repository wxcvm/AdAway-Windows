#include "adguard_home_plan.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

#define ROW(name, addr, bound, ipv6) {L##name, L##addr, bound, ipv6, 0}
#define LENGTH(array) (sizeof(array) / sizeof((array)[0]))

static const char *adapter;
static char required_ip[16];
static unsigned lookups;

static int find_mock(const char *required, char *out, size_t size) {
    lookups++;
    snprintf(required_ip, sizeof(required_ip), "%s", required ? required : "");
    if (!adapter || (required && strcmp(required, adapter))) return -1;
    snprintf(out, size, "%s", adapter);
    return 0;
}

static int find_mismatch(const char *required, char *out, size_t size) {
    (void)required;
    snprintf(out, size, "%s", "192.168.0.88");
    return 0;
}

static unsigned check(const struct listener_info *listeners, size_t count,
                      bool live, bool remote, const char *expected) {
    const struct adguard_home_inputs input = {remote, live, false, listeners, count};
    const struct adguard_home_result result = adguard_home_preflight(&input, find_mock);
    assert(!strcmp(result.ipv4, expected));
    assert(result.warnings & ADGUARD_HOME_DNS_UNVERIFIED);
    assert(result.warnings & ADGUARD_HOME_CA_TRUST);
    return result.warnings;
}

int main(void) {
    const struct listener_info local[] = {
        ROW("mgmt", "http://127.0.0.1:8686", 1, 0),
        ROW("http", "http://127.0.0.2:80", 1, 0),
        ROW("https", "https://127.0.0.2:443", 1, 0)
    };
    assert(check(local, LENGTH(local), true, false, "127.0.0.2") ==
           (ADGUARD_HOME_CA_TRUST | ADGUARD_HOME_DNS_UNVERIFIED));
    assert(check(local, LENGTH(local), true, true, "") & ADGUARD_HOME_LAN_UNCONFIRMED);
    assert(check(local, LENGTH(local), false, false, "") & ADGUARD_HOME_MANAGEMENT_UNAVAILABLE);
    assert(check(local, 1, true, false, "") & ADGUARD_HOME_IPV4_PAIR_UNCONFIRMED);
    assert(check(NULL, 0, true, false, "") & ADGUARD_HOME_IPV4_PAIR_UNCONFIRMED);
    assert(lookups == 0);

    const struct listener_info v6[] = {
        ROW("http", "http://[::1]:80", 1, 1),
        ROW("https", "https://[::1]:443", 1, 1)
    };
    assert(check(v6, LENGTH(v6), true, false, "") & ADGUARD_HOME_IPV4_PAIR_UNCONFIRMED);
    assert(check(v6, LENGTH(v6), true, true, "") & ADGUARD_HOME_IPV4_PAIR_UNCONFIRMED);
    assert(!wcscmp(adguard_home_reported_endpoint(v6, LENGTH(v6), true), v6[1].addr));
    assert(!adguard_home_reported_endpoint(local, 1, false));

    assert(adguard_home_response_status(local, LENGTH(local), false) == ADBLOCK_RESPONSE_OFFLINE);
    assert(adguard_home_response_status(local, 1, true) == ADBLOCK_RESPONSE_NOT_REPORTED);
    assert(adguard_home_response_status(local, LENGTH(local), true) == ADBLOCK_RESPONSE_READY);
    struct listener_info degraded[] = {
        ROW("http", "http://127.0.0.1:80", 1, 0),
        ROW("https", "https://127.0.0.1:443", 1, 0),
        ROW("http6", "http://[::1]:80", 0, 1),
        ROW("mgmt6", "http://[::1]:8686", 0, 1)
    };
    assert(adguard_home_response_status(degraded, 1, true) == ADBLOCK_RESPONSE_PARTIAL);
    assert(adguard_home_response_status(degraded, LENGTH(degraded), true) == ADBLOCK_RESPONSE_PARTIAL);
    degraded[2].bound = 1;
    assert(adguard_home_response_status(degraded, LENGTH(degraded), true) == ADBLOCK_RESPONSE_READY);
    degraded[0].bound = degraded[1].bound = degraded[2].bound = 0;
    assert(adguard_home_response_status(degraded, LENGTH(degraded), true) == ADBLOCK_RESPONSE_UNBOUND);

    struct listener_info any[] = {
        ROW("http", "http://0.0.0.0:80", 1, 0),
        ROW("https", "https://0.0.0.0:443", 1, 0)
    };
    check(any, LENGTH(any), true, false, "127.0.0.1");
    assert(check(any, LENGTH(any), true, true, "") & ADGUARD_HOME_LAN_UNCONFIRMED);
    const char *const bad_adapter[] = {"0.0.0.0", "127.0.0.2", "169.254.4.5", "100.64.0.1",
                                       "192.168.1.999", "192.168.01.2", "192.168.1.2x"};
    for (size_t i = 0; i < LENGTH(bad_adapter); i++) {
        adapter = bad_adapter[i];
        assert(check(any, LENGTH(any), true, true, "") & ADGUARD_HOME_LAN_UNCONFIRMED);
    }
    adapter = "192.168.0.77";
    check(any, LENGTH(any), true, true, adapter);
    assert(!*required_ip);
    wcscpy(any[1].addr, L"https://192.168.0.77:443");
    check(any, LENGTH(any), true, true, adapter);
    assert(!strcmp(required_ip, adapter));
    const struct adguard_home_inputs mismatch = {true, true, true, any, LENGTH(any)};
    const struct adguard_home_result failed = adguard_home_preflight(&mismatch, find_mismatch);
    assert(!*failed.ipv4 && (failed.warnings & ADGUARD_HOME_LAN_UNCONFIRMED));
    assert(!(failed.warnings & ADGUARD_HOME_CA_TRUST));
    wcscpy(any[0].addr, L"http://192.168.0.78:80");
    assert(check(any, LENGTH(any), true, false, "") & ADGUARD_HOME_IPV4_PAIR_UNCONFIRMED);
    wcscpy(any[0].addr, L"http://192.168.0.77:8080");
    assert(check(any, LENGTH(any), true, false, "") & ADGUARD_HOME_STANDARD_PORTS_MISSING);
    assert(check(any, LENGTH(any), true, true, "") & ADGUARD_HOME_STANDARD_PORTS_MISSING);

    const struct listener_info monitor[] = {
        ROW("mgmt", "http://127.0.0.1:8686", 1, 0),
        ROW("http", "http://0.0.0.0:8080", 1, 0),
        ROW("https", "https://0.0.0.0:8443", 1, 0),
        ROW("mon80", "http://127.0.0.1:80", 1, 0),
        ROW("mon443", "https://127.0.0.1:443", 1, 0)
    };
    check(monitor, LENGTH(monitor), true, false, "127.0.0.1");
    assert(check(monitor, LENGTH(monitor), true, true, "") & ADGUARD_HOME_LAN_UNCONFIRMED);
    assert(!wcscmp(adguard_home_reported_endpoint(monitor, LENGTH(monitor), false), monitor[1].addr));
    assert(!adguard_home_reported_endpoint(monitor + 3, 2, false));

    /* Repeat against all presence, bind and family gates. A responsive
     * management row is always present, so it cannot make any case pass. */
    unsigned combinations = 0;
    for (unsigned bits = 0; bits < 128; bits++) {
        struct listener_info rows[] = {
            ROW("mgmt", "http://127.0.0.1:8686", 1, 0),
            ROW("http", "http://0.0.0.0:80", 1, 0),
            ROW("https", "https://0.0.0.0:443", 1, 0)
        };
        const bool live = (bits & 1) != 0;
        const bool h = (bits & 2) != 0;
        rows[1].bound = h;
        const bool s = (bits & 4) != 0;
        rows[2].bound = s;
        const bool v6h = (bits & 8) != 0;
        rows[1].ipv6 = v6h;
        const bool v6s = (bits & 16) != 0;
        rows[2].ipv6 = v6s;
        const bool remote = (bits & 32) != 0;
        const bool has_adapter = (bits & 64) != 0;
        adapter = has_adapter ? "10.42.0.8" : NULL;
        const char *value = live && h && s && !v6h && !v6s && (!remote || has_adapter)
                            ? (remote ? adapter : "127.0.0.1") : "";
        check(rows, LENGTH(rows), live, remote, value);
        combinations++;
    }
    assert(adguard_home_preflight(NULL, NULL).warnings & ADGUARD_HOME_DNS_UNVERIFIED);
    printf("AdGuard Home: %u live report and adapter states plus scope, address, and compatibility cases passed\n",
           combinations);
    return 0;
}
