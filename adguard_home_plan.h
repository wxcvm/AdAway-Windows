#ifndef ADBLOCK_ADGUARD_HOME_PLAN_H
#define ADBLOCK_ADGUARD_HOME_PLAN_H

#include <stdbool.h>
#include <stddef.h>
#include <wchar.h>

/* One socket reported by /internal-stats. Management sockets are not
 * response sockets, even when both appear in the same live report. */
struct listener_info {
    wchar_t name[20];
    wchar_t addr[96];
    int bound, ipv6, loopback;
};

struct adguard_home_inputs {
    bool remote_clients;         /* false: same Windows host; true: other devices */
    bool management_responding;
    bool ca_trusted_for_user;
    const struct listener_info *listeners;
    size_t listener_count;
};

/* Resolve a usable LAN IPv4, optionally matching an exact bound literal.
 * A success is adapter inventory evidence, not a remote connectivity test. */
typedef int (*adguard_home_lan_lookup)(const char *required, char *out, size_t size);

enum adguard_home_warning {
    ADGUARD_HOME_MANAGEMENT_UNAVAILABLE = 1u << 0,
    ADGUARD_HOME_IPV4_PAIR_UNCONFIRMED   = 1u << 1,
    ADGUARD_HOME_STANDARD_PORTS_MISSING = 1u << 2,
    ADGUARD_HOME_LAN_UNCONFIRMED         = 1u << 3,
    ADGUARD_HOME_CA_TRUST               = 1u << 4,
    ADGUARD_HOME_DNS_UNVERIFIED         = 1u << 5
};

struct adguard_home_result {
    unsigned warnings;
    char ipv4[16];    /* Empty unless a matching live HTTP 80 / HTTPS 443 pair was found. */
};

/* Never infers DNS arrival, remote connectivity or TLS trust. */
struct adguard_home_result adguard_home_preflight(const struct adguard_home_inputs *inputs,
    adguard_home_lan_lookup find_lan_ipv4);
bool adguard_home_private_ipv4(const char *ip);

enum adblock_response_state {
    ADBLOCK_RESPONSE_OFFLINE,
    ADBLOCK_RESPONSE_NOT_REPORTED,
    ADBLOCK_RESPONSE_UNBOUND,
    ADBLOCK_RESPONSE_PARTIAL,
    ADBLOCK_RESPONSE_READY
};

/* Report confirmed primary listeners, not DNS or end-to-end reachability. */
enum adblock_response_state adguard_home_response_status(const struct listener_info *listeners,
    size_t count, bool live);

/* A display-only listening URI from the live report, not a browser URL.
 * Do not include management or optional compatibility sockets in the overview. */
const wchar_t *adguard_home_reported_endpoint(const struct listener_info *listeners, size_t count,
    bool https);

#endif
