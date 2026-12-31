#ifndef ADAWAY_LISTENER_STARTUP_WIN32_H
#define ADAWAY_LISTENER_STARTUP_WIN32_H
#include "managed_listener_address_win32.h"
#include "listener_pair.h"
#include "listener_restore_wait.h"
#include <stdbool.h>

/* Read-only launch boundary: ordinary, minimized, restart and headless.
 * Explicit maintenance commands live in listener_prepare_win32.h. */
static inline DWORD ms_probe_result(bool missing,bool present,DWORD service_error) {
    if (!missing) return NO_ERROR;
    if (!present) return ERROR_SERVICE_DOES_NOT_EXIST;
    return service_error ? service_error : ERROR_ADDRESS_NOT_ASSOCIATED;
}

static inline DWORD ms_probe_ports(const lp_pair *pair,int http,int https,bool *missing) {
    const char *targets[2]={pair->ipv4,pair->ipv6};
    *missing=false;
    for (int i=0;i<2;i++) if (*targets[i]) {
        int error=0,h=la_probe(targets[i],http,&error),s=la_probe(targets[i],https,&error);
        if (h==2 && s==2) {
            SOCKADDR_INET address;
            if (!ma_address(targets[i],&address)) return ERROR_INVALID_ADDRESS;
            *missing=true;
        } else if (h || s) return MA_PORT_CONFLICT;
    }
    return NO_ERROR;
}

/* The service only restores addresses. Already available sockets do not need
 * a service wait, including an intentionally stopped restoration service.
 * Missing managed addresses still require matching authorization and SCM
 * outcome, followed by a second actual address/port probe. A bind conflict
 * is never a reason to wait for address restoration. */
typedef DWORD (*ms_probe_fn)(const lp_pair *,int,int,bool *);
typedef DWORD (*ms_wait_fn)(const lp_pair *,int,int,bool *,bool *,DWORD);
static inline DWORD ms_startup_check(const lp_pair *pair,int http,int https,
        ms_probe_fn probe,ms_wait_fn wait_registered) {
    bool missing=false;
    DWORD status=probe(pair,http,https,&missing);
    if (status || !missing) return status;

    bool service_present=false,service_matched=false;
    DWORD service_error=wait_registered(pair,http,https,&service_present,&service_matched,45000);
    if (service_matched && service_error) return service_error;
    status=probe(pair,http,https,&missing);
    return status ? status : ms_probe_result(missing,service_present,service_error);
}

static inline DWORD ms_startup(const lp_pair *saved,const char *legacy,bool all,int http,int https) {
    lp_pair pair=*saved;
    if (!pair.explicit_pair) {
        char normalized[64]; int family=la_normalize(legacy,normalized);
        snprintf(pair.ipv4,64,"%s",family ? family==4 ? normalized : "" : all ? "0.0.0.0" : "127.0.0.1");
        snprintf(pair.ipv6,64,"%s",family ? family==6 ? normalized : "" : all ? "::" : "::1");
    }
    WSADATA data; if (WSAStartup(MAKEWORD(2,2),&data)) return ERROR_NOT_SUPPORTED;
    DWORD status=ms_startup_check(&pair,http,https,ms_probe_ports,lr_wait_registered);
    WSACleanup();
    return status;
}
#endif
