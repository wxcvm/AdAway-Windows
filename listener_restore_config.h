#ifndef ADBLOCK_LISTENER_RESTORE_CONFIG_H
#define ADBLOCK_LISTENER_RESTORE_CONFIG_H
#include "managed_listener_address_win32.h"
#include "listener_pair.h"
#include <wchar.h>

#define LR_SERVICE_NAME L"ADBlockListenerRestore"
#define LR_CONFIG_KEY L"SYSTEM\\CurrentControlSet\\Services\\ADBlockListenerRestore\\Parameters"
#define LR_CONFIG_VALUE L"ListenerPairV1"
#define LR_CONFIG_CAPACITY 160

struct lr_config {
    lp_pair pair;
    int http, https;
};

/* One atomic, versioned REG_SZ value: "<IPv4 or -> <IPv6 or -> <HTTP> <HTTPS>".
 * Only explicit, private literal addresses and the native IPv6 loopback companion
 * are accepted; no paths or commands.
 * The installer must protect the service's Parameters key against non-admin writes. */
static inline DWORD lr_parse(const wchar_t *raw, struct lr_config *out) {
    if (!raw || !out) return ERROR_INVALID_PARAMETER;
    char buffer[LR_CONFIG_CAPACITY];
    size_t n=wcslen(raw);
    if (!n || n>=sizeof(buffer)) return ERROR_INVALID_DATA;
    for (size_t i=0;i<n;i++) {
        if (raw[i]<32 || raw[i]>126) return ERROR_INVALID_DATA;
        buffer[i]=(char)raw[i];
    }
    buffer[n]=0;
    char *parts[4],*p=buffer;
    for (int i=0;i<4;i++) {
        if (!*p || *p==' ') return ERROR_INVALID_DATA;
        parts[i]=p;
        while (*p && *p!=' ') p++;
        if (i<3) {
            if (!*p) return ERROR_INVALID_DATA;
            *p++=0;
        } else if (*p) return ERROR_INVALID_DATA;
    }
    struct lr_config config={0};
    SOCKADDR_INET address;
    if (!lp_set(&config.pair,"--listen-ipv4",parts[0])
            || !lp_set(&config.pair,"--listen-ipv6",parts[1])
            || (!*config.pair.ipv4 && !*config.pair.ipv6)
            || (*config.pair.ipv4 && ma_address(config.pair.ipv4,&address)!=4)
            || (*config.pair.ipv6 && strcmp(config.pair.ipv6,"::1")
                && ma_address(config.pair.ipv6,&address)!=6))
        return ERROR_INVALID_DATA;
    config.http=la_port(parts[2]); config.https=la_port(parts[3]);
    if (!config.http || !config.https || config.http==config.https
            || config.http==8686 || config.https==8686) return ERROR_INVALID_DATA;
    *out=config;
    return NO_ERROR;
}

/* Serializes only a validated tuple. The parser remains the single policy. */
static inline DWORD lr_format(const struct lr_config *config,wchar_t raw[LR_CONFIG_CAPACITY]) {
    if (!config || !raw) return ERROR_INVALID_PARAMETER;
    if (swprintf(raw,LR_CONFIG_CAPACITY,L"%hs %hs %d %d",
            *config->pair.ipv4 ? config->pair.ipv4 : "-",
            *config->pair.ipv6 ? config->pair.ipv6 : "-",config->http,config->https)<0)
        return ERROR_INVALID_DATA;
    struct lr_config checked;
    return lr_parse(raw,&checked);
}

static inline DWORD lr_read(struct lr_config *out) {
    wchar_t raw[LR_CONFIG_CAPACITY]={0};
    DWORD bytes=sizeof(raw);
    /* RegQueryValueEx does not guarantee termination. Reject malformed values. */
    HKEY key;
    DWORD status=RegOpenKeyExW(HKEY_LOCAL_MACHINE,LR_CONFIG_KEY,0,KEY_QUERY_VALUE,&key);
    if (status) return status;
    DWORD type=0;
    status=RegQueryValueExW(key,LR_CONFIG_VALUE,NULL,&type,(BYTE *)raw,&bytes);
    RegCloseKey(key);
    if (status) return status;
    if (type!=REG_SZ || bytes<sizeof(wchar_t) || bytes>sizeof(raw)
            || bytes%sizeof(wchar_t)) return ERROR_INVALID_DATA;
    size_t chars=bytes/sizeof(wchar_t);
    if (raw[chars-1]!=0 || wcslen(raw)!=chars-1) return ERROR_INVALID_DATA;
    return lr_parse(raw,out);
}
#endif
