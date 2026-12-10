#ifndef ADBLOCK_LISTENER_RESTORE_ADDRESS_H
#define ADBLOCK_LISTENER_RESTORE_ADDRESS_H
#include "listener_restore_config.h"
#include <stdbool.h>

/* Address-only operation: the unprivileged webserver owns the port checks.
 * Never claim an existing address, even when another process has bound it.
 * Existing native loopback addresses are not recreated or removed. */
static inline DWORD lr_restore_addresses(const lp_pair *pair) {
    if (!pair || (!*pair->ipv4 && !*pair->ipv6)) return ERROR_INVALID_PARAMETER;
    const char *targets[]={pair->ipv4,pair->ipv6};
    bool added[2]={false,false};
    DWORD result=NO_ERROR;
    for (int i=0;i<2;i++) {
        const char *ip=targets[i];
        if (!*ip) continue;
        SOCKADDR_INET address;
        bool native_v6=i==1 && !strcmp(ip,"::1");
        if (native_v6) {
            memset(&address,0,sizeof(address)); address.si_family=AF_INET6;
            if (inet_pton(AF_INET6,ip,&address.Ipv6.sin6_addr)!=1) {
                result=ERROR_INVALID_ADDRESS; break;
            }
        } else if (ma_address(ip,&address)!=(i ? 6 : 4)) {
            result=ERROR_INVALID_ADDRESS; break;
        }
        MIB_UNICASTIPADDRESS_ROW row;
        result=ma_find(&address,&row);
        if (result==ERROR_NOT_FOUND && !native_v6) {
            result=ma_add(ip);
            if (!result) added[i]=true;
            else if (result==ERROR_OBJECT_ALREADY_EXISTS) result=NO_ERROR;
            if (!result) result=ma_find(&address,&row);
        }
        if (result) break;
        if (row.DadState!=IpDadStatePreferred) {
            result=ERROR_ADDRESS_NOT_ASSOCIATED; break;
        }
    }
    if (result) for (int i=1;i>=0;i--)
        if (added[i] && ma_remove(targets[i])!=NO_ERROR) result=MA_CLEANUP_FAILED;
    return result;
}
#endif
