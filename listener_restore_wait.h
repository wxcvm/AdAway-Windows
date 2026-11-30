#ifndef ADBLOCK_LISTENER_RESTORE_WAIT_H
#define ADBLOCK_LISTENER_RESTORE_WAIT_H
#include "listener_restore_config.h"
#include <stdbool.h>
#include <winsvc.h>

/* Read-only SCM observation. Never start, stop, configure or elevate here. */
static inline bool lr_matches(const struct lr_config *config,const lp_pair *pair,int http,int https) {
    return !strcmp(config->pair.ipv4,pair->ipv4) && !strcmp(config->pair.ipv6,pair->ipv6)
        && config->http==http && config->https==https;
}

/* ERROR_IO_PENDING means that a bounded wait is appropriate. */
static inline DWORD lr_status_result(const SERVICE_STATUS_PROCESS *status) {
    if (status->dwCurrentState==SERVICE_RUNNING) return NO_ERROR;
    if (status->dwCurrentState==SERVICE_START_PENDING) return ERROR_IO_PENDING;
    if (status->dwCurrentState==SERVICE_STOPPED) {
        if (status->dwWin32ExitCode==ERROR_SERVICE_SPECIFIC_ERROR)
            return status->dwServiceSpecificExitCode ? status->dwServiceSpecificExitCode : ERROR_GEN_FAILURE;
        if (status->dwWin32ExitCode) return status->dwWin32ExitCode;
        /* Automatic services can still be waiting for SCM boot scheduling. */
        return ERROR_IO_PENDING;
    }
    return ERROR_SERVICE_NOT_ACTIVE;
}

/* Nonblocking UI snapshot; reads only service status and authorized config.
 * Running is an SCM state, not evidence of actual HTTP/HTTPS delivery. */
static inline DWORD lr_snapshot(struct lr_config *config,SERVICE_STATUS_PROCESS *status) {
    SC_HANDLE manager=OpenSCManagerW(NULL,NULL,SC_MANAGER_CONNECT);
    if (!manager) return GetLastError();
    SC_HANDLE service=OpenServiceW(manager,LR_SERVICE_NAME,SERVICE_QUERY_STATUS);
    if (!service) {
        DWORD error=GetLastError();
        CloseServiceHandle(manager);
        return error;
    }
    DWORD bytes=0,error=NO_ERROR;
    if (!QueryServiceStatusEx(service,SC_STATUS_PROCESS_INFO,(BYTE *)status,sizeof(*status),&bytes))
        error=GetLastError();
    if (!error) error=lr_read(config);
    CloseServiceHandle(service);
    CloseServiceHandle(manager);
    return error;
}

static inline DWORD lr_wait_registered(const lp_pair *pair,int http,int https,
        bool *present,bool *matched,DWORD timeout_ms) {
    *present=true; *matched=false;
    SC_HANDLE manager=OpenSCManagerW(NULL,NULL,SC_MANAGER_CONNECT);
    if (!manager) return GetLastError();
    SC_HANDLE service=OpenServiceW(manager,LR_SERVICE_NAME,SERVICE_QUERY_STATUS);
    if (!service) {
        DWORD error=GetLastError();
        CloseServiceHandle(manager);
        if (error==ERROR_SERVICE_DOES_NOT_EXIST) { *present=false; return NO_ERROR; }
        return error;
    }
    struct lr_config config;
    DWORD result=lr_read(&config);
    if (!result) {
        *matched=lr_matches(&config,pair,http,https);
        if (!*matched) result=ERROR_INVALID_DATA;
    }
    ULONGLONG begin=GetTickCount64();
    while (!result) {
        SERVICE_STATUS_PROCESS status={0}; DWORD bytes=0;
        if (!QueryServiceStatusEx(service,SC_STATUS_PROCESS_INFO,(BYTE *)&status,sizeof(status),&bytes)) {
            result=GetLastError(); break;
        }
        DWORD state=lr_status_result(&status);
        if (state!=ERROR_IO_PENDING) { result=state; break; }
        ULONGLONG elapsed=GetTickCount64()-begin;
        if (elapsed>=timeout_ms) { result=ERROR_TIMEOUT; break; }
        DWORD remaining=timeout_ms-(DWORD)elapsed;
        Sleep(remaining<200 ? remaining : 200);
    }
    if (!result && *matched) {
        /* A changed authorization must not be confused with the old service state. */
        result=lr_read(&config);
        if (!result && !lr_matches(&config,pair,http,https)) result=ERROR_INVALID_DATA;
    }
    CloseServiceHandle(service);
    CloseServiceHandle(manager);
    return result;
}
#endif
