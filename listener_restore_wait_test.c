#define _WIN32_WINNT 0x0A00
#include "listener_restore_wait.h"
#include <assert.h>
int main(void) {
    WSADATA data;
    assert(WSAStartup(MAKEWORD(2,2),&data)==0);
    struct lr_config config={0}; lp_pair pair={0};
    assert(lr_parse(L"10.0.0.7 fd00::7 80 443",&config)==NO_ERROR);
    assert(lp_set(&pair,"--listen-ipv4","10.0.0.7"));
    assert(lp_set(&pair,"--listen-ipv6","fd00:0:0::7"));
    assert(lr_matches(&config,&pair,80,443));
    assert(!lr_matches(&config,&pair,8080,443));
    assert(!lr_matches(&config,&pair,80,8443));
    assert(lp_set(&pair,"--listen-ipv6","-"));
    assert(!lr_matches(&config,&pair,80,443));
    SERVICE_STATUS_PROCESS status={0};
    status.dwCurrentState=SERVICE_RUNNING;
    assert(lr_status_result(&status)==NO_ERROR);
    status.dwCurrentState=SERVICE_START_PENDING;
    assert(lr_status_result(&status)==ERROR_IO_PENDING);
    status.dwCurrentState=SERVICE_STOPPED;
    assert(lr_status_result(&status)==ERROR_IO_PENDING);
    status.dwWin32ExitCode=ERROR_ACCESS_DENIED;
    assert(lr_status_result(&status)==ERROR_ACCESS_DENIED);
    status.dwWin32ExitCode=ERROR_SERVICE_SPECIFIC_ERROR;
    status.dwServiceSpecificExitCode=MA_PORT_CONFLICT;
    assert(lr_status_result(&status)==MA_PORT_CONFLICT);
    status.dwServiceSpecificExitCode=0;
    assert(lr_status_result(&status)==ERROR_GEN_FAILURE);
    status.dwCurrentState=SERVICE_STOP_PENDING;
    assert(lr_status_result(&status)==ERROR_SERVICE_NOT_ACTIVE);
    WSACleanup();
    puts("Service configuration matching and SCM status mapping tests passed");
    return 0;
}
