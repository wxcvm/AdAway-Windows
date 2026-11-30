#define _WIN32_WINNT 0x0A00
#include "listener_restore_config.h"
#include "listener_startup_win32.h"

/* SCM-only worker. No GUI, resources folder, network server or IPC command
 * execution. Install only from an administrator-protected location. */
static SERVICE_STATUS_HANDLE status_handle;
static HANDLE stop_event;
static DWORD checkpoint;

static void report(DWORD state,DWORD error,DWORD hint) {
    SERVICE_STATUS status={0};
    status.dwServiceType=SERVICE_WIN32_OWN_PROCESS;
    status.dwCurrentState=state;
    status.dwControlsAccepted=state==SERVICE_RUNNING ? SERVICE_ACCEPT_STOP|SERVICE_ACCEPT_SHUTDOWN : 0;
    status.dwWin32ExitCode=error ? ERROR_SERVICE_SPECIFIC_ERROR : NO_ERROR;
    status.dwServiceSpecificExitCode=error;
    status.dwWaitHint=hint;
    status.dwCheckPoint=(state==SERVICE_START_PENDING || state==SERVICE_STOP_PENDING) ? ++checkpoint : 0;
    SetServiceStatus(status_handle,&status);
}

static DWORD WINAPI control(DWORD code,DWORD event_type,LPVOID event_data,LPVOID context) {
    (void)event_type; (void)event_data; (void)context;
    if (code==SERVICE_CONTROL_STOP || code==SERVICE_CONTROL_SHUTDOWN) {
        SetEvent(stop_event);
        return NO_ERROR;
    }
    return code==SERVICE_CONTROL_INTERROGATE ? NO_ERROR : ERROR_CALL_NOT_IMPLEMENTED;
}

static BOOL retryable(DWORD error) {
    return error==ERROR_NOT_FOUND || error==ERROR_NOT_READY
        || error==ERROR_ADDRESS_NOT_ASSOCIATED || error==ERROR_RETRY;
}

static void WINAPI service_main(DWORD argc,LPWSTR *argv) {
    (void)argc; (void)argv;
    status_handle=RegisterServiceCtrlHandlerExW(LR_SERVICE_NAME,control,NULL);
    if (!status_handle) return;
    report(SERVICE_START_PENDING,NO_ERROR,15000);
    stop_event=CreateEventW(NULL,TRUE,FALSE,NULL);
    if (!stop_event) { report(SERVICE_STOPPED,GetLastError(),0); return; }

    WSADATA data;
    DWORD error=(DWORD)WSAStartup(MAKEWORD(2,2),&data);
    if (!error) {
        struct lr_config config;
        error=lr_read(&config);
        if (!error) {
            /* ms_prepare validates both ports and rolls back only addresses
             * created by this attempt. No fallback to other interfaces. */
            for (unsigned attempt=0;attempt<4;attempt++) {
                report(SERVICE_START_PENDING,NO_ERROR,15000);
                error=ms_prepare(config.pair.ipv4,config.pair.ipv6,config.http,config.https);
                if (!error || !retryable(error) || attempt==3) break;
                Sleep(1500);
            }
        }
        WSACleanup();
    }
    if (!error) {
        report(SERVICE_RUNNING,NO_ERROR,0);
        if (WaitForSingleObject(stop_event,INFINITE)!=WAIT_OBJECT_0) error=GetLastError();
        report(SERVICE_STOP_PENDING,NO_ERROR,1000);
    }
    /* Stop does not remove active addresses from underneath the user server.
     * Explicit uninstall/reconfiguration owns cleanup and is a later phase. */
    report(SERVICE_STOPPED,error,0);
    CloseHandle(stop_event);
}

int main(int argc,char **argv) {
    (void)argv;
    if (argc!=1) return ERROR_INVALID_PARAMETER;
    if (!SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)) return (int)GetLastError();
    SERVICE_TABLE_ENTRYW table[]={{(LPWSTR)LR_SERVICE_NAME,service_main},{NULL,NULL}};
    return StartServiceCtrlDispatcherW(table) ? 0 : (int)GetLastError();
}
