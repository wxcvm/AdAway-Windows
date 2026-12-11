#define _WIN32_WINNT 0x0A00
#include "listener_restore_path.h"
#include <aclapi.h>
#include <sddl.h>
#include <shlobj.h>

/* Candidate lifecycle utility. Must be run by an administrator from the
 * protected machine-install directory. No arbitrary executable or config path. */
static DWORD get_paths(wchar_t dir[MAX_PATH],wchar_t exe[MAX_PATH]) {
    wchar_t self[MAX_PATH],expected[MAX_PATH];
    DWORD error=lr_protected_paths(dir,exe,expected);
    if (error) return error;
    DWORD length=GetModuleFileNameW(NULL,self,MAX_PATH);
    if (!length || length>=MAX_PATH || _wcsicmp(self,expected)) return ERROR_ACCESS_DENIED;
    return NO_ERROR;
}

static DWORD config_write(const wchar_t *raw) {
    /* Only administrators and SYSTEM can write. Ordinary users can observe the
     * already-authorized listener tuple for the startup readiness check. */
    PSECURITY_DESCRIPTOR sd=NULL;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
        L"O:BAG:BAD:P(A;;KA;;;SY)(A;;KA;;;BA)(A;;KR;;;BU)",SDDL_REVISION_1,&sd,NULL))
        return GetLastError();
    SECURITY_ATTRIBUTES sa={sizeof(sa),sd,FALSE}; HKEY key=NULL; DWORD disposition=0;
    DWORD error=RegCreateKeyExW(HKEY_LOCAL_MACHINE,LR_CONFIG_KEY,0,NULL,0,
        KEY_SET_VALUE|WRITE_DAC,&sa,&key,&disposition);
    if (!error) {
        if (disposition!=REG_CREATED_NEW_KEY) error=ERROR_ALREADY_EXISTS;
        else error=RegSetValueExW(key,LR_CONFIG_VALUE,0,REG_SZ,(const BYTE *)raw,
            (DWORD)((wcslen(raw)+1)*sizeof(wchar_t)));
        if (!error) error=RegFlushKey(key);
        RegCloseKey(key);
    }
    LocalFree(sd);
    return error;
}

static DWORD service_wait(SC_HANDLE service,DWORD desired,DWORD timeout) {
    ULONGLONG start=GetTickCount64();
    for (;;) {
        SERVICE_STATUS_PROCESS status={0}; DWORD bytes=0;
        if (!QueryServiceStatusEx(service,SC_STATUS_PROCESS_INFO,
            (BYTE *)&status,sizeof(status),&bytes)) return GetLastError();
        if (status.dwCurrentState==desired) return NO_ERROR;
        if (desired==SERVICE_RUNNING && status.dwCurrentState==SERVICE_STOPPED)
            return status.dwWin32ExitCode==ERROR_SERVICE_SPECIFIC_ERROR
                ? (status.dwServiceSpecificExitCode ? status.dwServiceSpecificExitCode : ERROR_GEN_FAILURE)
                : (status.dwWin32ExitCode ? status.dwWin32ExitCode : ERROR_SERVICE_NOT_ACTIVE);
        if (GetTickCount64()-start>=timeout) return ERROR_TIMEOUT;
        Sleep(200);
    }
}

static DWORD stop_service(SC_HANDLE service) {
    SERVICE_STATUS status={0};
    if (!ControlService(service,SERVICE_CONTROL_STOP,&status)) {
        DWORD error=GetLastError();
        if (error==ERROR_SERVICE_NOT_ACTIVE) return NO_ERROR;
        if (error!=ERROR_SERVICE_CANNOT_ACCEPT_CTRL) return error;
        DWORD wait=service_wait(service,SERVICE_RUNNING,45000);
        if (wait) {
            if (!service_wait(service,SERVICE_STOPPED,0)) return NO_ERROR;
            return wait;
        }
        if (!ControlService(service,SERVICE_CONTROL_STOP,&status)) {
            error=GetLastError();
            if (error!=ERROR_SERVICE_NOT_ACTIVE) return error;
        }
    }
    return service_wait(service,SERVICE_STOPPED,45000);
}

static DWORD install_service(const wchar_t *exe,const wchar_t *raw) {
    wchar_t command[MAX_PATH+4];
    if (swprintf(command,MAX_PATH+4,L"\"%ls\"",exe)<0) return ERROR_FILENAME_EXCED_RANGE;
    SC_HANDLE manager=OpenSCManagerW(NULL,NULL,SC_MANAGER_CREATE_SERVICE);
    if (!manager) {
        DWORD error=GetLastError();
        fwprintf(stderr,L"listener install stage=scm-open error=%lu\n",(unsigned long)error);
        return error;
    }
    /* Register disabled initially; do not auto-start a partially configured
     * service if the machine restarts during installation. */
    SC_HANDLE service=CreateServiceW(manager,LR_SERVICE_NAME,L"ADBlock Listener Restore",
        SERVICE_CHANGE_CONFIG|SERVICE_START|SERVICE_STOP|SERVICE_QUERY_STATUS|DELETE,
        SERVICE_WIN32_OWN_PROCESS,SERVICE_DISABLED,SERVICE_ERROR_NORMAL,
        command,NULL,NULL,L"Tcpip\0",NULL,NULL);
    DWORD error=service ? NO_ERROR : GetLastError();
    const wchar_t *stage=L"scm-create";
    if (service) {
        stage=L"write-config";
        error=config_write(raw);
        if (!error) stage=L"demand-start";
        if (!error && !ChangeServiceConfigW(service,SERVICE_NO_CHANGE,SERVICE_DEMAND_START,
                SERVICE_NO_CHANGE,NULL,NULL,NULL,NULL,NULL,NULL,NULL)) error=GetLastError();
        if (!error) stage=L"start-worker";
        if (!error && !StartServiceW(service,0,NULL)) error=GetLastError();
        if (!error) stage=L"wait-running";
        if (!error) error=service_wait(service,SERVICE_RUNNING,45000);
        if (!error) stage=L"auto-start";
        if (!error && !ChangeServiceConfigW(service,SERVICE_NO_CHANGE,SERVICE_AUTO_START,
                SERVICE_NO_CHANGE,NULL,NULL,NULL,NULL,NULL,NULL,NULL)) error=GetLastError();
        if (error) {
            fwprintf(stderr,L"listener install stage=%ls error=%lu\n",stage,(unsigned long)error);
            DWORD rollback=stop_service(service);
            if (!rollback && !DeleteService(service)) rollback=GetLastError();
            if (rollback) error=MA_CLEANUP_FAILED;
        }
        CloseServiceHandle(service);
    } else fwprintf(stderr,L"listener install stage=%ls error=%lu\n",stage,(unsigned long)error);
    CloseServiceHandle(manager);
    return error;
}

/* Verify the SCM registration before making any changes. */
static DWORD verify_service(SC_HANDLE service,const wchar_t *exe,DWORD *start_type) {
    union { QUERY_SERVICE_CONFIGW alignment; BYTE bytes[8192]; } storage;
    QUERY_SERVICE_CONFIGW *config=(QUERY_SERVICE_CONFIGW *)storage.bytes;
    DWORD bytes=0; wchar_t expected[MAX_PATH+4];
    if (swprintf(expected,MAX_PATH+4,L"\"%ls\"",exe)<0) return ERROR_FILENAME_EXCED_RANGE;
    if (!QueryServiceConfigW(service,config,sizeof(storage),&bytes)) return GetLastError();
    if (_wcsicmp(config->lpBinaryPathName,expected)
            || config->dwServiceType!=SERVICE_WIN32_OWN_PROCESS) return ERROR_ACCESS_DENIED;
    if (start_type) *start_type=config->dwStartType;
    return NO_ERROR;
}

static DWORD set_start_type(SC_HANDLE service,DWORD type) {
    return ChangeServiceConfigW(service,SERVICE_NO_CHANGE,type,SERVICE_NO_CHANGE,
        NULL,NULL,NULL,NULL,NULL,NULL,NULL) ? NO_ERROR : GetLastError();
}

static DWORD config_replace(const wchar_t *raw) {
    /* Open only the existing, installer-created Parameters key. Do not create
     * a new key or loosen the ACL on an existing installation. */
    HKEY key;
    DWORD error=RegOpenKeyExW(HKEY_LOCAL_MACHINE,LR_CONFIG_KEY,0,KEY_SET_VALUE,&key);
    if (error) return error;
    error=RegSetValueExW(key,LR_CONFIG_VALUE,0,REG_SZ,(const BYTE *)raw,
        (DWORD)((wcslen(raw)+1)*sizeof(wchar_t)));
    if (!error) error=RegFlushKey(key);
    RegCloseKey(key);
    return error;
}

static DWORD start_checked(SC_HANDLE service) {
    if (!StartServiceW(service,0,NULL)) return GetLastError();
    return service_wait(service,SERVICE_RUNNING,45000);
}

/* Administrator-only operation. Existing listeners may remain bound: the
 * worker validates address restoration, not HTTP/HTTPS port ownership.
 * We never delete previously existing addresses during reauthorization. */
static DWORD reconfigure_service(const wchar_t *exe,const wchar_t *raw) {
    SC_HANDLE manager=OpenSCManagerW(NULL,NULL,SC_MANAGER_CONNECT);
    if (!manager) return GetLastError();
    SC_HANDLE service=OpenServiceW(manager,LR_SERVICE_NAME,SERVICE_QUERY_CONFIG
        |SERVICE_QUERY_STATUS|SERVICE_CHANGE_CONFIG|SERVICE_STOP|SERVICE_START);
    DWORD error=service ? NO_ERROR : GetLastError();
    if (service) {
        DWORD old_type=0; struct lr_config previous; wchar_t old_raw[LR_CONFIG_CAPACITY];
        error=verify_service(service,exe,&old_type);
        /* Demand-start can be left by an interrupted authorization. Only
         * explicit administrator reauthorization may promote it again. */
        if (!error && old_type!=SERVICE_AUTO_START && old_type!=SERVICE_DEMAND_START)
            error=ERROR_INVALID_STATE;
        WSADATA data;
        if (!error) {
            error=(DWORD)WSAStartup(MAKEWORD(2,2),&data);
            if (!error) {
                error=lr_read(&previous);
                if (!error) error=lr_format(&previous,old_raw);
                WSACleanup();
            }
        }
        /* An unchanged tuple is not proof of a healthy service. Explicit
         * reauthorization doubles as a repair of a stopped worker. */
        if (!error && old_type==SERVICE_AUTO_START && !wcscmp(old_raw,raw)) {
            SERVICE_STATUS_PROCESS status={0}; DWORD bytes=0;
            if (!QueryServiceStatusEx(service,SC_STATUS_PROCESS_INFO,(BYTE *)&status,sizeof(status),&bytes))
                error=GetLastError();
            else if (status.dwCurrentState==SERVICE_STOPPED) error=start_checked(service);
            else if (status.dwCurrentState==SERVICE_START_PENDING) error=service_wait(service,SERVICE_RUNNING,45000);
            else if (status.dwCurrentState!=SERVICE_RUNNING) error=ERROR_SERVICE_NOT_ACTIVE;
        } else if (!error) {
            /* Prevent boot scheduling while replacing authorization. A crash
             * mid-transaction leaves a demand-start service, not an automatic
             * service with unvalidated configuration. */
            error=set_start_type(service,SERVICE_DEMAND_START);
            if (!error) {
                error=stop_service(service);
                if (!error) error=config_replace(raw);
                if (!error) error=start_checked(service);
                if (!error) error=set_start_type(service,SERVICE_AUTO_START);
                if (error) {
                    DWORD rollback=stop_service(service);
                    if (!rollback) rollback=config_replace(old_raw);
                    if (!rollback && old_type==SERVICE_AUTO_START) rollback=start_checked(service);
                    /* Do not run or promote the previous tuple when the original
                     * operation was itself interrupted and not verified. */
                    if (!rollback) rollback=set_start_type(service,old_type);
                    if (rollback) error=MA_CLEANUP_FAILED;
                }
            }
        }
        CloseServiceHandle(service);
    }
    CloseServiceHandle(manager);
    return error;
}

/* Candidate worker maintenance: only an administrator-staged binary in the
 * existing protected directory. No network download, arbitrary source path,
 * replacement of the running setup helper, or ordinary updater integration. */
static DWORD maintenance_paths(const wchar_t *dir,wchar_t stage[MAX_PATH],wchar_t backup[MAX_PATH]) {
    if (swprintf(stage,MAX_PATH,L"%ls\\listener_restore_service.next.exe",dir)<0
            || swprintf(backup,MAX_PATH,L"%ls\\listener_restore_service.previous.exe",dir)<0)
        return ERROR_FILENAME_EXCED_RANGE;
    return NO_ERROR;
}

static DWORD replace_worker(const wchar_t *source,const wchar_t *target) {
    /* SCM STOPPED may be reported just before the process handle is released. */
    for (unsigned i=0;i<30;i++) {
        if (MoveFileExW(source,target,MOVEFILE_REPLACE_EXISTING|MOVEFILE_WRITE_THROUGH))
            return NO_ERROR;
        DWORD error=GetLastError();
        if (error!=ERROR_SHARING_VIOLATION && error!=ERROR_ACCESS_DENIED) return error;
        Sleep(100);
    }
    return ERROR_SHARING_VIOLATION;
}

static DWORD rollback_worker(SC_HANDLE service,const wchar_t *exe,wchar_t *backup) {
    DWORD error=protected_file(backup,FALSE);
    if (!error) error=set_start_type(service,SERVICE_DEMAND_START);
    if (!error) error=stop_service(service);
    /* Keep the backup until the old service has been restarted successfully. */
    if (!error && !CopyFileW(backup,exe,FALSE)) error=GetLastError();
    if (!error) error=protected_file((wchar_t *)exe,FALSE);
    if (!error) error=start_checked(service);
    if (!error) error=set_start_type(service,SERVICE_AUTO_START);
    if (!error && !DeleteFileW(backup)) error=GetLastError();
    return error;
}

static DWORD maintain_worker(const wchar_t *dir,const wchar_t *exe,BOOL recover) {
    wchar_t stage[MAX_PATH],backup[MAX_PATH];
    DWORD error=maintenance_paths(dir,stage,backup);
    if (error) return error;
    if (recover) {
        error=protected_file(backup,FALSE);
        if (error) return error;
    } else {
        error=protected_file(stage,FALSE);
        if (error) return error;
        DWORD attrs=GetFileAttributesW(backup);
        if (attrs!=INVALID_FILE_ATTRIBUTES) return ERROR_ALREADY_EXISTS;
        if (GetLastError()!=ERROR_FILE_NOT_FOUND) return ERROR_ACCESS_DENIED;
    }
    SC_HANDLE manager=OpenSCManagerW(NULL,NULL,SC_MANAGER_CONNECT);
    if (!manager) return GetLastError();
    SC_HANDLE service=OpenServiceW(manager,LR_SERVICE_NAME,SERVICE_QUERY_CONFIG
        |SERVICE_QUERY_STATUS|SERVICE_CHANGE_CONFIG|SERVICE_START|SERVICE_STOP);
    error=service ? NO_ERROR : GetLastError();
    if (service) {
        DWORD type=0;
        error=verify_service(service,exe,&type);
        if (!error && type!=SERVICE_AUTO_START && !(recover && type==SERVICE_DEMAND_START))
            error=ERROR_INVALID_STATE;
        if (!error && recover) {
            error=rollback_worker(service,exe,backup);
            if (error) error=MA_CLEANUP_FAILED;
        } else if (!error) {
            /* First establish a protected backup, then disable automatic
             * boot scheduling for the replacement transaction. */
            if (!CopyFileW(exe,backup,TRUE)) error=GetLastError();
            if (!error) {
                error=protected_file(backup,FALSE);
                if (error) {
                    if (!DeleteFileW(backup)) error=MA_CLEANUP_FAILED;
                } else {
                    error=set_start_type(service,SERVICE_DEMAND_START);
                    if (!error) error=stop_service(service);
                    if (!error) error=replace_worker(stage,exe);
                    if (!error) error=protected_file((wchar_t *)exe,FALSE);
                    if (!error) error=start_checked(service);
                    if (!error) error=set_start_type(service,SERVICE_AUTO_START);
                    if (error) {
                        DWORD rollback=rollback_worker(service,exe,backup);
                        if (rollback) error=MA_CLEANUP_FAILED;
                    } else if (!DeleteFileW(backup)) error=MA_CLEANUP_FAILED;
                }
            }
        }
        CloseServiceHandle(service);
    }
    CloseServiceHandle(manager);
    return error;
}

/* Serialize lifecycle operations in the protected directory. A handle-backed
 * lock is automatically removed when the process exits. */
static HANDLE lifecycle_lock(const wchar_t *dir) {
    wchar_t path[MAX_PATH];
    if (swprintf(path,MAX_PATH,L"%ls\\listener_restore.lock",dir)<0) {
        SetLastError(ERROR_FILENAME_EXCED_RANGE); return INVALID_HANDLE_VALUE;
    }
    return CreateFileW(path,GENERIC_READ|GENERIC_WRITE|DELETE,0,NULL,CREATE_NEW,
        FILE_ATTRIBUTE_TEMPORARY|FILE_FLAG_DELETE_ON_CLOSE,NULL);
}

static DWORD remove_service(const wchar_t *exe) {
    SC_HANDLE manager=OpenSCManagerW(NULL,NULL,SC_MANAGER_CONNECT);
    if (!manager) return GetLastError();
    SC_HANDLE service=OpenServiceW(manager,LR_SERVICE_NAME,
        SERVICE_QUERY_CONFIG|SERVICE_QUERY_STATUS|SERVICE_STOP|DELETE);
    DWORD error=service ? NO_ERROR : GetLastError();
    if (!service && error==ERROR_SERVICE_DOES_NOT_EXIST) error=NO_ERROR;
    if (service) {
        /* Never remove an unrelated service even if its name collides. */
        error=verify_service(service,exe,NULL);
        if (!error) error=stop_service(service);
        if (!error && !DeleteService(service)) error=GetLastError();
        CloseServiceHandle(service);
    }
    CloseServiceHandle(manager);
    return error;
}

int wmain(int argc,wchar_t **argv) {
    if (!SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)) return (int)GetLastError();
    BOOL install=argc==6 && !wcscmp(argv[1],L"--install");
    BOOL remove=argc==2 && !wcscmp(argv[1],L"--remove");
    BOOL interactive=argc==6 && !wcscmp(argv[1],L"--authorize");
    BOOL reconfigure=interactive || (argc==6 && !wcscmp(argv[1],L"--reconfigure"));
    BOOL upgrade=argc==2 && !wcscmp(argv[1],L"--upgrade-worker");
    BOOL recover=argc==2 && !wcscmp(argv[1],L"--rollback-worker");
    if (!install && !remove && !reconfigure && !upgrade && !recover) return ERROR_INVALID_PARAMETER;
    wchar_t raw[LR_CONFIG_CAPACITY]={0};
    if (install || reconfigure) {
        if (swprintf(raw,LR_CONFIG_CAPACITY,L"%ls %ls %ls %ls",argv[2],argv[3],argv[4],argv[5])<0)
            return ERROR_INVALID_PARAMETER;
        WSADATA data;
        DWORD error=(DWORD)WSAStartup(MAKEWORD(2,2),&data);
        if (error) return (int)error;
        struct lr_config config;
        error=lr_parse(raw,&config);
        if (!error) error=lr_format(&config,raw);
        WSACleanup();
        if (error) return (int)error;
    }
    wchar_t dir[MAX_PATH],exe[MAX_PATH];
    DWORD error=get_paths(dir,exe);
    if (error) fwprintf(stderr,L"listener preflight stage=protected-paths error=%lu\n",(unsigned long)error);
    if (!error && interactive) {
        wchar_t prompt[512];
        swprintf(prompt,512,L"确认授权 ADBlock 开机恢复以下地址及端口？\r\n\r\n%ls\r\n\r\n"
            L"这将修改系统服务授权，但不会保存普通程序设置。",raw);
        if (MessageBoxW(NULL,prompt,L"ADBlock 管理员授权",MB_YESNO|MB_DEFBUTTON2|MB_ICONQUESTION)!=IDYES)
            return ERROR_CANCELLED;
    }
    if (!error) {
        HANDLE lock=lifecycle_lock(dir);
        if (lock==INVALID_HANDLE_VALUE) {
            error=GetLastError();
            fwprintf(stderr,L"listener preflight stage=lifecycle-lock error=%lu\n",(unsigned long)error);
        }
        else {
            /* An interrupted binary replacement must be recovered before
             * authorizing a tuple or promoting that worker to automatic. */
            if (reconfigure) {
                wchar_t stage[MAX_PATH],backup[MAX_PATH];
                error=maintenance_paths(dir,stage,backup);
                if (!error) {
                    DWORD attrs=GetFileAttributesW(backup);
                    if (attrs!=INVALID_FILE_ATTRIBUTES) error=ERROR_INVALID_STATE;
                    else if (GetLastError()!=ERROR_FILE_NOT_FOUND) error=ERROR_ACCESS_DENIED;
                }
            }
            if (!error) error=install ? install_service(exe,raw)
                : reconfigure ? reconfigure_service(exe,raw)
                : (upgrade || recover) ? maintain_worker(dir,exe,recover)
                : remove_service(exe);
            CloseHandle(lock);
        }
    }
    fwprintf(stderr,L"ADBlock Listener Restore setup result: %lu\n",(unsigned long)error);
    return (int)error;
}
