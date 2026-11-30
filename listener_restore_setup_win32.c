#define _WIN32_WINNT 0x0A00
#include "listener_restore_config.h"
#include <aclapi.h>
#include <sddl.h>
#include <shlobj.h>

/* Candidate lifecycle utility. Must be run by an administrator from the
 * protected machine-install directory. No arbitrary executable or config path. */
#define LR_DIRECTORY L"ADBlockListenerRestore"
#define LR_BINARY L"listener_restore_service.exe"
#define LR_SETUP L"listener_restore_setup.exe"

static BOOL trusted_sid(PSID sid) {
    return IsWellKnownSid(sid,WinLocalSystemSid)
        || IsWellKnownSid(sid,WinBuiltinAdministratorsSid);
}

/* Fail closed on unexpected writable principals or unsupported ACE types.
 * Inherit-only entries do not grant access to this object. */
static DWORD protected_file(wchar_t *path,BOOL directory) {
    DWORD attrs=GetFileAttributesW(path);
    if (attrs==INVALID_FILE_ATTRIBUTES) return GetLastError();
    if ((attrs&FILE_ATTRIBUTE_REPARSE_POINT)
            || (!!(attrs&FILE_ATTRIBUTE_DIRECTORY)!=!!directory))
        return ERROR_ACCESS_DENIED;
    PSID owner=NULL; PACL acl=NULL; PSECURITY_DESCRIPTOR sd=NULL;
    DWORD error=GetNamedSecurityInfoW(path,SE_FILE_OBJECT,
        OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,&owner,NULL,&acl,NULL,&sd);
    if (error) return error;
    if (!owner || !trusted_sid(owner) || !acl) error=ERROR_ACCESS_DENIED;
    for (DWORD i=0;!error && i<acl->AceCount;i++) {
        void *raw=NULL;
        if (!GetAce(acl,i,&raw)) { error=GetLastError(); break; }
        ACE_HEADER *header=(ACE_HEADER *)raw;
        if (header->AceFlags&INHERIT_ONLY_ACE) continue;
        if (header->AceType==ACCESS_DENIED_ACE_TYPE) continue;
        if (header->AceType!=ACCESS_ALLOWED_ACE_TYPE) { error=ERROR_ACCESS_DENIED; break; }
        ACCESS_ALLOWED_ACE *ace=(ACCESS_ALLOWED_ACE *)raw;
        DWORD write=GENERIC_ALL|GENERIC_WRITE|DELETE|WRITE_DAC|WRITE_OWNER
            |FILE_WRITE_DATA|FILE_APPEND_DATA|FILE_WRITE_EA|FILE_WRITE_ATTRIBUTES|FILE_DELETE_CHILD;
        if ((ace->Mask&write) && !trusted_sid((PSID)&ace->SidStart)) error=ERROR_ACCESS_DENIED;
    }
    LocalFree(sd);
    return error;
}

static DWORD get_paths(wchar_t dir[MAX_PATH],wchar_t exe[MAX_PATH]) {
    wchar_t root[MAX_PATH],self[MAX_PATH],expected[MAX_PATH];
    if (FAILED(SHGetFolderPathW(NULL,CSIDL_PROGRAM_FILES,NULL,SHGFP_TYPE_CURRENT,root)))
        return ERROR_PATH_NOT_FOUND;
    if (swprintf(dir,MAX_PATH,L"%ls\\%ls",root,LR_DIRECTORY)<0
            || swprintf(exe,MAX_PATH,L"%ls\\%ls",dir,LR_BINARY)<0
            || swprintf(expected,MAX_PATH,L"%ls\\%ls",dir,LR_SETUP)<0)
        return ERROR_FILENAME_EXCED_RANGE;
    DWORD length=GetModuleFileNameW(NULL,self,MAX_PATH);
    if (!length || length>=MAX_PATH || _wcsicmp(self,expected)) return ERROR_ACCESS_DENIED;
    /* The system-resolved Program Files root must not itself be a junction.
     * The installer must also establish a trusted parent chain before copying. */
    DWORD attrs=GetFileAttributesW(root);
    if (attrs==INVALID_FILE_ATTRIBUTES) return GetLastError();
    if (!(attrs&FILE_ATTRIBUTE_DIRECTORY) || (attrs&FILE_ATTRIBUTE_REPARSE_POINT))
        return ERROR_ACCESS_DENIED;
    DWORD error=protected_file(dir,TRUE);
    if (!error) error=protected_file(exe,FALSE);
    if (!error) error=protected_file(self,FALSE);
    return error;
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
    if (!manager) return GetLastError();
    /* Register disabled initially; do not auto-start a partially configured
     * service if the machine restarts during installation. */
    SC_HANDLE service=CreateServiceW(manager,LR_SERVICE_NAME,L"ADBlock Listener Restore",
        SERVICE_CHANGE_CONFIG|SERVICE_START|SERVICE_STOP|SERVICE_QUERY_STATUS|DELETE,
        SERVICE_WIN32_OWN_PROCESS,SERVICE_DISABLED,SERVICE_ERROR_NORMAL,
        command,NULL,NULL,L"Tcpip\0",NULL,NULL);
    DWORD error=service ? NO_ERROR : GetLastError();
    if (service) {
        error=config_write(raw);
        if (!error && !ChangeServiceConfigW(service,SERVICE_NO_CHANGE,SERVICE_DEMAND_START,
                SERVICE_NO_CHANGE,NULL,NULL,NULL,NULL,NULL,NULL,NULL)) error=GetLastError();
        if (!error && !StartServiceW(service,0,NULL)) error=GetLastError();
        if (!error) error=service_wait(service,SERVICE_RUNNING,45000);
        if (!error && !ChangeServiceConfigW(service,SERVICE_NO_CHANGE,SERVICE_AUTO_START,
                SERVICE_NO_CHANGE,NULL,NULL,NULL,NULL,NULL,NULL,NULL)) error=GetLastError();
        if (error) {
            DWORD rollback=stop_service(service);
            if (!rollback && !DeleteService(service)) rollback=GetLastError();
            if (rollback) error=MA_CLEANUP_FAILED;
        }
        CloseServiceHandle(service);
    }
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
        if (!error && old_type!=SERVICE_AUTO_START) error=ERROR_INVALID_STATE;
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
        if (!error && !wcscmp(old_raw,raw)) {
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
                if (!error) error=set_start_type(service,old_type);
                if (error) {
                    DWORD rollback=stop_service(service);
                    if (!rollback) rollback=config_replace(old_raw);
                    if (!rollback) rollback=start_checked(service);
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
    BOOL reconfigure=argc==6 && !wcscmp(argv[1],L"--reconfigure");
    if (!install && !remove && !reconfigure) return ERROR_INVALID_PARAMETER;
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
    if (!error) error=install ? install_service(exe,raw)
        : reconfigure ? reconfigure_service(exe,raw) : remove_service(exe);
    fwprintf(stderr,L"ADBlock Listener Restore setup result: %lu\n",(unsigned long)error);
    return (int)error;
}
