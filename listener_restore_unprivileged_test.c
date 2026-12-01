#define _WIN32_WINNT 0x0A00
#include "listener_startup_win32.h"
#include "listener_restore_path.h"

/* Executed under a disposable standard-user account, never under the CI
 * administrator token. Access checks request rights without changing state. */
static int fail(const char *step,DWORD error) {
    fprintf(stderr,"%s: %lu\n",step,(unsigned long)error);
    return 1;
}
int main(void) {
    HANDLE token=NULL;
    TOKEN_ELEVATION elevation={0}; DWORD bytes=0;
    if (!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token))
        return fail("OpenProcessToken",GetLastError());
    BOOL ok=GetTokenInformation(token,TokenElevation,&elevation,sizeof(elevation),&bytes);
    CloseHandle(token);
    if (!ok || elevation.TokenIsElevated) return fail("expected non-elevated token",ERROR_ACCESS_DENIED);
    BYTE sid[SECURITY_MAX_SID_SIZE]; DWORD size=sizeof(sid); BOOL member=FALSE;
    if (!CreateWellKnownSid(WinBuiltinAdministratorsSid,NULL,sid,&size)
            || !CheckTokenMembership(NULL,sid,&member) || member)
        return fail("expected standard user",ERROR_ACCESS_DENIED);
    HKEY key=NULL;
    DWORD error=RegOpenKeyExW(HKEY_LOCAL_MACHINE,LR_CONFIG_KEY,0,KEY_SET_VALUE,&key);
    if (!error) RegCloseKey(key);
    if (error!=ERROR_ACCESS_DENIED) return fail("registry write right was not denied",error);
    SC_HANDLE manager=OpenSCManagerW(NULL,NULL,SC_MANAGER_CONNECT);
    if (!manager) return fail("SCM read",GetLastError());
    const DWORD prohibited[]={SERVICE_CHANGE_CONFIG,SERVICE_START,SERVICE_STOP,DELETE,WRITE_DAC};
    for (size_t i=0;i<sizeof(prohibited)/sizeof(prohibited[0]);i++) {
        SC_HANDLE service=OpenServiceW(manager,LR_SERVICE_NAME,prohibited[i]);
        error=service ? NO_ERROR : GetLastError();
        if (service) CloseServiceHandle(service);
        if (error!=ERROR_ACCESS_DENIED) {
            CloseServiceHandle(manager);
            return fail("SCM privileged right was not denied",error);
        }
    }
    CloseServiceHandle(manager);
    wchar_t dir[MAX_PATH],exe[MAX_PATH],helper[MAX_PATH];
    error=lr_protected_paths(dir,exe,helper);
    if (error) return fail("read protected installed paths",error);
    const wchar_t *binaries[]={helper,exe};
    for (size_t i=0;i<sizeof(binaries)/sizeof(binaries[0]);i++) {
        HANDLE file=CreateFileW(binaries[i],FILE_WRITE_DATA|WRITE_DAC|DELETE,
            FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,NULL,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,NULL);
        error=file==INVALID_HANDLE_VALUE ? GetLastError() : NO_ERROR;
        if (file!=INVALID_HANDLE_VALUE) CloseHandle(file);
        if (error!=ERROR_ACCESS_DENIED) return fail("protected binary modification was not denied",error);
    }
    WSADATA wsa;
    error=(DWORD)WSAStartup(MAKEWORD(2,2),&wsa);
    if (error) return fail("WSAStartup",error);
    struct lr_config config={0}; SERVICE_STATUS_PROCESS state={0};
    error=lr_snapshot(&config,&state);
    WSACleanup();
    if (error || state.dwCurrentState!=SERVICE_RUNNING
            || *config.pair.ipv4 || strcmp(config.pair.ipv6,"fd42:96:abdc::79")
            || config.http!=18089 || config.https!=18449)
        return fail("read actual authorized service config",error ? error : ERROR_INVALID_DATA);
    error=ms_startup(&config.pair,"",false,config.http,config.https);
    if (error) return fail("standard user real startup coordination",error);
    /* Wrong authorization and missing address: the registered service must
     * prevent the old automatic runas path, even for an otherwise valid ULA. */
    lp_pair mismatched=config.pair;
    snprintf(mismatched.ipv6,sizeof(mismatched.ipv6),"%s","fd42:96:abdc::7a");
    WSADATA check;
    error=(DWORD)WSAStartup(MAKEWORD(2,2),&check);
    if (error) return fail("WSAStartup for negative case",error);
    SOCKADDR_INET address; MIB_UNICASTIPADDRESS_ROW row;
    if (!ma_address(mismatched.ipv6,&address) || ma_find(&address,&row)!=ERROR_NOT_FOUND) {
        WSACleanup(); return fail("negative fixture address is not absent",ERROR_ALREADY_EXISTS);
    }
    WSACleanup();
    error=ms_startup(&mismatched,"",false,config.http,config.https);
    if (error!=ERROR_INVALID_DATA) return fail("mismatched authorization did not fail closed",error);
    error=(DWORD)WSAStartup(MAKEWORD(2,2),&check);
    if (error) return fail("WSAStartup after negative case",error);
    DWORD found=ma_find(&address,&row);
    WSACleanup();
    if (found!=ERROR_NOT_FOUND) return fail("negative address unexpectedly appeared",found);
    puts("Non-elevated token, registry/SCM/file write denial, startup coordination and mismatch rejection passed");
    return 0;
}
