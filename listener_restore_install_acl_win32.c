#define _WIN32_WINNT 0x0A00
#include "listener_restore_path.h"

/* Installer-only bootstrap, extracted from the administrator-approved Inno
 * package into its protected temporary directory. No caller-supplied paths.
 * Create an exclusive fresh destination, then seal only fixed packaged files
 * before executing anything from the destination. */
static DWORD make_sd(BOOL directory,PSECURITY_DESCRIPTOR *sd) {
    const wchar_t *sddl=directory
        ? L"O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;BU)"
        : L"O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFX;;;BU)";
    return ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl,SDDL_REVISION_1,sd,NULL)
        ? NO_ERROR : GetLastError();
}

static DWORD seal_file(wchar_t *file) {
    DWORD attrs=GetFileAttributesW(file);
    if (attrs==INVALID_FILE_ATTRIBUTES) return GetLastError();
    if (attrs&(FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_DIRECTORY)) return ERROR_ACCESS_DENIED;
    PSECURITY_DESCRIPTOR sd=NULL; DWORD error=make_sd(FALSE,&sd);
    if (error) return error;
    PSID owner=NULL; PACL dacl=NULL; BOOL defaulted=FALSE,present=FALSE;
    if (!GetSecurityDescriptorOwner(sd,&owner,&defaulted)
            || !GetSecurityDescriptorDacl(sd,&present,&dacl,&defaulted) || !owner || !present || !dacl)
        error=ERROR_INVALID_DATA;
    else error=SetNamedSecurityInfoW(file,SE_FILE_OBJECT,
        OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION|PROTECTED_DACL_SECURITY_INFORMATION,
        owner,NULL,dacl,NULL);
    LocalFree(sd);
    if (!error) error=protected_file(file,FALSE);
    return error;
}

int wmain(int argc,wchar_t **argv) {
    if (argc!=2) return ERROR_INVALID_PARAMETER;
    BOOL create=!wcscmp(argv[1],L"--prepare-directory");
    BOOL seal=!wcscmp(argv[1],L"--seal-files");
    if (!create && !seal) return ERROR_INVALID_PARAMETER;
    if (!SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)) return (int)GetLastError();
    BYTE admin[SECURITY_MAX_SID_SIZE]; DWORD size=sizeof(admin); BOOL member=FALSE;
    if (!CreateWellKnownSid(WinBuiltinAdministratorsSid,NULL,admin,&size)
            || !CheckTokenMembership(NULL,admin,&member) || !member) return ERROR_ACCESS_DENIED;
    wchar_t root[MAX_PATH],dir[MAX_PATH],file[MAX_PATH];
    DWORD error=lr_install_root(root);
    if (!error && swprintf(dir,MAX_PATH,L"%ls\\%ls",root,LR_DIRECTORY)<0)
        error=ERROR_FILENAME_EXCED_RANGE;
    /* Never take over an existing service directory on a fresh installation. */
    SC_HANDLE manager=NULL;
    if (!error) {
        manager=OpenSCManagerW(NULL,NULL,SC_MANAGER_CONNECT);
        if (!manager) error=GetLastError();
    }
    if (!error) {
        SC_HANDLE service=OpenServiceW(manager,LR_SERVICE_NAME,SERVICE_QUERY_STATUS);
        if (service) { CloseServiceHandle(service); error=ERROR_ALREADY_EXISTS; }
        else {
            DWORD absent=GetLastError();
            if (absent!=ERROR_SERVICE_DOES_NOT_EXIST) error=absent;
        }
    }
    if (manager) CloseServiceHandle(manager);
    if (!error && create) {
        PSECURITY_DESCRIPTOR sd=NULL;
        error=make_sd(TRUE,&sd);
        if (!error) {
            SECURITY_ATTRIBUTES sa={sizeof(sa),sd,FALSE};
            if (!CreateDirectoryW(dir,&sa)) error=GetLastError();
            LocalFree(sd);
        }
        if (!error) error=protected_file(dir,TRUE);
    } else if (!error && seal) {
        error=protected_file(dir,TRUE);
        const wchar_t *files[]={LR_BINARY,LR_SETUP,L"unins000.exe",L"unins000.dat"};
        for (size_t i=0;!error && i<sizeof(files)/sizeof(files[0]);i++) {
            if (swprintf(file,MAX_PATH,L"%ls\\%ls",dir,files[i])<0) error=ERROR_FILENAME_EXCED_RANGE;
            else error=seal_file(file);
            if (error) fwprintf(stderr,L"seal %ls: %lu\n",files[i],(unsigned long)error);
        }
    }
    fwprintf(stderr,L"listener installer ACL bootstrap result: %lu\n",(unsigned long)error);
    return (int)error;
}
