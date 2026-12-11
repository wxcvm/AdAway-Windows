#ifndef ADBLOCK_LISTENER_RESTORE_PATH_H
#define ADBLOCK_LISTENER_RESTORE_PATH_H
#include "listener_restore_config.h"
#include "listener_restore_parent.h"
#include <aclapi.h>
#include <sddl.h>
#include <shlobj.h>
#define LR_DIRECTORY L"ADBlockListenerRestore"
#define LR_BINARY L"listener_restore_service.exe"
#define LR_SETUP L"listener_restore_setup.exe"

static inline BOOL trusted_sid(PSID sid) {
    return IsWellKnownSid(sid,WinLocalSystemSid)
        || IsWellKnownSid(sid,WinBuiltinAdministratorsSid);
}

/* Fail closed on unexpected writable principals or unsupported ACE types.
 * Inherit-only entries do not grant access to this object. */
/* TrustedInstaller is allowed only on the system-owned Program Files root,
 * not as an exception to the installed application's strict policy. */
static inline BOOL lr_trusted_principal(PSID sid,BOOL system_root) {
    if (trusted_sid(sid)) return TRUE;
    if (!system_root) return FALSE;
    PSID ti=NULL;
    if (!ConvertStringSidToSidW(L"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",&ti))
        return FALSE;
    BOOL equal=EqualSid(sid,ti);
    LocalFree(ti);
    return equal;
}

static inline DWORD lr_check_file(wchar_t *path,BOOL directory,BOOL system_root,DWORD write) {
    DWORD attrs=GetFileAttributesW(path);
    if (attrs==INVALID_FILE_ATTRIBUTES) return GetLastError();
    if ((attrs&FILE_ATTRIBUTE_REPARSE_POINT)
            || (!!(attrs&FILE_ATTRIBUTE_DIRECTORY)!=!!directory))
        return ERROR_ACCESS_DENIED;
    PSID owner=NULL; PACL acl=NULL; PSECURITY_DESCRIPTOR sd=NULL;
    DWORD error=GetNamedSecurityInfoW(path,SE_FILE_OBJECT,
        OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,&owner,NULL,&acl,NULL,&sd);
    if (error) return error;
    if (!owner || !lr_trusted_principal(owner,system_root) || !acl) error=ERROR_ACCESS_DENIED;
    for (DWORD i=0;!error && i<acl->AceCount;i++) {
        void *raw=NULL;
        if (!GetAce(acl,i,&raw)) { error=GetLastError(); break; }
        ACE_HEADER *header=(ACE_HEADER *)raw;
        if (header->AceFlags&INHERIT_ONLY_ACE) continue;
        if (header->AceType==ACCESS_DENIED_ACE_TYPE) continue;
        if (header->AceType!=ACCESS_ALLOWED_ACE_TYPE) { error=ERROR_ACCESS_DENIED; break; }
        ACCESS_ALLOWED_ACE *ace=(ACCESS_ALLOWED_ACE *)raw;
        if ((ace->Mask&write) && !lr_trusted_principal((PSID)&ace->SidStart,system_root)) error=ERROR_ACCESS_DENIED;
    }
    LocalFree(sd);
    return error;
}

#define LR_FULL_WRITE_MASK (GENERIC_ALL|GENERIC_WRITE|DELETE|WRITE_DAC|WRITE_OWNER \
    |FILE_WRITE_DATA|FILE_APPEND_DATA|FILE_WRITE_EA|FILE_WRITE_ATTRIBUTES|FILE_DELETE_CHILD)
#define LR_ANCESTOR_MASK (GENERIC_ALL|GENERIC_WRITE|DELETE|WRITE_DAC|WRITE_OWNER \
    |FILE_DELETE_CHILD|FILE_WRITE_ATTRIBUTES)

static inline DWORD protected_file(wchar_t *path,BOOL directory) {
    return lr_check_file(path,directory,FALSE,LR_FULL_WRITE_MASK);
}

static inline DWORD lr_install_root(wchar_t root[MAX_PATH]) {
    if (FAILED(SHGetFolderPathW(NULL,CSIDL_PROGRAM_FILES,NULL,SHGFP_TYPE_CURRENT,root)))
        return ERROR_PATH_NOT_FOUND;
    DWORD error=lr_check_file(root,TRUE,TRUE,LR_FULL_WRITE_MASK);
    if (error) return error;
    wchar_t parent[MAX_PATH];
    if (wcslen(root)>=MAX_PATH) return ERROR_FILENAME_EXCED_RANGE;
    wcscpy(parent,root);
    for (;;) {
        int step=lr_parent_step(parent);
        if (step<0) return ERROR_INVALID_NAME;
        if (!step) return NO_ERROR;
        /* Sibling creation does not replace an existing protected child.
         * The TrustedInstaller exception remains exclusive to Program Files. */
        error=lr_check_file(parent,TRUE,FALSE,LR_ANCESTOR_MASK);
        if (error) return error;
    }
}

/* Use the machine's known Program Files location, not environment or INI.
 * Fail closed on unexpected ownership, DACL or reparse attributes. */
static inline DWORD lr_protected_paths(wchar_t dir[MAX_PATH],wchar_t exe[MAX_PATH],
        wchar_t helper[MAX_PATH]) {
    wchar_t root[MAX_PATH];
    DWORD error=lr_install_root(root);
    if (error) return error;
    if (swprintf(dir,MAX_PATH,L"%ls\\%ls",root,LR_DIRECTORY)<0
            || swprintf(exe,MAX_PATH,L"%ls\\%ls",dir,LR_BINARY)<0
            || swprintf(helper,MAX_PATH,L"%ls\\%ls",dir,LR_SETUP)<0)
        return ERROR_FILENAME_EXCED_RANGE;
    error=protected_file(dir,TRUE);
    if (!error) error=protected_file(exe,FALSE);
    if (!error) error=protected_file(helper,FALSE);
    return error;
}
#endif
