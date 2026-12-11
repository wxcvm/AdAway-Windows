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

/* TrustedInstaller remains a permitted writer only on Program Files.
 * Its exact service SID also identifies a stock Windows volume root owner. */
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

/* Diagnostics identify the failing policy without printing local paths, account
 * names or machine-specific SIDs. They never contribute to authorization. */
static inline const wchar_t *lr_principal_label(PSID sid) {
    if (!sid) return L"none";
    if (IsWellKnownSid(sid,WinBuiltinUsersSid)) return L"builtin-users";
    if (IsWellKnownSid(sid,WinAuthenticatedUserSid)) return L"authenticated-users";
    if (IsWellKnownSid(sid,WinWorldSid)) return L"everyone";
    if (lr_trusted_principal(sid,TRUE) && !trusted_sid(sid)) return L"trusted-installer";
    return L"other";
}

#define LR_FULL_WRITE_MASK (GENERIC_ALL|GENERIC_WRITE|DELETE|WRITE_DAC|WRITE_OWNER \
    |FILE_WRITE_DATA|FILE_APPEND_DATA|FILE_WRITE_EA|FILE_WRITE_ATTRIBUTES|FILE_DELETE_CHILD)
#define LR_ANCESTOR_MASK (GENERIC_ALL|GENERIC_WRITE|DELETE|WRITE_DAC|WRITE_OWNER \
    |FILE_DELETE_CHILD|FILE_WRITE_ATTRIBUTES)

enum lr_acl_site { LR_APP_PATH, LR_PROGRAM_FILES, LR_INSTALL_ANCESTOR };

static inline BOOL lr_is_drive_root(const wchar_t *path) {
    return path && ((path[0]>=L'A' && path[0]<=L'Z') || (path[0]>=L'a' && path[0]<=L'z'))
        && path[1]==L':' && path[2]==L'\\' && path[3]==L'\0';
}

/* Check ownership separately from DACL grants. A Windows system volume can
 * be owned by TrustedInstaller; no new affirmative write grant is trusted. */
static inline DWORD lr_check_acl(const wchar_t *path,BOOL directory,enum lr_acl_site site,
        PSID owner,PACL acl) {
    BOOL program_files=site==LR_PROGRAM_FILES;
    BOOL ancestor=site==LR_INSTALL_ANCESTOR;
    BOOL volume_root=ancestor && directory && lr_is_drive_root(path);
    const wchar_t *scope=program_files ? L"program-files"
        : volume_root ? L"volume-root" : ancestor ? L"ancestor"
        : directory ? L"app-directory" : L"app-file";
    DWORD write=ancestor ? LR_ANCESTOR_MASK : LR_FULL_WRITE_MASK;
    DWORD error=NO_ERROR;
    if (!owner || !lr_trusted_principal(owner,program_files || volume_root) || !acl) {
        fwprintf(stderr,L"listener ACL stage=%ls reason=%ls role=%ls\n",scope,
            !acl ? L"no-dacl" : L"owner",lr_principal_label(owner));
        error=ERROR_ACCESS_DENIED;
    }
    for (DWORD i=0;!error && i<acl->AceCount;i++) {
        void *raw=NULL;
        if (!GetAce(acl,i,&raw)) { error=GetLastError(); break; }
        ACE_HEADER *header=(ACE_HEADER *)raw;
        if (header->AceFlags&INHERIT_ONLY_ACE) continue;
        if (header->AceType==ACCESS_DENIED_ACE_TYPE) continue;
        if (header->AceType!=ACCESS_ALLOWED_ACE_TYPE) {
            fwprintf(stderr,L"listener ACL stage=%ls reason=ace-type type=%u\n",scope,
                (unsigned)header->AceType);
            error=ERROR_ACCESS_DENIED; break;
        }
        ACCESS_ALLOWED_ACE *ace=(ACCESS_ALLOWED_ACE *)raw;
        if ((ace->Mask&write) && !lr_trusted_principal((PSID)&ace->SidStart,program_files)) {
            fwprintf(stderr,L"listener ACL stage=%ls reason=write role=%ls mask=0x%08lx blocked=0x%08lx\n",
                scope,lr_principal_label((PSID)&ace->SidStart),
                (unsigned long)ace->Mask,(unsigned long)(ace->Mask&write));
            error=ERROR_ACCESS_DENIED;
        }
    }
    return error;
}

static inline DWORD lr_check_file(wchar_t *path,BOOL directory,enum lr_acl_site site) {
    DWORD attrs=GetFileAttributesW(path);
    if (attrs==INVALID_FILE_ATTRIBUTES) return GetLastError();
    if ((attrs&FILE_ATTRIBUTE_REPARSE_POINT)
            || (!!(attrs&FILE_ATTRIBUTE_DIRECTORY)!=!!directory))
        return ERROR_ACCESS_DENIED;
    PSID owner=NULL; PACL acl=NULL; PSECURITY_DESCRIPTOR sd=NULL;
    DWORD error=GetNamedSecurityInfoW(path,SE_FILE_OBJECT,
        OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,&owner,NULL,&acl,NULL,&sd);
    if (!error) {
        error=lr_check_acl(path,directory,site,owner,acl);
        LocalFree(sd);
    }
    return error;
}

static inline DWORD protected_file(wchar_t *path,BOOL directory) {
    return lr_check_file(path,directory,LR_APP_PATH);
}

static inline DWORD lr_install_root(wchar_t root[MAX_PATH]) {
    if (FAILED(SHGetFolderPathW(NULL,CSIDL_PROGRAM_FILES,NULL,SHGFP_TYPE_CURRENT,root)))
        return ERROR_PATH_NOT_FOUND;
    DWORD error=lr_check_file(root,TRUE,LR_PROGRAM_FILES);
    if (error) return error;
    wchar_t parent[MAX_PATH];
    if (wcslen(root)>=MAX_PATH) return ERROR_FILENAME_EXCED_RANGE;
    wcscpy(parent,root);
    for (;;) {
        int step=lr_parent_step(parent);
        if (step<0) return ERROR_INVALID_NAME;
        if (!step) return NO_ERROR;
        /* Sibling creation does not replace an existing protected child.
         * Every ancestor is still checked for write grants and reparse points. */
        error=lr_check_file(parent,TRUE,LR_INSTALL_ANCESTOR);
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
