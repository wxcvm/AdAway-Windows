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

static inline DWORD lr_check_file(wchar_t *path,BOOL directory,BOOL system_root,DWORD write,
        const wchar_t *scope) {
    DWORD attrs=GetFileAttributesW(path);
    if (attrs==INVALID_FILE_ATTRIBUTES) return GetLastError();
    if ((attrs&FILE_ATTRIBUTE_REPARSE_POINT)
            || (!!(attrs&FILE_ATTRIBUTE_DIRECTORY)!=!!directory))
        return ERROR_ACCESS_DENIED;
    PSID owner=NULL; PACL acl=NULL; PSECURITY_DESCRIPTOR sd=NULL;
    DWORD error=GetNamedSecurityInfoW(path,SE_FILE_OBJECT,
        OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,&owner,NULL,&acl,NULL,&sd);
    if (error) return error;
    if (!owner || !lr_trusted_principal(owner,system_root) || !acl) {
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
        if ((ace->Mask&write) && !lr_trusted_principal((PSID)&ace->SidStart,system_root)) {
            fwprintf(stderr,L"listener ACL stage=%ls reason=write role=%ls mask=0x%08lx blocked=0x%08lx\n",
                scope,lr_principal_label((PSID)&ace->SidStart),
                (unsigned long)ace->Mask,(unsigned long)(ace->Mask&write));
            error=ERROR_ACCESS_DENIED;
        }
    }
    LocalFree(sd);
    return error;
}

#define LR_FULL_WRITE_MASK (GENERIC_ALL|GENERIC_WRITE|DELETE|WRITE_DAC|WRITE_OWNER \
    |FILE_WRITE_DATA|FILE_APPEND_DATA|FILE_WRITE_EA|FILE_WRITE_ATTRIBUTES|FILE_DELETE_CHILD)
#define LR_ANCESTOR_MASK (GENERIC_ALL|GENERIC_WRITE|DELETE|WRITE_DAC|WRITE_OWNER \
    |FILE_DELETE_CHILD|FILE_WRITE_ATTRIBUTES)

static inline DWORD protected_file(wchar_t *path,BOOL directory) {
    return lr_check_file(path,directory,FALSE,LR_FULL_WRITE_MASK,directory ? L"app-directory" : L"app-file");
}

static inline DWORD lr_install_root(wchar_t root[MAX_PATH]) {
    if (FAILED(SHGetFolderPathW(NULL,CSIDL_PROGRAM_FILES,NULL,SHGFP_TYPE_CURRENT,root)))
        return ERROR_PATH_NOT_FOUND;
    DWORD error=lr_check_file(root,TRUE,TRUE,LR_FULL_WRITE_MASK,L"program-files");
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
        error=lr_check_file(parent,TRUE,FALSE,LR_ANCESTOR_MASK,parent[3] ? L"ancestor" : L"volume-root");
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
