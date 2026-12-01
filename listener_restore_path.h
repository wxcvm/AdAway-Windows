#ifndef ADBLOCK_LISTENER_RESTORE_PATH_H
#define ADBLOCK_LISTENER_RESTORE_PATH_H
#include "listener_restore_config.h"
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
static inline DWORD protected_file(wchar_t *path,BOOL directory) {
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

/* Use the machine's known Program Files location, not environment or INI.
 * Fail closed on unexpected ownership, DACL or reparse attributes. */
static inline DWORD lr_protected_paths(wchar_t dir[MAX_PATH],wchar_t exe[MAX_PATH],
        wchar_t helper[MAX_PATH]) {
    wchar_t root[MAX_PATH];
    if (FAILED(SHGetFolderPathW(NULL,CSIDL_PROGRAM_FILES,NULL,SHGFP_TYPE_CURRENT,root)))
        return ERROR_PATH_NOT_FOUND;
    if (swprintf(dir,MAX_PATH,L"%ls\\%ls",root,LR_DIRECTORY)<0
            || swprintf(exe,MAX_PATH,L"%ls\\%ls",dir,LR_BINARY)<0
            || swprintf(helper,MAX_PATH,L"%ls\\%ls",dir,LR_SETUP)<0)
        return ERROR_FILENAME_EXCED_RANGE;
    DWORD attrs=GetFileAttributesW(root);
    if (attrs==INVALID_FILE_ATTRIBUTES) return GetLastError();
    if (!(attrs&FILE_ATTRIBUTE_DIRECTORY) || (attrs&FILE_ATTRIBUTE_REPARSE_POINT))
        return ERROR_ACCESS_DENIED;
    DWORD error=protected_file(dir,TRUE);
    if (!error) error=protected_file(exe,FALSE);
    if (!error) error=protected_file(helper,FALSE);
    return error;
}
#endif
