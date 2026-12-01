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
    if (IsWellKnownSid(sid,WinLocalSystemSid)
            || IsWellKnownSid(sid,WinBuiltinAdministratorsSid)) return TRUE;
    /* Windows servicing may own the machine Program Files root. Match the
     * fixed TrustedInstaller SID, not a localized account name. */
    PSID installer=NULL;
    if (!ConvertStringSidToSidW(L"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",&installer))
        return FALSE;
    BOOL equal=EqualSid(sid,installer);
    LocalFree(installer);
    return equal;
}

/* Fail closed on unexpected writable principals or unsupported ACE types.
 * Inherit-only entries do not grant access to this object. */
static inline DWORD protected_file_mask(wchar_t *path,BOOL directory,DWORD write) {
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
        if ((ace->Mask&write) && !trusted_sid((PSID)&ace->SidStart)) error=ERROR_ACCESS_DENIED;
    }
    LocalFree(sd);
    return error;
}

static inline DWORD protected_file(wchar_t *path,BOOL directory) {
    return protected_file_mask(path,directory,GENERIC_ALL|GENERIC_WRITE|DELETE|WRITE_DAC|WRITE_OWNER
        |FILE_WRITE_DATA|FILE_APPEND_DATA|FILE_WRITE_EA|FILE_WRITE_ATTRIBUTES|FILE_DELETE_CHILD);
}

/* Existing ancestors must not grant untrusted replacement of a child or
 * control of the ancestor ACL. A drive root may legitimately permit creation
 * of new sibling directories, which does not grant deletion of Program Files. */
static inline DWORD lr_protected_ancestors(const wchar_t *root) {
    wchar_t parent[MAX_PATH];
    if (wcslen(root)>=MAX_PATH || root[1]!=L':' || root[2]!=L'\\') return ERROR_ACCESS_DENIED;
    wcscpy(parent,root);
    DWORD error=protected_file(parent,TRUE);
    if (error) return error;
    while (wcslen(parent)>3) {
        wchar_t *last=wcsrchr(parent,L'\\');
        if (!last || last<parent+2) return ERROR_INVALID_DATA;
        if (last==parent+2) last[1]=0;
        else *last=0;
        error=protected_file_mask(parent,TRUE,GENERIC_ALL|GENERIC_WRITE|DELETE|WRITE_DAC|WRITE_OWNER
            |FILE_DELETE_CHILD|FILE_WRITE_ATTRIBUTES);
        if (error) return error;
    }
    return NO_ERROR;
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
    DWORD error=lr_protected_ancestors(root);
    if (!error) error=protected_file(dir,TRUE);
    if (!error) error=protected_file(exe,FALSE);
    if (!error) error=protected_file(helper,FALSE);
    return error;
}
#endif
