#include "restart_win32.h"
#include <stdlib.h>
#include <wchar.h>
#include <stdint.h>
#include <string.h>

static bool append(wchar_t *out, size_t *used, wchar_t c) {
    if (*used >= RESTART_COMMAND_CAPACITY-1) return false;
    out[(*used)++]=c; out[*used]=0; return true;
}
/* Windows CRT argv quoting: trailing backslashes must be doubled inside quotes. */
static bool quote(wchar_t *out,size_t *used,const wchar_t *arg) {
    if (!append(out,used,L'"')) return false;
    for (;;) {
        size_t slashes=0;
        while (*arg==L'\\') { ++slashes; ++arg; }
        size_t count=(*arg==L'"' || !*arg) ? slashes*2 : slashes;
        while (count--) if (!append(out,used,L'\\')) return false;
        if (!*arg) break;
        if (*arg==L'"' && !append(out,used,L'\\')) return false;
        if (!append(out,used,*arg++)) return false;
    }
    return append(out,used,L'"');
}
DWORD restart_prepare(const char *resources,bool minimized,struct restart_command **out) {
    if (!out || !resources) return ERROR_INVALID_PARAMETER;
    *out=NULL;
    int count=MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,resources,-1,NULL,0);
    if (!count) return GetLastError();
    wchar_t *path=calloc((size_t)count,sizeof(*path));
    struct restart_command *command=calloc(1,sizeof(*command));
    if (!path || !command) { free(path); free(command); return ERROR_NOT_ENOUGH_MEMORY; }
    DWORD error=ERROR_SUCCESS;
    DWORD length=GetModuleFileNameW(NULL,command->executable,RESTART_COMMAND_CAPACITY);
    if (!length || length>=RESTART_COMMAND_CAPACITY) error=length ? ERROR_INSUFFICIENT_BUFFER : GetLastError();
    if (!error && !MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,resources,-1,path,count)) error=GetLastError();
    size_t used=0;
    if (!error && !quote(command->command,&used,command->executable)) error=ERROR_INSUFFICIENT_BUFFER;
    const wchar_t *option=L" --resources ";
    while (!error && *option) if (!append(command->command,&used,*option++)) error=ERROR_INSUFFICIENT_BUFFER;
    if (!error && !quote(command->command,&used,path)) error=ERROR_INSUFFICIENT_BUFFER;
    option=minimized ? L" --minimized" : L"";
    while (!error && *option) if (!append(command->command,&used,*option++)) error=ERROR_INSUFFICIENT_BUFFER;
    free(path);
    if (error) free(command); else *out=command;
    return error;
}
#define RESTART_WAIT_ARG "--adblock-restart-parent-handle"
#define RESTART_WAIT_ARG_W L" --adblock-restart-parent-handle "

DWORD restart_wait_parent(int *argc, char **argv) {
    if (!argc || !argv || *argc < 1) return ERROR_INVALID_PARAMETER;
    int flag = -1;
    for (int i = 1; i < *argc; ++i) {
        if (!strcmp(argv[i], RESTART_WAIT_ARG)) {
            if (flag != -1) return ERROR_INVALID_PARAMETER;
            flag = i;
        }
    }
    if (flag == -1) return ERROR_SUCCESS; /* normal launch */
    if (flag != *argc - 2) return ERROR_INVALID_PARAMETER;
    uintptr_t value = 0;
    const char *text = argv[flag+1];
    if (!text || !*text) return ERROR_INVALID_PARAMETER;
    for (; *text; ++text) {
        if (*text < '0' || *text > '9') return ERROR_INVALID_PARAMETER;
        unsigned digit = (unsigned)(*text-'0');
        if (value > (UINTPTR_MAX-digit)/10u) return ERROR_INVALID_PARAMETER;
        value = value*10u+digit;
    }
    if (!value || value == UINTPTR_MAX) return ERROR_INVALID_HANDLE;
    HANDLE parent = (HANDLE)value;
    DWORD parent_pid = GetProcessId(parent);
    if (!parent_pid || parent_pid == GetCurrentProcessId()) return ERROR_INVALID_HANDLE;
    DWORD wait = WaitForSingleObject(parent, 0);
    if (wait == WAIT_TIMEOUT) {
        /* The duplicated handle identifies the real parent, not a PID that
           might be recycled while the successor is starting. Validate the
           executable while it is alive; an already exited process is safe
           to proceed past because it no longer holds resource guards. */
        wchar_t own[MAX_PATH], old[MAX_PATH];
        DWORD own_size = GetModuleFileNameW(NULL, own, MAX_PATH);
        DWORD old_size = MAX_PATH;
        if (!own_size || own_size >= MAX_PATH ||
            !QueryFullProcessImageNameW(parent, 0, old, &old_size)) {
            DWORD query_error = GetLastError();
            /* The parent can exit concurrently with the image query. */
            if (WaitForSingleObject(parent,0) != WAIT_OBJECT_0) {
                CloseHandle(parent);
                return query_error ? query_error : ERROR_INVALID_HANDLE;
            }
        } else if (CompareStringOrdinal(own,(int)own_size,old,(int)old_size,TRUE) != CSTR_EQUAL) {
            CloseHandle(parent);
            return ERROR_INVALID_PARAMETER;
        }
        wait = WaitForSingleObject(parent, 30000);
    }
    DWORD error = wait == WAIT_OBJECT_0 ? ERROR_SUCCESS :
        wait == WAIT_TIMEOUT ? ERROR_TIMEOUT : GetLastError();
    CloseHandle(parent);
    if (!error) { *argc = flag; argv[flag] = NULL; }
    return error;
}

DWORD restart_launch(struct restart_command *command,DWORD *child_pid) {
    if (child_pid) *child_pid=0;
    if (!command || !command->executable[0] || !command->command[0]) return ERROR_INVALID_PARAMETER;
    /* Duplicate a real waitable process handle, not the current-process
       pseudo handle. Only this explicitly selected handle is inherited:
       never inherit the resource lock, singleton, sockets or other handles. */
    HANDLE self = GetCurrentProcess(), parent_wait = NULL;
    if (!DuplicateHandle(self,self,self,&parent_wait,SYNCHRONIZE|PROCESS_QUERY_LIMITED_INFORMATION,TRUE,0))
        return GetLastError();
    wchar_t *line = calloc(RESTART_COMMAND_CAPACITY,sizeof(*line));
    DWORD error = ERROR_SUCCESS;
    if (!line) error=ERROR_NOT_ENOUGH_MEMORY;
    if (!error) {
        int n=swprintf(line,RESTART_COMMAND_CAPACITY,L"%ls%ls%llu",
                       command->command,RESTART_WAIT_ARG_W,(unsigned long long)(uintptr_t)parent_wait);
        if (n < 0 || n >= RESTART_COMMAND_CAPACITY) error=ERROR_INSUFFICIENT_BUFFER;
    }
    SIZE_T bytes=0;
    STARTUPINFOEXW startup;
    PROCESS_INFORMATION process;
    ZeroMemory(&startup,sizeof(startup)); ZeroMemory(&process,sizeof(process));
    startup.StartupInfo.cb=sizeof(startup);
    startup.StartupInfo.dwFlags=STARTF_USESHOWWINDOW;
    startup.StartupInfo.wShowWindow=SW_SHOWNORMAL;
    bool attributes_initialized=false;
    if (!error) {
        InitializeProcThreadAttributeList(NULL,1,0,&bytes);
        if (!bytes) error=GetLastError();
        else {
            startup.lpAttributeList=malloc(bytes);
            if (!startup.lpAttributeList) error=ERROR_NOT_ENOUGH_MEMORY;
            else if (!InitializeProcThreadAttributeList(startup.lpAttributeList,1,0,&bytes)) error=GetLastError();
            else attributes_initialized=true;
        }
    }
    if (!error && !UpdateProcThreadAttribute(startup.lpAttributeList,0,PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                                             &parent_wait,sizeof(parent_wait),NULL,NULL)) error=GetLastError();
    if (!error && !CreateProcessW(command->executable,line,NULL,NULL,TRUE,EXTENDED_STARTUPINFO_PRESENT,
                                  NULL,NULL,&startup.StartupInfo,&process)) error=GetLastError();
    if (attributes_initialized) DeleteProcThreadAttributeList(startup.lpAttributeList);
    free(startup.lpAttributeList);
    free(line);
    CloseHandle(parent_wait);
    if (error) return error; /* old process still holds its guards */
    CloseHandle(process.hThread);
    DWORD wait=WaitForSingleObject(process.hProcess,1000);
    error=wait==WAIT_OBJECT_0 ? ERROR_PROCESS_ABORTED : wait==WAIT_FAILED ? GetLastError() : ERROR_SUCCESS;
    if (!error && child_pid) *child_pid=process.dwProcessId;
    CloseHandle(process.hProcess);
    return error;
}
