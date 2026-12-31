/* Real processes, named mutex and actual exclusive resource file reproduce
 * the old restart race. All files stay inside this disposable CI fixture. */
#include "restart_win32.h"
#include "resource_owner_win32.h"
#include <shellapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"FAIL line %d: %s (win=%lu)\n",__LINE__,#x,(unsigned long)GetLastError()); exit(1); } } while (0)
static const wchar_t *resource=L"D:\\AdAway test\\参数 & [x]\\";
static const wchar_t *guard=L"Local\\AdAwayRestartRegression";
static const char prefix[]="restart-resource-fixture-";
static DWORD spawn(struct restart_command *command) {
    STARTUPINFOW startup; PROCESS_INFORMATION process;
    ZeroMemory(&startup,sizeof(startup)); ZeroMemory(&process,sizeof(process)); startup.cb=sizeof(startup);
    CHECK(CreateProcessW(command->executable,command->command,NULL,NULL,FALSE,0,NULL,NULL,&startup,&process));
    CloseHandle(process.hThread); CHECK(WaitForSingleObject(process.hProcess,10000)==WAIT_OBJECT_0);
    DWORD code=0; CHECK(GetExitCodeProcess(process.hProcess,&code)); CloseHandle(process.hProcess); return code;
}
static char *fixture_path(const wchar_t *wide,char path[MAX_PATH]) {
    CHECK(WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,wide,-1,path,MAX_PATH,NULL,NULL));
    CHECK(!strncmp(path,prefix,sizeof(prefix)-1));
    const char *tail=path+sizeof(prefix)-1;
    CHECK(*tail);
    for (;*tail;++tail) CHECK(*tail>='0' && *tail<='9');
    return path;
}
static void path_name(char dst[MAX_PATH],const char *path,const char *suffix) {
    int n=snprintf(dst,MAX_PATH,"%s%s",path,suffix);
    CHECK(n>0 && n<MAX_PATH);
}
static int successor(const wchar_t *path_w,bool waited) {
    HANDLE owner=INVALID_HANDLE_VALUE;
    char path[MAX_PATH];
    if (wcscmp(path_w,resource)) {
        /* Resource acquisition precedes all writes, as in production. */
        owner=resource_owner_acquire(fixture_path(path_w,path));
        if (owner==INVALID_HANDLE_VALUE) {
            CHECK(GetLastError()==ERROR_SHARING_VIOLATION && !waited);
            return 43;
        }
    }
    HANDLE single=CreateMutexW(NULL,FALSE,guard); CHECK(single);
    if (GetLastError()==ERROR_ALREADY_EXISTS) {
        CloseHandle(single);
        if (owner!=INVALID_HANDLE_VALUE) CloseHandle(owner);
        return 42;
    }
    if (owner!=INVALID_HANDLE_VALUE) {
        CHECK(waited); /* a successful real succession must have waited */
        char proof[MAX_PATH]; path_name(proof,path,"/success.txt");
        FILE *f=fopen(proof,"wb"); CHECK(f);
        CHECK(fprintf(f,"%lu\n",(unsigned long)GetCurrentProcessId())>0 && !fclose(f));
        /* Child still holds both locks until exit, giving parent test time
           to observe it. No inherited resource handle may defeat reopening. */
    }
    Sleep(2500);
    CloseHandle(single);
    if (owner!=INVALID_HANDLE_VALUE) CloseHandle(owner);
    return 0;
}
static int worker(const wchar_t *path_w) {
    char path[MAX_PATH]; fixture_path(path_w,path);
    HANDLE single=CreateMutexW(NULL,FALSE,guard); CHECK(single && GetLastError()!=ERROR_ALREADY_EXISTS);
    HANDLE owner=resource_owner_acquire(path); CHECK(owner!=INVALID_HANDLE_VALUE);
    struct restart_command *command=NULL;
    CHECK(!restart_prepare(path,false,&command));
    CHECK(spawn(command)==43); /* actual previous ordering: resource locked */
    free(command);
    CHECK(!restart_prepare(path,false,&command));
    wcscpy(command->executable,L"Z:\\AdAway-nonexistent-restart-fixture.exe");
    DWORD child=999; CHECK(restart_launch(command,&child)!=ERROR_SUCCESS && !child);
    free(command);
    /* A creation failure may not release either guard. */
    CHECK(resource_owner_acquire(path)==INVALID_HANDLE_VALUE && GetLastError()==ERROR_SHARING_VIOLATION);
    HANDLE probe=CreateMutexW(NULL,FALSE,guard); CHECK(probe && GetLastError()==ERROR_ALREADY_EXISTS); CloseHandle(probe);
    CHECK(!restart_prepare(path,false,&command));
    CHECK(!restart_launch(command,&child) && child && child!=GetCurrentProcessId());
    free(command);
    /* Newly spawned successor waits: old worker still owns both guards.
       Do not close them sooner than process exit. */
    CHECK(resource_owner_acquire(path)==INVALID_HANDLE_VALUE && GetLastError()==ERROR_SHARING_VIOLATION);
    probe=CreateMutexW(NULL,FALSE,guard); CHECK(probe && GetLastError()==ERROR_ALREADY_EXISTS); CloseHandle(probe);
    char proof[MAX_PATH]; path_name(proof,path,"/success.txt");
    CHECK(GetFileAttributesA(proof)==INVALID_FILE_ATTRIBUTES);
    char pidfile[MAX_PATH]; path_name(pidfile,path,"-pid.txt");
    FILE *f=fopen(pidfile,"wb"); CHECK(f);
    CHECK(fprintf(f,"%lu\n",(unsigned long)child)>0 && !fclose(f));
    /* Deliberately keep both guards open: Windows releases them when this
       worker really exits, exactly as the production server does. */
    return 0;
}
int main(int argc,char **argv) {
    int before=argc;
    CHECK(!restart_wait_parent(&argc,argv));
    bool waited=argc!=before;
    int wide_argc=0; wchar_t **wide=CommandLineToArgvW(GetCommandLineW(),&wide_argc); CHECK(wide);
    CHECK(wide_argc==before);
    if (argc>1) {
        CHECK(argc==3);
        int result;
        if (!wcscmp(wide[1],L"--restart-fixture-worker")) { CHECK(!waited); result=worker(wide[2]); }
        else { CHECK(!wcscmp(wide[1],L"--resources")); result=successor(wide[2],waited); }
        LocalFree(wide); return result;
    }
    LocalFree(wide);
    char utf8[1024]; CHECK(WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,resource,-1,utf8,sizeof(utf8),NULL,NULL));
    struct restart_command *command=NULL;
    CHECK(!restart_prepare(utf8,false,&command));
    HANDLE single=CreateMutexW(NULL,FALSE,guard); CHECK(single && GetLastError()!=ERROR_ALREADY_EXISTS);
    /* Preserve original mutex/UTF8/trailing-backslash regression. */
    CHECK(spawn(command)==42); free(command);
    struct restart_command *invalid=NULL; CHECK(restart_prepare("\xff",false,&invalid)==ERROR_NO_UNICODE_TRANSLATION && !invalid);
    HANDLE probe=OpenMutexW(SYNCHRONIZE,FALSE,guard); CHECK(probe); CloseHandle(probe);
    CHECK(!restart_prepare(utf8,true,&command));
    wide=CommandLineToArgvW(command->command,&wide_argc);
    CHECK(wide && wide_argc==4 && !wcscmp(wide[2],resource) && !wcscmp(wide[3],L"--minimized"));
    LocalFree(wide); free(command);
    CloseHandle(single);

    /* The internal wait argument cannot accept missing/duplicated flags,
       non-numeric/overflowing/invalid handles, or a current-process handle. */
    int n=2; char *missing[]={"test","--adblock-restart-parent-handle",NULL};
    CHECK(restart_wait_parent(&n,missing)==ERROR_INVALID_PARAMETER);
    n=3; char *bad[]={"test","--adblock-restart-parent-handle","NaN",NULL};
    CHECK(restart_wait_parent(&n,bad)==ERROR_INVALID_PARAMETER);
    n=3; char *overflow[]={"test","--adblock-restart-parent-handle","9999999999999999999999999999",NULL};
    CHECK(restart_wait_parent(&n,overflow)==ERROR_INVALID_PARAMETER);
    n=3; char *zero[]={"test","--adblock-restart-parent-handle","0",NULL};
    CHECK(restart_wait_parent(&n,zero)==ERROR_INVALID_HANDLE);

    /* Worker owns real resource lock and mutex; it creates a waiting child
       and then exits. The child must acquire both on its own. */
    char path[MAX_PATH];
    CHECK(snprintf(path,sizeof(path),"%s%lu",prefix,(unsigned long)GetCurrentProcessId())>0);
    CHECK(GetFileAttributesA(path)==INVALID_FILE_ATTRIBUTES);
    CHECK(!restart_prepare(path,false,&command));
    int written=swprintf(command->command,RESTART_COMMAND_CAPACITY,L"\"%ls\" --restart-fixture-worker %hs",command->executable,path);
    CHECK(written>0 && written<RESTART_COMMAND_CAPACITY);
    CHECK(spawn(command)==0); free(command);
    char pidfile[MAX_PATH]; path_name(pidfile,path,"-pid.txt");
    FILE *f=fopen(pidfile,"rb"); CHECK(f);
    unsigned long child=0; CHECK(fscanf(f,"%lu",&child)==1 && !fclose(f));
    HANDLE process=OpenProcess(SYNCHRONIZE|PROCESS_QUERY_LIMITED_INFORMATION,FALSE,(DWORD)child); CHECK(process);
    CHECK(WaitForSingleObject(process,8000)==WAIT_OBJECT_0);
    DWORD code=99; CHECK(GetExitCodeProcess(process,&code) && !code); CloseHandle(process);
    char proof[MAX_PATH],lock[MAX_PATH]; path_name(proof,path,"/success.txt"); path_name(lock,path,"/.adblock-resource-owner.lock");
    f=fopen(proof,"rb"); CHECK(f);
    unsigned long confirmed=0; CHECK(fscanf(f,"%lu",&confirmed)==1 && confirmed==child && !fclose(f));
    HANDLE reopened=resource_owner_acquire(path); CHECK(reopened!=INVALID_HANDLE_VALUE && CloseHandle(reopened));
    CHECK(DeleteFileA(proof) && DeleteFileA(pidfile) && DeleteFileA(lock) && RemoveDirectoryA(path));
    FILE *evidence=fopen("restart-process-results.json","wb"); CHECK(evidence);
    CHECK(fputs("{\"passed\":true,\"baselineChildRejectedHeldGuard\":42,\"baselineResourceLockRejected\":43,\"newPidAcquiredReleasedGuard\":true,\"oldGuardsHeldUntilProcessExit\":true,\"resourceLockReacquiredBySuccessor\":true,\"utf8TrailingBackslashRoundTrip\":true,\"invalidUtf8RetainsGuard\":true,\"launchFailureReported\":true,\"launchFailureRetainsBothGuards\":true,\"hostNetworkChanges\":false}\n",evidence)>=0); CHECK(!fclose(evidence));
    puts("PASS: actual mutex and resource lock reject old ordering; successor waits for real parent exit, acquires both; failed creation preserves both guards; UTF8 quoting intact"); return 0;
}
