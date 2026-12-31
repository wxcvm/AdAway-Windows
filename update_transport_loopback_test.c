/* Actual WinHTTP transfer to a disposable HTTP proxy/fixture on loopback.
 * The proxy is only a responder; it never forwards a byte to a real origin. */
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <assert.h>
#include <stdarg.h>
#include "update_win32.c"

/* This executable supplies only synthetic URL/proxy values. Preserve the
 * production numerical stage diagnostics instead of hiding the failure
 * behind the final combined assertion. */
void win32_log_line(const char *format, ...) {
    va_list args;
    va_start(args,format);
    vfprintf(stderr,format,args);
    va_end(args);
    fputc('\n',stderr);
}

struct loop_fixture {
    SOCKET listener;
    char request[2048];
    DWORD reply;
    const char *response;
};
static DWORD WINAPI serve_once(LPVOID opaque) {
    struct loop_fixture *f=opaque;
    fd_set readfds; FD_ZERO(&readfds); FD_SET(f->listener,&readfds);
    struct timeval timeout={10,0};
    if (select(0,&readfds,NULL,NULL,&timeout)!=1) return 1;
    SOCKET client=accept(f->listener,NULL,NULL);
    if (client==INVALID_SOCKET) return 2;
    DWORD ms=5000;
    setsockopt(client,SOL_SOCKET,SO_RCVTIMEO,(const char *)&ms,sizeof(ms));
    size_t n=0;
    while (n+1<sizeof(f->request) && !strstr(f->request,"\r\n\r\n")) {
        int got=recv(client,f->request+n,(int)(sizeof(f->request)-1-n),0);
        if (got<=0) break;
        n+=(size_t)got; f->request[n]=0;
    }
    const char reply[]="HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nfixture";
    const char *data=f->response ? f->response : reply;
    unsigned left=(unsigned)strlen(data);
    while (left) {
        int sent=send(client,data,(int)left,0);
        if (sent<=0) break;
        data+=sent; left-=(unsigned)sent;
    }
    closesocket(client);
    f->reply=left==0;
    return f->reply ? 0 : 3;
}
/* Two distinct ephemeral listeners, both owned by this disposable test.
 * The origin guard records any direct connection. It never forwards data,
 * so a real proxy reply cannot be mistaken for a direct response. */
static SOCKET loop_listener(unsigned *port) {
    SOCKET listener=socket(AF_INET,SOCK_STREAM,IPPROTO_TCP);
    assert(listener!=INVALID_SOCKET);
    BOOL exclusive=TRUE;
    assert(setsockopt(listener,SOL_SOCKET,SO_EXCLUSIVEADDRUSE,
                      (const char *)&exclusive,sizeof(exclusive))==0);
    SOCKADDR_IN addr={0}; addr.sin_family=AF_INET;
    addr.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
    assert(bind(listener,(SOCKADDR *)&addr,sizeof(addr))==0);
    int size=sizeof(addr);
    assert(getsockname(listener,(SOCKADDR *)&addr,&size)==0);
    assert(listen(listener,4)==0);
    *port=(unsigned)ntohs(addr.sin_port);
    return listener;
}
struct origin_guard {
    SOCKET listener;
    HANDLE stop;
    volatile LONG direct_hits;
};
static DWORD WINAPI watch_origin(LPVOID opaque) {
    struct origin_guard *guard=opaque;
    while (WaitForSingleObject(guard->stop,0)==WAIT_TIMEOUT) {
        fd_set readfds; FD_ZERO(&readfds); FD_SET(guard->listener,&readfds);
        struct timeval timeout={0,100000};
        int ready=select(0,&readfds,NULL,NULL,&timeout);
        if (ready==SOCKET_ERROR) return 1;
        if (ready==1) {
            SOCKET client=accept(guard->listener,NULL,NULL);
            if (client==INVALID_SOCKET) return 2;
            InterlockedIncrement(&guard->direct_hits);
            closesocket(client);
        }
    }
    return 0;
}
int main(void) {
    WSADATA wsa; assert(WSAStartup(MAKEWORD(2,2),&wsa)==0);
    unsigned proxy_port=0, origin_port=0;
    struct loop_fixture f={0}; f.listener=loop_listener(&proxy_port);
    struct origin_guard guard={0}; guard.listener=loop_listener(&origin_port);
    assert(proxy_port && origin_port && proxy_port!=origin_port);
    guard.stop=CreateEventW(NULL,TRUE,FALSE,NULL);
    assert(guard.stop);
    HANDLE origin_thread=CreateThread(NULL,0,watch_origin,&guard,0,NULL);
    assert(origin_thread);
    wchar_t ini[MAX_PATH], tmp[MAX_PATH], file[MAX_PATH], proxy[64], url[128], local_url[128];
    assert(ini_path(ini,MAX_PATH));
    assert(GetFileAttributesW(ini)==INVALID_FILE_ATTRIBUTES);
    assert(GetTempPathW(MAX_PATH,tmp) && GetTempFileNameW(tmp,L"adb",0,file));
    assert(swprintf(proxy,64,L"127.0.0.1:%u",proxy_port)>0);
    /* The positive origin name cannot resolve to a real external host.
       The explicit HTTP proxy receives the absolute URI and responds itself.
       A separate live local origin remains available to detect any bypass. */
    assert(swprintf(url,128,L"http://lists.example.invalid:%u?route=fixture",origin_port)>0);
    assert(swprintf(local_url,128,L"http://127.0.0.1:%u?route=fixture",origin_port)>0);
    assert(WritePrivateProfileStringW(L"settings",L"proxy",proxy,ini));
    assert(WritePrivateProfileStringW(L"settings",L"mirror",L"https://unused.invalid",ini));
    /* Before even the proxy fixture begins serving, local targets must
       fail closed. Both proxy and origin sockets are live: neither should
       receive a connection. */
    assert(!adblock_http_download_bounded(local_url,file,1024,1500));
    fd_set pending; FD_ZERO(&pending); FD_SET(f.listener,&pending);
    struct timeval now={0,0};
    assert(select(0,&pending,NULL,NULL,&now)==0);
    assert(InterlockedCompareExchange(&guard.direct_hits,0,0)==0);
    HANDLE thread=CreateThread(NULL,0,serve_once,&f,0,NULL); assert(thread);
    int ok=adblock_http_download_bounded(url,file,1024,8000);
    assert(WaitForSingleObject(thread,12000)==WAIT_OBJECT_0);
    DWORD exit_code=0; assert(GetExitCodeThread(thread,&exit_code));
    CloseHandle(thread); closesocket(f.listener);
    LONG direct=InterlockedCompareExchange(&guard.direct_hits,0,0);
    fprintf(stderr,"fixture: download=%d proxy worker=%lu proxy reply=%lu direct hits=%ld request bytes=%zu\n",
            ok,(unsigned long)exit_code,(unsigned long)f.reply,(long)direct,strlen(f.request));
    assert(ok && exit_code==0 && f.reply && direct==0);
    char expected[128];
    assert(snprintf(expected,sizeof(expected),"GET http://lists.example.invalid:%u/?route=fixture HTTP/",origin_port)>0);
    assert(strstr(f.request,expected) == f.request);
    FILE *fp=_wfopen(file,L"rb"); char bytes[16]={0}; assert(fp);
    assert(fread(bytes,1,sizeof(bytes),fp)==7); fclose(fp);
    assert(!strcmp(bytes,"fixture"));
    /* A real proxy response attempts to redirect to the live guarded
       origin. The production redirect policy must reject it before following
       the Location, while preserving the successful original proxy hop. */
    struct loop_fixture redirect={0}; redirect.listener=loop_listener(&proxy_port);
    char redirect_response[256];
    assert(snprintf(redirect_response,sizeof(redirect_response),
                    "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:%u/private\r\n"
                    "Content-Length: 0\r\nConnection: close\r\n\r\n",origin_port)>0);
    redirect.response=redirect_response;
    assert(swprintf(proxy,64,L"127.0.0.1:%u",proxy_port)>0);
    assert(WritePrivateProfileStringW(L"settings",L"proxy",proxy,ini));
    thread=CreateThread(NULL,0,serve_once,&redirect,0,NULL); assert(thread);
    assert(!adblock_http_download_bounded(url,file,1024,5000));
    assert(WaitForSingleObject(thread,12000)==WAIT_OBJECT_0);
    assert(GetExitCodeThread(thread,&exit_code) && exit_code==0 && redirect.reply);
    CloseHandle(thread); closesocket(redirect.listener);
    assert(strstr(redirect.request,expected)==redirect.request);
    assert(InterlockedCompareExchange(&guard.direct_hits,0,0)==0);

    /* Keep the configured proxy port occupied by a non-listening socket to
     * prevent a different process from taking it during the fail-closed test. */
    SOCKET stopped=socket(AF_INET,SOCK_STREAM,IPPROTO_TCP);
    assert(stopped!=INVALID_SOCKET);
    BOOL exclusive=TRUE;
    assert(setsockopt(stopped,SOL_SOCKET,SO_EXCLUSIVEADDRUSE,
                      (const char *)&exclusive,sizeof(exclusive))==0);
    SOCKADDR_IN unavailable={0}; unavailable.sin_family=AF_INET;
    unavailable.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
    unavailable.sin_port=htons((u_short)proxy_port);
    /* The completed proxy connection may still be in TIME_WAIT on Windows.
     * If exclusive rebinding is unavailable, bind a different reserved port
     * before rewriting the test's explicit proxy. */
    if (bind(stopped,(SOCKADDR *)&unavailable,sizeof(unavailable))!=0) {
        unavailable.sin_port=0;
        assert(bind(stopped,(SOCKADDR *)&unavailable,sizeof(unavailable))==0);
        int size=sizeof(unavailable);
        assert(getsockname(stopped,(SOCKADDR *)&unavailable,&size)==0);
        assert(swprintf(proxy,64,L"127.0.0.1:%u",(unsigned)ntohs(unavailable.sin_port))>0);
        assert(WritePrivateProfileStringW(L"settings",L"proxy",proxy,ini));
    }
    /* A dead named route must neither reach the nonexistent positive
       destination directly nor contact the live local guarded origin. */
    assert(!adblock_http_download_bounded(url,file,1024,1500));
    assert(!adblock_http_download_bounded(local_url,file,1024,1500));
    assert(SetEvent(guard.stop));
    assert(WaitForSingleObject(origin_thread,5000)==WAIT_OBJECT_0);
    DWORD guard_code=0; assert(GetExitCodeThread(origin_thread,&guard_code));
    direct=InterlockedCompareExchange(&guard.direct_hits,0,0);
    fprintf(stderr,"fixture: fail-closed origin hits=%ld guard exit=%lu\n",(long)direct,(unsigned long)guard_code);
    assert(guard_code==0 && direct==0);
    CloseHandle(origin_thread); CloseHandle(guard.stop);
    closesocket(guard.listener); closesocket(stopped); WSACleanup();
    assert(DeleteFileW(ini) && DeleteFileW(file));
    puts("PASS: actual WinHTTP explicit proxy to reserved origin, subscription URL preservation, mirror isolation, complete output, local-target and redirect-to-local rejection, stopped-proxy fail-closed origin guard");
    return 0;
}
