/* Actual WinHTTP transfer to a disposable HTTP proxy/fixture on loopback.
 * The proxy is only a responder; it never forwards a byte to a real origin. */
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <assert.h>
#include "update_win32.c"

void win32_log_line(const char *format, ...) { (void)format; }

struct loop_fixture {
    SOCKET listener;
    char request[2048];
    DWORD reply;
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
    const char *data=reply;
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
int main(void) {
    WSADATA wsa; assert(WSAStartup(MAKEWORD(2,2),&wsa)==0);
    struct loop_fixture f={0}; f.listener=socket(AF_INET,SOCK_STREAM,IPPROTO_TCP);
    assert(f.listener!=INVALID_SOCKET);
    SOCKADDR_IN addr={0}; addr.sin_family=AF_INET; addr.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
    assert(bind(f.listener,(SOCKADDR *)&addr,sizeof(addr))==0);
    int size=sizeof(addr); assert(getsockname(f.listener,(SOCKADDR *)&addr,&size)==0);
    assert(listen(f.listener,1)==0);
    wchar_t ini[MAX_PATH], tmp[MAX_PATH], file[MAX_PATH], proxy[64];
    assert(ini_path(ini,MAX_PATH));
    assert(GetFileAttributesW(ini)==INVALID_FILE_ATTRIBUTES);
    assert(GetTempPathW(MAX_PATH,tmp) && GetTempFileNameW(tmp,L"adb",0,file));
    assert(swprintf(proxy,64,L"127.0.0.1:%u",(unsigned)ntohs(addr.sin_port))>0);
    assert(WritePrivateProfileStringW(L"settings",L"proxy",proxy,ini));
    assert(WritePrivateProfileStringW(L"settings",L"mirror",L"https://unused.invalid",ini));
    HANDLE thread=CreateThread(NULL,0,serve_once,&f,0,NULL); assert(thread);
    int ok=adblock_http_download_bounded(L"http://127.0.0.1:34567?route=fixture",file,1024,8000);
    assert(WaitForSingleObject(thread,12000)==WAIT_OBJECT_0);
    DWORD exit_code=0; assert(GetExitCodeThread(thread,&exit_code));
    CloseHandle(thread); closesocket(f.listener); WSACleanup();
    assert(DeleteFileW(ini));
    assert(ok && exit_code==0 && f.reply);
    assert(strstr(f.request,"GET http://127.0.0.1:34567/?route=fixture HTTP/") == f.request);
    FILE *fp=_wfopen(file,L"rb"); char bytes[16]={0}; assert(fp);
    assert(fread(bytes,1,sizeof(bytes),fp)==7); fclose(fp);
    assert(!strcmp(bytes,"fixture") && DeleteFileW(file));
    puts("PASS: actual WinHTTP explicit loopback proxy, subscription HTTP scheme/authority/port/path, mirror isolation and complete output");
    return 0;
}
