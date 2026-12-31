/* Real transport entry points in update_win32.c, isolated WinHTTP boundary.
 * No actual network, certificate or installed application is modified.
 * The Windows runner executes real temporary-file IO and real INI settings. */
#include <windows.h>
#include <winhttp.h>
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <stdio.h>

static HINTERNET fake_session = (HINTERNET)(uintptr_t)1;
static HINTERNET fake_connect = (HINTERNET)(uintptr_t)2;
static HINTERNET fake_request = (HINTERNET)(uintptr_t)3;
static unsigned opens, sends, named_opens, timeouts, redirects, proxy_options;
static bool fail_open, fail_policy, fail_proxy, delay_response;
static unsigned long long tick;
static DWORD reply_code;
static size_t offset;
static const char *response;
static const wchar_t *final_url;
static wchar_t contacted_host[256], contacted_path[4096], proxy_setting[320];
static INTERNET_PORT contacted_port;
static DWORD contacted_flags;

static void reset_fixture(void) {
    opens = sends = named_opens = timeouts = redirects = proxy_options = 0;
    fail_open = fail_policy = fail_proxy = delay_response = false;
    tick = 100;
    reply_code = 200;
    offset = 0;
    response = "sample";
    final_url = L"https://github.com/fixture";
    contacted_host[0] = contacted_path[0] = proxy_setting[0] = 0;
    contacted_port = 0;
    contacted_flags = 0;
}
static HINTERNET fixture_open(LPCWSTR ua, DWORD access, LPCWSTR proxy,
                             LPCWSTR bypass, DWORD flags) {
    (void)ua; (void)flags;
    ++opens;
    if (access == WINHTTP_ACCESS_TYPE_NAMED_PROXY) {
        ++named_opens;
        assert(proxy && wcslen(proxy) < 320 && bypass && !wcscmp(bypass,L"<-loopback>"));
        wcscpy(proxy_setting, proxy);
    }
    return fail_open ? NULL : fake_session;
}
static BOOL fixture_timeouts(HINTERNET h, int resolve, int connect, int send, int receive) {
    assert(h == fake_session || h == fake_request);
    assert(resolve > 0 && connect > 0 && send > 0 && receive > 0);
    ++timeouts; return TRUE;
}
static HINTERNET fixture_connect(HINTERNET h, LPCWSTR host, INTERNET_PORT port, DWORD flags) {
    (void)flags; assert(h == fake_session && wcslen(host) < 256);
    wcscpy(contacted_host, host); contacted_port = port; return fake_connect;
}
static HINTERNET fixture_request(HINTERNET h, LPCWSTR verb, LPCWSTR path, LPCWSTR version,
                                LPCWSTR referer, LPCWSTR *types, DWORD flags) {
    (void)version; (void)referer; (void)types;
    assert(h == fake_connect && !wcscmp(verb,L"GET") && wcslen(path) < 4096);
    wcscpy(contacted_path,path); contacted_flags=flags; offset=0; return fake_request;
}
static BOOL fixture_option(HINTERNET h, DWORD option, LPVOID value, DWORD size) {
    assert(h == fake_request);
    if (option == WINHTTP_OPTION_PROXY) {
        assert(size == sizeof(WINHTTP_PROXY_INFO));
        const WINHTTP_PROXY_INFO *policy=value;
        assert(policy->dwAccessType == WINHTTP_ACCESS_TYPE_NAMED_PROXY);
        assert(policy->lpszProxy && !wcscmp(policy->lpszProxy,proxy_setting));
        assert(policy->lpszProxyBypass && !wcscmp(policy->lpszProxyBypass,L"<-loopback>"));
        ++proxy_options;
        return !fail_proxy;
    }
    assert(option == WINHTTP_OPTION_REDIRECT_POLICY);
    assert(size == sizeof(DWORD));
    assert(*(DWORD *)value == WINHTTP_OPTION_REDIRECT_POLICY_DISALLOW_HTTPS_TO_HTTP);
    ++redirects; return !fail_policy;
}
static BOOL fixture_send(HINTERNET h, LPCWSTR headers, DWORD length, LPVOID data,
                         DWORD data_length, DWORD total, DWORD_PTR context) {
    (void)headers; (void)length; (void)data; (void)data_length; (void)total; (void)context;
    assert(h == fake_request); ++sends; return TRUE;
}
static BOOL fixture_receive(HINTERNET h, LPVOID reserved) {
    (void)reserved; assert(h == fake_request);
    if (delay_response) tick += 100000;
    return TRUE;
}
static BOOL fixture_query_option(HINTERNET h, DWORD option, LPVOID output, LPDWORD bytes) {
    assert(h == fake_request && option == WINHTTP_OPTION_URL);
    size_t n = (wcslen(final_url) + 1) * sizeof(wchar_t);
    if (n > *bytes) return FALSE;
    memcpy(output,final_url,n); *bytes=(DWORD)n; return TRUE;
}
static BOOL fixture_headers(HINTERNET h, DWORD query, LPCWSTR name, LPVOID out,
                            LPDWORD size, LPDWORD index) {
    (void)name; (void)index;
    assert(h == fake_request && *size >= sizeof(DWORD));
    if (query == (WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER))
        *(DWORD *)out = reply_code;
    else if (query == (WINHTTP_QUERY_CONTENT_LENGTH | WINHTTP_QUERY_FLAG_NUMBER))
        *(DWORD *)out = (DWORD)strlen(response);
    else return FALSE;
    *size = sizeof(DWORD); return TRUE;
}
static BOOL fixture_available(HINTERNET h, LPDWORD bytes) {
    assert(h == fake_request && offset <= strlen(response));
    *bytes = (DWORD)(strlen(response)-offset); return TRUE;
}
static BOOL fixture_read(HINTERNET h, LPVOID buffer, DWORD bytes, LPDWORD read) {
    assert(h == fake_request && bytes <= strlen(response)-offset);
    memcpy(buffer,response+offset,bytes); offset += bytes; *read=bytes; return TRUE;
}
static BOOL fixture_close(HINTERNET h) {
    assert(h == fake_session || h == fake_connect || h == fake_request); return TRUE;
}
static ULONGLONG fixture_clock(void) { return tick; }
static void fixture_sleep(DWORD ms) { tick += ms; }

#define WinHttpOpen fixture_open
#define WinHttpSetTimeouts fixture_timeouts
#define WinHttpConnect fixture_connect
#define WinHttpOpenRequest fixture_request
#define WinHttpSetOption fixture_option
#define WinHttpSendRequest fixture_send
#define WinHttpReceiveResponse fixture_receive
#define WinHttpQueryOption fixture_query_option
#define WinHttpQueryHeaders fixture_headers
#define WinHttpQueryDataAvailable fixture_available
#define WinHttpReadData fixture_read
#define WinHttpCloseHandle fixture_close
#define GetTickCount64 fixture_clock
#define Sleep fixture_sleep
#include "update_win32.c"

void win32_log_line(const char *format, ...) { (void)format; }

int main(void) {
    wchar_t ini[MAX_PATH], tmp[MAX_PATH], file[MAX_PATH];
    assert(ini_path(ini,MAX_PATH));
    assert(GetFileAttributesW(ini)==INVALID_FILE_ATTRIBUTES);
    assert(GetTempPathW(MAX_PATH,tmp));
    assert(GetTempFileNameW(tmp,L"adb",0,file));
    assert(WritePrivateProfileStringW(L"settings",L"proxy",L"127.0.0.1:17890",ini));
    assert(WritePrivateProfileStringW(L"settings",L"mirror",L"https://mirror.example:8443/",ini));

    reset_fixture();
    assert(adblock_http_download_bounded(L"http://127.0.0.1:34567?q=1#x",file,1024,5000));
    assert(opens==1 && sends==1 && named_opens==1);
    assert(!wcscmp(proxy_setting,L"127.0.0.1:17890"));
    assert(!wcscmp(contacted_host,L"127.0.0.1") && contacted_port==34567);
    assert(!wcscmp(contacted_path,L"/?q=1") && !(contacted_flags & WINHTTP_FLAG_SECURE));
    assert(redirects==1 && timeouts>=4 && proxy_options==1);
    FILE *fp=_wfopen(file,L"rb"); char body[16]={0}; assert(fp);
    assert(fread(body,1,sizeof(body),fp)==strlen(response)); fclose(fp);
    assert(!strcmp(body,response));

    reset_fixture();
    assert(adblock_http_download_bounded(L"https://[::1]:8443/file",file,1024,5000));
    assert(!wcscmp(contacted_host,L"::1") && contacted_port==8443 &&
           (contacted_flags & WINHTTP_FLAG_SECURE));
    assert(!wcscmp(contacted_path,L"/file"));

    reset_fixture();
    size_t len=0; DWORD status=0;
    char *json=http_get(L"github.com",L"/manifest",&len,&status);
    assert(json && len==strlen(response) && status==200);
    free(json);
    assert(!wcscmp(contacted_host,L"github.com") && contacted_port==443);
    assert(!wcscmp(contacted_path,L"/manifest"));
    assert(contacted_flags & WINHTTP_FLAG_SECURE);

    reset_fixture();
    final_url=L"https://release-assets.githubusercontent.com/fixture";
    json=http_get(L"github.com",L"/manifest",&len,&status);
    assert(json); free(json);

    reset_fixture();
    final_url=L"https://untrusted.example/fixture";
    assert(!http_get(L"github.com",L"/manifest",&len,&status));
    assert(status==0 && sends==1);

    reset_fixture();
    final_url=L"http://github.com/fixture";
    assert(!http_get(L"github.com",L"/manifest",&len,&status));
    assert(status==0 && sends==1);

    reset_fixture();
    assert(DeleteFileW(file));
    assert(http_download_to_file(L"https://github.com/fixture.zip",file,NULL));
    assert(!wcscmp(contacted_host,L"mirror.example") && contacted_port==8443);
    assert(!wcscmp(contacted_path,L"/https://github.com/fixture.zip"));
    assert(contacted_flags & WINHTTP_FLAG_SECURE);

    reset_fixture();
    fail_policy=true;
    assert(!adblock_http_download_bounded(L"https://github.com/list",file,1024,1500));
    assert(opens>0 && opens==named_opens && sends==0 && redirects>0);

    reset_fixture();
    fail_proxy=true;
    assert(!adblock_http_download_bounded(L"http://127.0.0.1:34567/",file,1024,1500));
    assert(opens>0 && opens==named_opens && sends==0 && proxy_options==opens);
    reset_fixture();
    fail_proxy=true;
    assert(!http_get(L"github.com",L"/manifest",&len,&status));
    assert(opens==1 && named_opens==1 && sends==0 && proxy_options==1);

    reset_fixture();
    fail_open=true;
    assert(!adblock_http_download_bounded(L"http://127.0.0.1:34567/",file,1024,5000));
    assert(opens>0 && opens==named_opens && sends==0);

    reset_fixture();
    delay_response=true;
    assert(!adblock_http_download_bounded(L"http://127.0.0.1:34567/",file,1024,1000));
    assert(sends==1 && opens==1);

    reset_fixture();
    assert(WritePrivateProfileStringW(L"settings",L"proxy",L"socks5://bad.example:1080",ini));
    assert(!adblock_http_download_bounded(L"http://127.0.0.1:34567/",file,1024,1000));
    assert(opens==0 && sends==0);
    assert(DeleteFileW(file));
    assert(DeleteFileW(ini));
    puts("PASS: actual WinHTTP downloader/metadata call paths with isolated endpoint, proxy, redirect, mirror and deadline fixtures");
    return 0;
}
