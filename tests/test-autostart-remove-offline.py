"""Compile the actual uninstall/registration code against a RAM-only Win32 double.
Does not access Windows, the registry, a network, or any installed application.
"""
from pathlib import Path
import subprocess, tempfile

root = Path(__file__).resolve().parent.parent
src = (root / 'gui_win32.c').read_text()
start = src.index('#define RUN_KEY ')
code = src[start:src.index('/* ── dashboard window', start)]
shim = r'''
#define _GNU_SOURCE
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <wchar.h>
typedef int HKEY; typedef uint32_t DWORD; typedef unsigned char BYTE; typedef int LONG;
#define ERROR_SUCCESS 0
#define ERROR_FILE_NOT_FOUND 2
#define ERROR_PATH_NOT_FOUND 3
#define ERROR_ACCESS_DENIED 5
#define ERROR_MORE_DATA 234
#define HKEY_CURRENT_USER 1
#define REG_SZ 1
#define KEY_QUERY_VALUE 1
#define KEY_SET_VALUE 2
#define RRF_RT_REG_SZ 2
#define MAX_PATH 260
#define _wcsicmp wcscasecmp
#define CP_UTF8 65001
#define MB_ERR_INVALID_CHARS 8
static int MultiByteToWideChar(int cp,int f,const char*s,int in,wchar_t*d,int n){if(!s||strlen(s)>=(size_t)n)return 0;size_t i=0;for(;s[i];i++)d[i]=s[i];d[i]=0;return i+1;}
static const wchar_t *self=L"C:\\App A\\webserver.exe";
static wchar_t entry[2500];
static int key_present, present, kind, badread, baddel, missing_nul, badmodule, n_create, n_del, n_set, extra_nul;
static void setup(const wchar_t *s) {
  wcscpy(entry,s);key_present=present=kind=1;badread=baddel=missing_nul=badmodule=n_create=n_del=n_set=extra_nul=0;
}
static LONG RegOpenKeyExW(HKEY h,const wchar_t *k,DWORD z,DWORD a,HKEY *p) {
  *p=1;return key_present?0:2;
}
static LONG RegCreateKeyExW(HKEY h,const wchar_t *k,DWORD z,void* c,DWORD o,DWORD a,void *s,HKEY *p,void *d) {
  n_create++;key_present=1;*p=1;return 0;
}
static LONG RegQueryValueExW(HKEY h,const wchar_t*k,void*v,DWORD*t,BYTE*b,DWORD*n) {
  if(!present) return 2;if(badread) return 5;if(t)*t=kind;if(n) {
    DWORD want=(wcslen(entry)+!missing_nul+extra_nul)*sizeof(wchar_t);
    if(b&&*n<want)return 234;
    if(b)memcpy(b,entry,want);*n=want;
  }return 0;
}
static LONG RegGetValueW(HKEY h,const wchar_t *sub,const wchar_t*k,DWORD f,DWORD *t,void*b,DWORD*n) {
  return RegQueryValueExW(h,k,NULL,t,b,n);
}
static void RegCloseKey(HKEY h) {}
static LONG RegDeleteValueW(HKEY h,const wchar_t *k) {
  n_del++; if(baddel)return 5;if(!present)return 2;present=0;return 0;
}
static LONG RegSetValueExW(HKEY h,const wchar_t*k,DWORD z,DWORD t,const BYTE*b,DWORD n) {n_set++;memcpy(entry,b,n);present=1;return 0;}
static void utf8_to_wide(const char *s,wchar_t*d,size_t n){if(n){MultiByteToWideChar(CP_UTF8,0,s,-1,d,(int)n);d[n-1]=0;}}
// For these fixtures, implement only argv[0] of the canonical generated form.
// The target uses Windows' real CommandLineToArgvW, not this fixture parser.
static wchar_t arg0[260];static wchar_t *vec[]={arg0};
static wchar_t **CommandLineToArgvW(const wchar_t *cmd,int *argc) {
  bool quoted=*cmd==L'"';if(quoted)cmd++;size_t n=wcscspn(cmd,quoted?L"\"":L" ");
  if(!n||n>=260)return NULL;wmemcpy(arg0,cmd,n);arg0[n]=0;*argc=1;return vec;
}
static void LocalFree(void*p) {}
static DWORD GetModuleFileNameW(void*h,wchar_t*b,DWORD n) {
  if(badmodule)return n;wcscpy(b,self);return wcslen(b);
}
'''
tests = r'''
static int count,failed;
#define CASE(label,condition) do{++count;if(!(condition)){fprintf(stderr,"FAIL: %s\n",label);++failed;}}while(0)
int main(void){
 const wchar_t *mine=L"\"C:\\App A\\webserver.exe\" --minimized";
 const wchar_t *other=L"\"D:\\App B\\webserver.exe\" --minimized";
 int rc;
 setup(other);rc=win32_autostart_set(false,NULL);
 CASE("uninstall A preserves active B registration",rc==0&&present&&n_del==0&&!wcscmp(entry,other));
 setup(mine);rc=win32_autostart_set(false,NULL);
 CASE("owned registration removed",rc==0&&!present&&n_del==1);
 setup(L"\"c:\\app a\\WEBSERVER.EXE\" --resources \"c:\\data\"");rc=win32_autostart_set(false,NULL);
 CASE("owned registration case-insensitive",rc==0&&!present&&n_del==1);
 setup(L"\"C:\\App A\\webserver.exe.old\" --minimized");rc=win32_autostart_set(false,NULL);
 CASE("similar executable preserved",rc==0&&present&&n_del==0);
 setup(mine);key_present=present=0;rc=win32_autostart_set(false,NULL);
 CASE("absent key not recreated on uninstall",rc==0&&!key_present&&!n_create&&!n_del);
 setup(mine);present=0;rc=win32_autostart_set(false,NULL);
 CASE("absent value is idempotent",rc==0&&!n_del);
 setup(mine);badread=1;rc=win32_autostart_set(false,NULL);
 CASE("read failure not success",rc!=0&&present&&!n_del);
 setup(mine);kind=3;rc=win32_autostart_set(false,NULL);
 CASE("non-string preserved",rc!=0&&present&&!n_del);
 setup(mine);missing_nul=1;rc=win32_autostart_set(false,NULL);
 CASE("unterminated string preserved",rc!=0&&present&&!n_del);
 setup(mine);badmodule=1;rc=win32_autostart_set(false,NULL);
 CASE("truncated module path rejected",rc!=0&&present&&!n_del);
 setup(mine);baddel=1;rc=win32_autostart_set(false,NULL);
 CASE("delete failure not success",rc!=0&&present&&n_del==1);
 setup(mine);extra_nul=1;entry[wcslen(entry)+1]=0;rc=win32_autostart_set(false,NULL);
 CASE("embedded NUL rejected",rc!=0&&present&&!n_del);
 setup(mine);wmemset(entry,L'X',2300);entry[2300]=0;rc=win32_autostart_set(false,NULL);
 CASE("oversize preserved",rc!=0&&present&&!n_del);
 setup(other);CASE("foreign not shown enabled",!win32_autostart_installed()&&present&&!n_del);
 setup(mine);CASE("owned shown enabled",win32_autostart_installed()&&present&&!n_del);
 setup(mine);present=0;rc=win32_autostart_set(true,"\"C:\\App A\\webserver.exe\" --minimized");
 CASE("explicit valid registration works",rc==0&&present&&n_set==1&&!wcscmp(entry,mine));
 printf("%d/%d checks passed\n",count-failed,count);return !!failed;
}
'''
with tempfile.TemporaryDirectory() as d:
    p=Path(d); f=p/'check.c'; f.write_text(shim+code+tests)
    subprocess.run(['cc','-std=c11','-Werror=implicit-function-declaration',str(f),'-o',str(p/'check')],check=True)
    subprocess.run([str(p/'check')],check=True)
