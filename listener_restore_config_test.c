#define _WIN32_WINNT 0x0A00
#include "listener_restore_path.h"
#include <assert.h>

#define FIXTURE_TI L"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
#define FIXTURE_READER L"D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFX;;;BU)"

static DWORD test_acl(const wchar_t *path,BOOL directory,enum lr_acl_site site,const wchar_t *sddl) {
    PSECURITY_DESCRIPTOR sd=NULL; PSID owner=NULL; PACL acl=NULL;
    BOOL present=FALSE,defaulted=FALSE;
    assert(ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl,SDDL_REVISION_1,&sd,NULL));
    assert(GetSecurityDescriptorOwner(sd,&owner,&defaulted));
    assert(GetSecurityDescriptorDacl(sd,&present,&acl,&defaulted));
    DWORD result=lr_check_acl(path,directory,site,owner,acl);
    LocalFree(sd);
    return result;
}

static void assert_install_path_policy(void) {
    assert(test_acl(L"C:\\",TRUE,LR_INSTALL_ANCESTOR,L"O:" FIXTURE_TI FIXTURE_READER)==NO_ERROR);
    assert(test_acl(L"d:\\",TRUE,LR_INSTALL_ANCESTOR,L"O:" FIXTURE_TI FIXTURE_READER)==NO_ERROR);
    assert(test_acl(L"C:\\",FALSE,LR_INSTALL_ANCESTOR,L"O:" FIXTURE_TI FIXTURE_READER)==ERROR_ACCESS_DENIED);
    assert(test_acl(L"C:\\",TRUE,LR_APP_PATH,L"O:" FIXTURE_TI FIXTURE_READER)==ERROR_ACCESS_DENIED);
    assert(test_acl(L"C:\\nested",TRUE,LR_INSTALL_ANCESTOR,L"O:" FIXTURE_TI FIXTURE_READER)==ERROR_ACCESS_DENIED);
    assert(test_acl(L"C:\\.",TRUE,LR_INSTALL_ANCESTOR,L"O:" FIXTURE_TI FIXTURE_READER)==ERROR_ACCESS_DENIED);
    assert(test_acl(L"C:/",TRUE,LR_INSTALL_ANCESTOR,L"O:" FIXTURE_TI FIXTURE_READER)==ERROR_ACCESS_DENIED);
    assert(test_acl(L"C:\\app",TRUE,LR_APP_PATH,L"O:" FIXTURE_TI FIXTURE_READER)==ERROR_ACCESS_DENIED);
    assert(test_acl(L"C:\\app\\worker.exe",FALSE,LR_APP_PATH,L"O:" FIXTURE_TI FIXTURE_READER)==ERROR_ACCESS_DENIED);
    assert(test_acl(L"C:\\",TRUE,LR_INSTALL_ANCESTOR,L"O:AU" FIXTURE_READER)==ERROR_ACCESS_DENIED);
    assert(test_acl(L"C:\\",TRUE,LR_INSTALL_ANCESTOR,L"O:" FIXTURE_TI)==ERROR_ACCESS_DENIED);
    assert(test_acl(L"C:\\",TRUE,LR_INSTALL_ANCESTOR,
        L"O:" FIXTURE_TI FIXTURE_READER L"(A;;WD;;;" FIXTURE_TI L")")==ERROR_ACCESS_DENIED);
    assert(test_acl(L"C:\\",TRUE,LR_INSTALL_ANCESTOR,
        L"O:" FIXTURE_TI FIXTURE_READER L"(A;;0x40;;;AU)")==ERROR_ACCESS_DENIED);
    assert(test_acl(L"C:\\",TRUE,LR_INSTALL_ANCESTOR,
        L"O:" FIXTURE_TI FIXTURE_READER L"(A;;0x4;;;AU)")==NO_ERROR);
    assert(test_acl(L"C:\\Program Files",TRUE,LR_PROGRAM_FILES,
        L"O:" FIXTURE_TI FIXTURE_READER L"(A;;FA;;;" FIXTURE_TI L")")==NO_ERROR);
    assert(test_acl(L"C:\\app",TRUE,LR_APP_PATH,L"O:BA" FIXTURE_READER)==NO_ERROR);
    puts("Listener install ACL owner and grant boundaries passed; no file mutation");
}

int main(void) {
    assert_install_path_policy();
    WSADATA data;
    assert(WSAStartup(MAKEWORD(2,2),&data)==0);
    struct lr_config config={0};
    assert(lr_parse(L"10.0.0.7 fd00:0:0:0::7 8080 8443",&config)==NO_ERROR);
    assert(!strcmp(config.pair.ipv4,"10.0.0.7"));
    assert(!strcmp(config.pair.ipv6,"fd00::7"));
    assert(config.http==8080 && config.https==8443);
    wchar_t serialized[LR_CONFIG_CAPACITY];
    assert(lr_format(&config,serialized)==NO_ERROR);
    assert(!wcscmp(serialized,L"10.0.0.7 fd00::7 8080 8443"));
    struct lr_config roundtrip={0};
    assert(lr_parse(serialized,&roundtrip)==NO_ERROR);
    assert(!strcmp(roundtrip.pair.ipv4,config.pair.ipv4));
    assert(!strcmp(roundtrip.pair.ipv6,config.pair.ipv6));
    assert(roundtrip.http==config.http && roundtrip.https==config.https);
    roundtrip.https=roundtrip.http;
    assert(lr_format(&roundtrip,serialized)==ERROR_INVALID_DATA);
    assert(lr_parse(L"- fd00::7 80 443",&config)==NO_ERROR);
    assert(!*config.pair.ipv4);
    assert(lr_format(&config,serialized)==NO_ERROR);
    assert(!wcscmp(serialized,L"- fd00::7 80 443"));
    assert(lr_parse(L"192.168.1.7 - 80 443",&config)==NO_ERROR);
    assert(!*config.pair.ipv6);
    assert(lr_parse(L"192.168.1.7 ::1 80 443",&config)==NO_ERROR);
    assert(!strcmp(config.pair.ipv6,"::1"));
    assert(lr_parse(L"192.168.1.7 - 80 443",&config)==NO_ERROR);
    const wchar_t *invalid[]={
        L"",L"- - 80 443",L"8.8.8.8 - 80 443",L"0.0.0.0 - 80 443",
        L"- 2001:db8::1 80 443",L"- :: 80 443",L"fd00::7 - 80 443",
        L"- 10.0.0.7 80 443",L"10.0.0.7 - 80 80",L"10.0.0.7 - 8686 443",
        L"10.0.0.7 - 0 443",L"10.0.0.7 - 80 65536",
        L"10.0.0.7 - 80 443 extra",L"10.0.0.7  - 80 443",
        L" 10.0.0.7 - 80 443",L"10.0.0.7 - 80 443 ",L"10.0.0.7 - 80\t443",
        L"10.0.0.7 - 80",L"C:\\test - 80 443"
    };
    for (size_t i=0;i<sizeof(invalid)/sizeof(*invalid);i++)
        assert(lr_parse(invalid[i],&config)==ERROR_INVALID_DATA);
    assert(!strcmp(config.pair.ipv4,"192.168.1.7"));
    assert(config.http==80 && config.https==443);
    assert(lr_parse(NULL,&config)==ERROR_INVALID_PARAMETER);
    assert(lr_parse(L"10.0.0.7 - 80 443",NULL)==ERROR_INVALID_PARAMETER);
    WSACleanup();
    puts("Listener restore configuration tests passed; no registry or network mutation");
    return 0;
}
