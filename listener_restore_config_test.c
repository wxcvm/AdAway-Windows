#define _WIN32_WINNT 0x0A00
#include "listener_restore_config.h"
#include <assert.h>

int main(void) {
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
