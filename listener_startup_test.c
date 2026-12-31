#define _WIN32_WINNT 0x0A00
#include <stdbool.h>
#include "listener_startup_win32.h"
#include "listener_prepare_win32.h"
#include <assert.h>
/* Assert the actual orchestration order using read-only controlled outcomes,
 * without touching an installed service or changing local addresses. */
static int probe_calls,wait_calls;
static DWORD probe_first,probe_second,wait_result;
static bool missing_first,missing_second,present,matched;
static DWORD fixture_probe(const lp_pair *pair,int http,int https,bool *missing) {
    assert(pair && http==30080 && https==30443);
    assert(probe_calls<2);
    bool first=probe_calls++==0;
    *missing=first ? missing_first : missing_second;
    return first ? probe_first : probe_second;
}
static DWORD fixture_wait(const lp_pair *pair,int http,int https,bool *found,bool *matches,DWORD timeout) {
    assert(pair && http==30080 && https==30443 && timeout==45000);
    assert(probe_calls==1 && wait_calls++==0);
    *found=present; *matches=matched;
    return wait_result;
}
static void reset_fixture(void) {
    probe_calls=wait_calls=0;
    probe_first=probe_second=wait_result=NO_ERROR;
    missing_first=missing_second=false;
    present=matched=true;
}
static DWORD fixture_check(void) {
    lp_pair pair={0};
    snprintf(pair.ipv4,sizeof(pair.ipv4),"127.0.0.1");
    return ms_startup_check(&pair,30080,30443,fixture_probe,fixture_wait);
}
static void test_startup_order(void) {
    reset_fixture(); wait_result=ERROR_TIMEOUT;
    assert(fixture_check()==NO_ERROR && probe_calls==1 && wait_calls==0);
    reset_fixture(); probe_first=MA_PORT_CONFLICT;
    assert(fixture_check()==MA_PORT_CONFLICT && probe_calls==1 && wait_calls==0);
    reset_fixture(); missing_first=true;
    assert(fixture_check()==NO_ERROR && probe_calls==2 && wait_calls==1);
    reset_fixture(); missing_first=true; missing_second=true;
    assert(fixture_check()==ERROR_ADDRESS_NOT_ASSOCIATED && probe_calls==2 && wait_calls==1);
    reset_fixture(); missing_first=true; wait_result=ERROR_TIMEOUT;
    assert(fixture_check()==ERROR_TIMEOUT && probe_calls==1 && wait_calls==1);
    reset_fixture(); missing_first=true; missing_second=true; present=matched=false;
    assert(fixture_check()==ERROR_SERVICE_DOES_NOT_EXIST && probe_calls==2 && wait_calls==1);
    reset_fixture(); missing_first=true; missing_second=true; matched=false; wait_result=ERROR_INVALID_DATA;
    assert(fixture_check()==ERROR_INVALID_DATA && probe_calls==2 && wait_calls==1);
    reset_fixture(); missing_first=true; probe_second=MA_PORT_CONFLICT;
    assert(fixture_check()==MA_PORT_CONFLICT && probe_calls==2 && wait_calls==1);
}
int main(void) {
    test_startup_order();
    char *none[]={"test"}; assert(ms_cli(1,none)==-1);
    char *missing[]={"test","--ensure-listener-addresses","127.0.0.1"};
    assert(ms_cli(3,missing)==ERROR_INVALID_PARAMETER);
    char *wrong[]={"test","--ensure-listener-addresses","::1","-","30080","30443"};
    assert(ms_cli(6,wrong)==ERROR_INVALID_PARAMETER);
    char *empty[]={"test","--ensure-listener-addresses","-","-","30080","30443"};
    assert(ms_cli(6,empty)==ERROR_INVALID_PARAMETER);
    char *overlap[]={"test","--ensure-listener-addresses","127.0.0.1","::1","30080","30080"};
    assert(ms_cli(6,overlap)==ERROR_INVALID_PARAMETER);
    assert(ms_probe_result(false,false,0)==NO_ERROR);
    assert(ms_probe_result(true,false,0)==ERROR_SERVICE_DOES_NOT_EXIST);
    assert(ms_probe_result(true,true,0)==ERROR_ADDRESS_NOT_ASSOCIATED);
    assert(ms_probe_result(true,true,ERROR_INVALID_DATA)==ERROR_INVALID_DATA);
    assert(ms_probe_result(true,true,ERROR_ACCESS_DENIED)==ERROR_ACCESS_DENIED);
    assert(ms_probe_result(true,true,ERROR_TIMEOUT)==ERROR_TIMEOUT);
    puts("Restricted startup arguments and protocol boundaries passed without address mutations");
    return 0;
}
