#include "listener_gui_policy.h"
#include "listener_tray_state.h"
#include <assert.h>
int main(void) {
#ifdef _WIN32
    WSADATA data; assert(!WSAStartup(MAKEWORD(2,2),&data));
#endif
    /* Only an unchanged implicit-default listener tuple keeps its optional
     * 80/443 compatibility ports. Explicit/default/custom/family changes do not. */
    assert(lp_keep_legacy_loopback(false,"",false,"127.0.0.1","::1",8080,8443,8080,8443));
    assert(!lp_keep_legacy_loopback(true,"",false,"127.0.0.1","::1",8080,8443,8080,8443));
    assert(!lp_keep_legacy_loopback(false,"127.0.0.1",false,"127.0.0.1","::1",8080,8443,8080,8443));
    assert(!lp_keep_legacy_loopback(false,"",true,"127.0.0.1","::1",8080,8443,8080,8443));
    assert(!lp_keep_legacy_loopback(false,"",false,"127.0.0.2","::1",8080,8443,8080,8443));
    assert(!lp_keep_legacy_loopback(false,"",false,"127.0.0.1","",8080,8443,8080,8443));
    assert(!lp_keep_legacy_loopback(false,"",false,"","::1",8080,8443,8080,8443));
    assert(!lp_keep_legacy_loopback(false,"",false,"127.0.0.1","::1",8080,8443,18080,8443));
    assert(!lp_keep_legacy_loopback(false,"",false,"127.0.0.1","::1",8080,8443,8080,18443));
    assert(listener_tray_state(false,false,false,0,0)==LT_UNCONFIRMED);
    assert(listener_tray_state(true,false,false,0,0)==LT_STOPPED);
    assert(listener_tray_state(false,true,false,4,0)==LT_STOPPED);
    assert(listener_tray_state(false,true,true,4,3)==LT_PARTIAL);
    assert(listener_tray_state(false,true,true,4,4)==LT_READY);
    assert(listener_tray_state(false,true,true,0,0)==LT_UNCONFIRMED);
    assert(listener_tray_state(false,true,true,4,5)==LT_UNCONFIRMED);
    assert(listener_tray_state(true,true,true,4,4)==LT_STOPPED);
    assert(listener_tray_state(false,false,true,4,4)==LT_UNCONFIRMED);
    char target[128];
    assert(lp_test_page_url("127.0.0.1","::1",8080,8443,target) && !strcmp(target,"https://127.0.0.1:8443/internal-test"));
    assert(lp_test_page_url("","::1",8080,8443,target) && !strcmp(target,"https://[::1]:8443/internal-test"));
    assert(lp_test_page_url("0.0.0.0","::",8080,8443,target) && !strcmp(target,"https://127.0.0.1:8443/internal-test"));
    assert(lp_test_page_url("","::",8080,8443,target) && !strcmp(target,"https://[::1]:8443/internal-test"));
    assert(lp_test_page_url("127.0.0.2","::1",8080,8443,target) && !strcmp(target,"http://127.0.0.2:8080/internal-test"));
    assert(lp_test_page_url("","fd00::7",8080,8443,target) && !strcmp(target,"http://[fd00::7]:8080/internal-test"));
    assert(!lp_test_page_url("","",8080,8443,target));
    assert(!lp_test_page_url("localhost","::1",8080,8443,target));
    assert(!lp_test_page_url("127.0.0.1","::1",8080,0,target));
#ifdef _WIN32
    WSACleanup();
#endif
    puts("Windows listener persistence, tray state and active test-page URL: 27 assertions passed");
    return 0;
}
