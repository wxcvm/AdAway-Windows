#include "subscription_result_text.h"
#include <assert.h>
#include <stdio.h>
int main(void) {
    for (int published = 0; published <= 1; ++published) {
        for (int reloaded = 0; reloaded <= 1; ++reloaded) {
            for (int cached = 0; cached <= 1; ++cached) {
                struct subscription_result_text r = subscription_result(published, reloaded, cached);
                assert(r.warning == (!published || !reloaded || !cached));
                assert((wcsstr(r.activation,L"服务端已确认重载") != NULL) == (published && reloaded));
                assert((wcsstr(r.activation,L"重载未确认") != NULL) == (published && !reloaded));
                assert((wcsstr(r.cache,L"缓存保存失败") != NULL) == !cached);
            }
        }
    }
    puts("Subscription receipts: all eight independent publication/reload/cache combinations passed");
    return 0;
}
