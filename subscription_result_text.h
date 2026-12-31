#ifndef ADBLOCK_SUBSCRIPTION_RESULT_TEXT_H
#define ADBLOCK_SUBSCRIPTION_RESULT_TEXT_H

#include <stdbool.h>
#include <stddef.h>
#include <wchar.h>

struct subscription_result_text {
    const wchar_t *activation;
    const wchar_t *cache;
    bool warning;
};

/* File publication, live control acknowledgement and display-cache durability
 * are independent receipts. Never claim activation after a rejected reload. */
static inline struct subscription_result_text subscription_result(bool published,
        bool reloaded, bool cached) {
    struct subscription_result_text out = {
        !published ? L"" : reloaded ? L"服务端已确认重载" : L"服务端重载未确认，请重试本地重载",
        cached ? L"" : L"；状态缓存保存失败，重新打开后可能显示旧状态",
        !published || !reloaded || !cached
    };
    return out;
}
#endif
