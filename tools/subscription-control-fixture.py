"""Compile the actual Windows overlay loader and reload control branch against
the pinned native rule snapshot, with an inert HTTP response recorder."""
import pathlib
import sys

src = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
start = src.index("static bool block_set_load(const char *resource_dir)")
end = src.index("\n}\n", start) + len("\n}\n")
loader = src[start:end]
start = src.index('} else if (mg_strcmp(cmd, mg_str("reload_subscriptions")) == 0) {')
start = src.index("\n", start) + 1
end = src.index('        } else if (mg_strcmp(cmd, mg_str("clear_query_log")) == 0)', start)
handler = src[start:end]
prefix = r'''
#define _POSIX_C_SOURCE 200809L
#include "block_rule_snapshot.h"
#include <assert.h>
#include <limits.h>
#include <stdio.h>
#ifndef PATH_MAX
#define PATH_MAX 4096
#endif
#define LOG_WARN(...) ((void)0)
#define LOG_INFO(...) ((void)0)
static struct bs_store s_native_block_rules = BS_STORE_INITIALIZER;
static size_t s_block_used, s_subs_domains;
struct settings { const char *resource_dir; };
static int receipt;
static void mg_http_reply(void *connection, int status, const char *header, const char *format, ...) {
    (void)connection; (void)header; (void)format;
    receipt = status;
}
'''
suffix = r'''
static void control(const char *directory) {
    struct settings local = {directory};
    struct settings *s = &local;
    void *c = NULL;
    receipt = 0;
'''
tests = r'''
}
static void write_list(const char *path, const char *text) {
    FILE *fp = fopen(path, "wb");
    assert(fp);
    assert(fputs(text, fp) >= 0);
    assert(fclose(fp) == 0);
}
int main(int argc, char **argv) {
    assert(argc == 2);
    const char *directory = argv[1]; /* disposable directory made by test driver */
    char path[PATH_MAX];
    int count = snprintf(path, sizeof(path), "%s/subscriptions.txt", directory);
    assert(count > 0 && (size_t)count < sizeof(path));
    write_list(path, "0.0.0.0 old.test\n");
    control(directory);
    assert(receipt == 200 && s_block_used == 1 && s_subs_domains == 1);
    uint64_t generation = bs_query(&s_native_block_rules, "old.test").generation;
    assert(generation && bs_query(&s_native_block_rules, "old.test").decision.action == CORE_NXDOMAIN);
    write_list(path, "0.0.0.0 new.test\n999.1.1.1 bad.test\n");
    control(directory);
    assert(receipt == 409 && s_block_used == 1);
    assert(bs_query(&s_native_block_rules, "old.test").generation == generation);
    assert(bs_query(&s_native_block_rules, "new.test").decision.action == CORE_PASS);
    assert(remove(path) == 0);
    control(directory);
    assert(receipt == 409 && bs_query(&s_native_block_rules, "old.test").generation == generation);
    write_list(path, "");
    control(directory);
    assert(receipt == 200 && s_block_used == 0 && s_subs_domains == 0);
    assert(bs_query(&s_native_block_rules, "old.test").generation > generation);
    assert(bs_query(&s_native_block_rules, "old.test").decision.action == CORE_PASS);
    bs_dispose(&s_native_block_rules);
    assert(remove(path) == 0);
    puts("Actual subscription reload: success, malformed/missing rollback receipt, valid empty replacement passed");
    return 0;
}
'''
pathlib.Path(sys.argv[2]).write_text(prefix + loader + suffix + handler + tests, encoding="utf-8")
