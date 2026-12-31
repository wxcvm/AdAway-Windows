#include "resource_owner_win32.h"
#include <assert.h>
#include <stdio.h>

int main(int argc, char **argv) {
    assert(argc == 2); /* existing, isolated CI fixture parent directory */
    char one[MAX_PATH], two[MAX_PATH], lock[MAX_PATH];
    int n = snprintf(one, sizeof(one), "%s/one", argv[1]);
    assert(n > 0 && (size_t)n < sizeof(one));
    n = snprintf(two, sizeof(two), "%s/two", argv[1]);
    assert(n > 0 && (size_t)n < sizeof(two));

    HANDLE first = resource_owner_acquire(one);
    assert(first != INVALID_HANDLE_VALUE);
    HANDLE duplicate = resource_owner_acquire(one);
    assert(duplicate == INVALID_HANDLE_VALUE);
    assert(GetLastError() == ERROR_SHARING_VIOLATION);
    HANDLE independent = resource_owner_acquire(two);
    assert(independent != INVALID_HANDLE_VALUE);
    assert(CloseHandle(independent));
    assert(CloseHandle(first));
    first = resource_owner_acquire(one);
    assert(first != INVALID_HANDLE_VALUE && CloseHandle(first));
    assert(resource_owner_acquire("") == INVALID_HANDLE_VALUE);
    const char *dirs[] = {one,two};
    for (size_t i=0; i<2; i++) {
        n = snprintf(lock, sizeof(lock), "%s/.adblock-resource-owner.lock", dirs[i]);
        assert(n > 0 && (size_t)n < sizeof(lock));
        assert(DeleteFileA(lock));
        assert(RemoveDirectoryA(dirs[i]));
    }
    puts("Resource ownership: duplicate denied, independent directory/reopen allowed, cleanup passed");
    return 0;
}
