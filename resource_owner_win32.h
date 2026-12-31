#ifndef ADBLOCK_RESOURCE_OWNER_WIN32_H
#define ADBLOCK_RESOURCE_OWNER_WIN32_H
#include <windows.h>
#include <direct.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>

/* The per-executable mutex is a UI convenience, not proof that another copy
 * cannot use this same resource directory. Hold an exclusive file handle
 * before creating or rotating CA material and before publishing the control
 * token. The persistent empty file is not a PID record; only its open handle
 * confers ownership. A crash releases ownership without deleting user data.
 * Use the same narrow path convention as the pinned portable core. */
static inline HANDLE resource_owner_acquire(const char *directory) {
    static const char suffix[] = "/.adblock-resource-owner.lock";
    if (!directory || !*directory) {
        SetLastError(ERROR_INVALID_NAME);
        return INVALID_HANDLE_VALUE;
    }
    size_t length = strlen(directory);
    if (length > 32767u - sizeof(suffix)) {
        SetLastError(ERROR_FILENAME_EXCED_RANGE);
        return INVALID_HANDLE_VALUE;
    }
    if (_mkdir(directory) != 0 && errno != EEXIST) {
        SetLastError(errno == EACCES ? ERROR_ACCESS_DENIED
                     : errno == ENOENT ? ERROR_PATH_NOT_FOUND : ERROR_OPEN_FAILED);
        return INVALID_HANDLE_VALUE;
    }
    char *path = (char *)malloc(length + sizeof(suffix));
    if (!path) {
        SetLastError(ERROR_NOT_ENOUGH_MEMORY);
        return INVALID_HANDLE_VALUE;
    }
    memcpy(path, directory, length);
    memcpy(path + length, suffix, sizeof(suffix));
    HANDLE handle = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 0, NULL,
                                 OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD error = GetLastError();
    free(path);
    SetLastError(error);
    return handle;
}
#endif
