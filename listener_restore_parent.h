#ifndef ADBLOCK_LISTENER_RESTORE_PARENT_H
#define ADBLOCK_LISTENER_RESTORE_PARENT_H
#include <wchar.h>
/* The known-folder path is shell-provided, not a user-supplied file. Visit
 * every existing parent including the drive root, without expanding aliases. */
static inline int lr_parent_step(wchar_t *path) {
    if (!path || !((path[0]>=L'A' && path[0]<=L'Z') || (path[0]>=L'a' && path[0]<=L'z'))
        || path[1]!=L':' || path[2]!=L'\\') return -1;
    if (!path[3]) return 0;
    wchar_t *last=wcsrchr(path,L'\\');
    if (!last || !last[1] || wcschr(path,L'/')) return -1;
    if (last==path+2) last[1]=0;
    else *last=0;
    return 1;
}
#endif
