#ifndef ADAWAY_RESTART_WIN32_H
#define ADAWAY_RESTART_WIN32_H
#include <windows.h>
#include <stdbool.h>
#define RESTART_COMMAND_CAPACITY 32768
struct restart_command {
    wchar_t executable[RESTART_COMMAND_CAPACITY];
    wchar_t command[RESTART_COMMAND_CAPACITY];
};
/* Preparation never releases the running instance guard. Caller frees with free(). */
DWORD restart_prepare(const char *resources, bool minimized, struct restart_command **out);
/* Called after the old server has stopped. The successor waits on an
 * inherited handle to the actual old process. Existing singleton/resource
 * guards remain held until process exit (and remain held on launch failure).
 * A successful return confirms creation only, not the successor's readiness. */
DWORD restart_launch(struct restart_command *command, DWORD *child_pid);
/* Before argument parsing or any resource mutations. Consume the private
 * final restart-wait argument pair, validate it and wait for parent exit. */
DWORD restart_wait_parent(int *argc, char **argv);
#endif
