#ifndef ADAWAY_LISTENER_TRAY_STATE_H
#define ADAWAY_LISTENER_TRAY_STATE_H
#include <stdbool.h>

/* A valid management response alone isn't a receipt for all response sockets. */
enum listener_tray_state {
    LT_UNCONFIRMED, LT_STOPPED, LT_PARTIAL, LT_READY
};
static inline enum listener_tray_state listener_tray_state(
        bool startup_failed, bool live, bool main_bound, int total, int bound) {
    if (startup_failed) return LT_STOPPED;
    if (!live || total <= 0 || bound < 0 || bound > total) return LT_UNCONFIRMED;
    if (!main_bound) return LT_STOPPED;
    if (bound != total) return LT_PARTIAL;
    return LT_READY;
}
#endif
