#ifndef ADBLOCK_GUI_ASSIST_DIALOGS_WIN32_H
#define ADBLOCK_GUI_ASSIST_DIALOGS_WIN32_H

#include <windows.h>
#include "adguard_home_plan.h"

void gui_show_adguard_home_wizard(HWND hwnd,
                                 const struct adguard_home_inputs *snapshot,
                                 adguard_home_lan_lookup find_lan_ipv4);
void gui_show_network_baseline(HWND hwnd);

#endif
