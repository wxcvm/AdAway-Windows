#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

#include "gui_assist_dialogs_win32.h"
#include "adguard_home_plan.h"
#include "windows_network_inventory_win32.h"

/* Dialog code extracted from the dashboard's 3700-line message/UI module.
 * Stateful inputs are passed explicitly; no network configuration writes. */

/* DNS clients, not the DNS server's placement, decide whether loopback
 * can work. Snapshot evidence only; don't change system or AdGuard settings. */
void gui_show_adguard_home_wizard(HWND hwnd,
                                 const struct adguard_home_inputs *snapshot,
                                 adguard_home_lan_lookup find_lan_ipv4) {
    if (!snapshot) return;
    int answer = MessageBoxW(hwnd,
        L"哪些设备会使用这项 AdGuard Home DNS 配置？\n\n"
        L"【是】只有本机的 DNS 客户端使用\n"
        L"【否】还包括手机、路由器等其他设备\n\n"
        L"此向导只检查监听，不会修改 AdGuard、路由或证书。",
        L"AdGuard Home · 协同配置", MB_YESNOCANCEL | MB_ICONQUESTION);
    if (answer != IDYES && answer != IDNO) return;

    struct adguard_home_inputs input = *snapshot;
    input.remote_clients = answer == IDNO;
    const struct adguard_home_result result = adguard_home_preflight(&input, find_lan_ipv4);
    const unsigned warnings = result.warnings;
    wchar_t ipv4[16] = {0};
    if (*result.ipv4 &&
        !MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, result.ipv4, -1,
                             ipv4, (int)(sizeof(ipv4) / sizeof(ipv4[0]))))
        ipv4[0] = L'\0';

    const wchar_t *status = L"未确认同一 IPv4 有已绑定的 HTTP 和 HTTPS 响应监听。";
    if (warnings & ADGUARD_HOME_MANAGEMENT_UNAVAILABLE)
        status = L"无法读取当前监听状态。请先让程序连接到本地管理服务，再重试。";
    else if (warnings & ADGUARD_HOME_STANDARD_PORTS_MISSING)
        status = L"匹配的 HTTP / HTTPS 响应端口不是 80 / 443。DNS 只返回 IP，不能指定端口。";
    else if (warnings & ADGUARD_HOME_LAN_UNCONFIRMED)
        status = L"未确认可用于跨设备访问的私有网卡 IPv4。不要把本机回环地址填给其他设备。";

    wchar_t target[240];
    if (*ipv4)
        swprintf(target, sizeof(target) / sizeof(target[0]),
                 L"从打开向导时的监听报告确认了同一 IPv4 上的 HTTP 80 / HTTPS 443。\n"
                 L"如需在 AdGuard Home 的 DNS 阻断设置中选择 custom_ip，此项可作为候选：\n"
                 L"blocking_ipv4 = %ls", ipv4);
    else
        swprintf(target, sizeof(target) / sizeof(target[0]), L"%ls\n没有可复制的 IPv4。", status);

    wchar_t report[1024];
    swprintf(report, sizeof(report) / sizeof(report[0]),
        L"仅适用于 AdGuard Home，不适用于 AdGuard Windows/Android 客户端。\n\n"
        L"%ls\n\n"
        L"%ls"
        L"· 监听已绑定不等于 DNS 请求能到达；跨设备仍须核对防火墙、路由和 CA 信任。\n"
        L"· 不要为跨设备协同暴露未经鉴权的通用代理。%ls",
        target,
        (warnings & ADGUARD_HOME_CA_TRUST)
            ? L"· 尚未验证本机当前用户的 CA 信任。固定证书的 HTTPS 应用仍可能拒绝连接。\n"
            : L"· 固定证书的 HTTPS 应用仍可能拒绝连接。\n",
        *ipv4 ? L"\n\n是否复制候选 IPv4？" : L"");
    int copy = MessageBoxW(hwnd, report, L"AdGuard Home 配置检查",
                           (*ipv4 ? MB_YESNO : MB_OK) | MB_ICONINFORMATION);
    if (copy != IDYES || !*ipv4) return;

    const size_t bytes = (wcslen(ipv4) + 1) * sizeof(wchar_t);
    HGLOBAL data = GlobalAlloc(GMEM_MOVEABLE, bytes);
    if (!data) return;
    void *ptr = GlobalLock(data);
    if (!ptr) { GlobalFree(data); return; }
    memcpy(ptr, ipv4, bytes);
    GlobalUnlock(data);
    if (!OpenClipboard(hwnd)) { GlobalFree(data); return; }
    if (!EmptyClipboard() || !SetClipboardData(CF_UNICODETEXT, data)) {
        CloseClipboard();
        GlobalFree(data);
        return;
    }
    CloseClipboard();  /* Clipboard now owns the allocation. */
}

void gui_show_network_baseline(HWND hwnd) {
    const struct windows_network_inventory v = windows_network_inventory_read();
    wchar_t info[1024];
    swprintf(info, sizeof(info)/sizeof(info[0]),
        L"Windows 当前网络基线（只读）：\n\n"
        L"IPv4 路由条数：%u\nIPv4 默认路由数：%u\nIPv6 网关候选数：%u（非路由表）\n"
        L"已连接网卡：%u\n这些网卡列出的 DNS 服务器数：%u\n\n"
        L"路由查询：%ls（错误码 %lu）\n网卡查询：%ls（错误码 %lu）\n\n"
        L"这里只查看概况，不会修改配置。\n"
        L"计数不是可恢复的路由/DNS 快照；\n"
        L"全局接管及自动恢复仍未开放。",
        v.route_count, v.default_ipv4, v.ipv6_gateway_candidates,
        v.active_adapters, v.dns_servers,
        v.route_error == NO_ERROR ? L"成功" : L"失败",
        (unsigned long)v.route_error,
        v.adapter_error == NO_ERROR ? L"成功" : L"失败",
        (unsigned long)v.adapter_error);
    MessageBoxW(hwnd, info, L"网络基线检查", MB_OK | MB_ICONINFORMATION);
}

