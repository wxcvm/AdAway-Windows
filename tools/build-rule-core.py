"""Apply only reviewed domain-loader hooks to the frozen portable Windows service source."""
import hashlib
import pathlib
import sys
import importlib.util

SOURCE_SHA256 = "ff4461fdc16d734568216d4c9827bbf965450248a014ea90f9b5c5398bdfe9dc"


def function_span(source, signature):
    start = source.index(signature)
    if source.count(signature) != 1:
        raise ValueError("ambiguous hook: " + signature)
    cursor = source.index("{", start)
    depth = 0
    while cursor < len(source):
        char = source[cursor]
        if source.startswith("/*", cursor):
            cursor = source.index("*/", cursor + 2) + 2
            continue
        if source.startswith("//", cursor):
            cursor = source.index("\n", cursor + 2)
            continue
        if char in "\"'":
            quote = char
            cursor += 1
            while source[cursor] != quote:
                cursor += 2 if source[cursor] == "\\" else 1
        elif char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return start, cursor + 1
        cursor += 1
    raise ValueError("unterminated hook")


def prepare(source):
    if hashlib.sha256(source.encode()).hexdigest() != SOURCE_SHA256:
        raise ValueError("production source differs from frozen 4470606 pin; no compatibility overlay applied")
    # SNI slot policy shared with Android #119. Keep Win32 cache capacity,
    # renewal age, context ownership and disk format exactly as before.
    declaration = "struct sni_entry { char hostname[256]; SSL_CTX *ctx; uint64_t issued_at; };"
    if source.count(declaration) != 1:
        raise ValueError("SNI cache declaration changed")
    source = source.replace(declaration, '#include "sni_cache_slot.h"', 1)
    start, end = function_span(source, "static int sni_callback(")
    callback = source[start:end]
    left = callback.index("    /* Fast path: cache lookup under lock */")
    right = callback.index("    /* Slow path: generate new cert outside the lock", left)
    callback = callback[:left] + """    /* Restored hostname slots need a new context, not a TLS cache hit. */
    pthread_mutex_lock(&s_sni_mutex);
    struct sni_slot_match match = sni_match_slot(
        s_sni_cache, SNI_CACHE_SIZE, host, mg_millis(), SNI_CERT_RENEW_MS);
    if (match.reusable) {
        SSL_set_SSL_CTX(ssl, s_sni_cache[match.slot].ctx);
        pthread_mutex_unlock(&s_sni_mutex);
        s_stats.sni_cache_hits++;
        s_sni_hits++;
        return SSL_TLSEXT_ERR_OK;
    }
    int expired_slot = match.slot;
    pthread_mutex_unlock(&s_sni_mutex);

""" + callback[right:]
    source = source[:start] + callback + source[end:]
    # Persisted metadata contains no TLS context or private key.
    old_comment = """/* SNI cache persistence: dump hostnames + issued_at to sni_cache.dat so
   a restart doesn't flush the whole cache (re-issue = slow EC keygen +
   new TLS handshakes). On load, entries are re-keyed lazily: the SSL_CTX
   is rebuilt only on the next hit that finds the entry expired, but the
   hostname is remembered so a "miss" is not counted as a fresh issue. */"""
    if source.count(old_comment) != 1:
        raise ValueError("SNI metadata comment changed")
    source = source.replace(old_comment, """/* Persist hostname slots, not certificates or private keys.
   Restored slots are renewed in place; fresh contexts count as misses. */""", 1)
    start, end = function_span(source, "static void domain_rule_normalize(")
    source = source[:start] + '#include "rule_norm.h"\n' + source[end:]
    start, end = function_span(source, "static bool domain_is_allowed(")
    source = source[:start] + '''#include "domain_allow_snapshot.h"
static struct da_repository s_domain_allow_repository = DA_REPOSITORY_INITIALIZER;
static bool domain_is_allowed(const char *host, const char *resource_dir) {
    struct da_result result = da_lookup(&s_domain_allow_repository, host, resource_dir);
    if (!result.update_valid && result.refresh_attempted) LOG_WARN("Domain exemption update rejected; retaining previous rules");
    return result.allowed;
}''' + source[end:]
    start = source.index("/* ── blocked-host table")
    end = source.index("static bool host_is_local(", start)
    source = source[:start] + '''#include "block_rule_snapshot.h"
static struct bs_store s_native_block_rules = BS_STORE_INITIALIZER;
static size_t s_block_used;
static size_t s_subs_domains;
static bool block_set_contains(const char *host, size_t length) {
    if (!host || !length || length > 253) return false;
    char domain[254]; memcpy(domain, host, length); domain[length] = 0;
    return bs_query(&s_native_block_rules, domain).decision.action == CORE_NXDOMAIN;
}
static bool block_set_load(const char *resource_dir) {
    char path[PATH_MAX];
    int length = snprintf(path, sizeof(path), "%s/subscriptions.txt", resource_dir);
    if (length < 0 || (size_t)length >= sizeof(path) || !bs_reload(&s_native_block_rules, path)) {
        LOG_WARN("Subscription update rejected; retaining previous rules"); return false;
    }
    struct bs_result state = bs_query(&s_native_block_rules, "localhost");
    s_block_used = state.count; s_subs_domains = state.count;
    LOG_INFO("proxy: %zu domain rules published at generation %llu", state.count, (unsigned long long)state.generation);
    return true;
}

''' + source[end:]
    # The native snapshot loader retains the previous generation on failure.
    # Return a rejected control receipt instead of claiming that old data was
    # successfully reloaded. Keep the original successful reply unchanged.
    load_command = """        } else if (mg_strcmp(cmd, mg_str("reload_subscriptions")) == 0) {
            block_set_load(s->resource_dir);"""
    if source.count(load_command) != 1:
        raise ValueError("subscription control hook changed")
    source = source.replace(load_command, """        } else if (mg_strcmp(cmd, mg_str("reload_subscriptions")) == 0) {
            if (!block_set_load(s->resource_dir)) {
                mg_http_reply(c, 409, "Content-Type: text/plain\\r\\nCache-Control: no-store\\r\\n",
                              "ERROR: subscription rules rejected; previous active rules retained");
                return;
            }""", 1)
    # Windows-only audited compatibility overlay. The upstream Android core
    # stays immutable and is verified above by SHA-256; do not mutate the
    # pinned jni/ source cache. This fixes independent installations sharing
    # Global\\ADBlockWebServer_Singleton: the second installation used to
    # broadcast to the first instance and exit before showing its own UI.
    begin = '    HANDLE single = CreateMutexW(NULL, FALSE, L"Global\\\\ADBlockWebServer_Singleton");'
    end_marker = '\n#endif\n    struct settings s = parse_cli_parameters'
    if source.count(begin) != 1 or source.count(end_marker) != 1:
        raise ValueError("upstream Win32 mutex guard changed; review before rebasing")
    left = source.index(begin)
    right = source.index(end_marker, left)
    replacement = r'''    /*
     * Installation-scoped single instance: stable + UI preview have separate
     * binaries and must not suppress each other's window. FNV-1a hashes the
     * normalized *absolute executable path*, not a world-visible raw path.
     * Same installed EXE across two launches retains singleton behavior.
     */
    wchar_t exe_path[MAX_PATH];
    DWORD exe_len = GetModuleFileNameW(NULL, exe_path, MAX_PATH);
    if (exe_len == 0 || exe_len >= MAX_PATH) {
        LOG_FATAL("Unable to determine installed EXE path for singleton guard.");
        return EXIT_FAILURE;
    }
    CharLowerBuffW(exe_path, exe_len);
    uint64_t exe_key = UINT64_C(14695981039346656037);
    for (DWORD k = 0; k < exe_len; ++k) {
        exe_key ^= (uint16_t)exe_path[k];
        exe_key *= UINT64_C(1099511628211);
    }
    wchar_t global_name[96], local_name[96];
    swprintf(global_name, 96, L"Global\\ADBlockWebServer_%016llx",
             (unsigned long long)exe_key);
    swprintf(local_name, 96, L"Local\\ADBlockWebServer_%016llx",
             (unsigned long long)exe_key);
    HANDLE single = CreateMutexW(NULL, FALSE, global_name);
    DWORD mutex_status = GetLastError();
    if (single == NULL) {
        /* Standard user tokens may not be allowed to CREATE in Global\\.
         * Falling back to Local\\ is vital; access denied is not proof
         * that this particular executable is already running. */
        single = CreateMutexW(NULL, FALSE, local_name);
        mutex_status = GetLastError();
    }
    if (single != NULL && mutex_status == ERROR_ALREADY_EXISTS) {
        UINT show = RegisterWindowMessageW(L"ADBlockShowDashboard");
        if (show != 0) PostMessageW(HWND_BROADCAST, show, 0, 0);
        LOG_INFO("ADBlock: same installed executable already running - exiting.");
        CloseHandle(single);
        return 0;
    }
    if (single == NULL) {
        LOG_WARN("Per-install mutex unavailable; requiring exclusive resource ownership.");
    }'''
    source = source[:left] + replacement + source[right:]
    if "android/log.h" not in source or "win32_dirent.h" not in source:
        raise ValueError("portable source guards unexpectedly changed")
    spec = importlib.util.spec_from_file_location("listen_overlay", pathlib.Path(__file__).with_name("listen-core-overlay.py"))
    overlay = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(overlay)
    source = overlay.prepare_listener(source)
    spec = importlib.util.spec_from_file_location("restart_overlay", pathlib.Path(__file__).with_name("restart-core-overlay.py"))
    restart = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(restart)
    source = restart.prepare_restart(source)
    spec = importlib.util.spec_from_file_location("logs_overlay", pathlib.Path(__file__).with_name("logs-core-overlay.py"))
    logs = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(logs)
    source = logs.prepare_logs(source)
    spec = importlib.util.spec_from_file_location("ca_overlay", pathlib.Path(__file__).with_name("ca-core-overlay.py"))
    ca = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ca)
    source = ca.prepare_ca(source)
    # Parse arguments before the singleton guard, but defer resource/CA
    # initialization until a real server has acquired its normal guard.
    # Registry-only commands do not own a server or its control token.
    def autostart_hook(old, new):
        nonlocal source
        if source.count(old) != 1:
            raise ValueError("autostart command hook changed: " + old[:80])
        source = source.replace(old, new, 1)
    autostart_hook('    setup_resources_dir(&s, rpath);\n    return s;',
                   '''    int path_length=snprintf(s.resource_dir,sizeof(s.resource_dir),"%s",rpath);
    if (path_length<0 || (size_t)path_length>=sizeof(s.resource_dir)) {
        s_cli_error="Resource directory path too long"; return s;
    }
    s.init=true;
    return s;''')
    parse_block = '''    struct settings s = parse_cli_parameters(argc, argv);
    if (!s.init) {
        LOG_FATAL("Bad parameters.%s%s", s_cli_error != NULL ? " " : "",
                  s_cli_error != NULL ? s_cli_error : "");
        return EXIT_FAILURE;
    }
'''
    autostart_hook(parse_block, '''    if (!s.autostart) {
        char resource_path[PATH_MAX];
        memcpy(resource_path,s.resource_dir,sizeof(resource_path));
#ifdef _WIN32
        /* Keep this exclusive handle for the process lifetime. Autostart-only
         * actions skip both the guard and all resource initialization. */
        HANDLE resource_owner=resource_owner_acquire(resource_path);
        if (resource_owner==INVALID_HANDLE_VALUE) {
            LOG_FATAL("Resource ownership unavailable (Win32 error %lu); no CA or token written",
                      (unsigned long)GetLastError());
            return EXIT_FAILURE;
        }
#endif
        s.init=false;
        if (!setup_resources_dir(&s,resource_path)) return EXIT_FAILURE;
    }
''')
    autostart_hook('#ifdef _WIN32\n    /*\n     * Single instance.',
                   parse_block+'#ifdef _WIN32\n    /*\n     * Single instance.')
    autostart_hook('    wchar_t exe_path[MAX_PATH];\n    DWORD exe_len = GetModuleFileNameW(NULL, exe_path, MAX_PATH);',
                   '''    HANDLE single=NULL;
    if (!s.autostart) {
    wchar_t exe_path[MAX_PATH];
    DWORD exe_len = GetModuleFileNameW(NULL, exe_path, MAX_PATH);''')
    autostart_hook('    HANDLE single = CreateMutexW(NULL, FALSE, global_name);',
                   '    single = CreateMutexW(NULL, FALSE, global_name);')
    autostart_hook('        LOG_WARN("Per-install mutex unavailable; requiring exclusive resource ownership.");\n    }\n#endif',
                   '        LOG_WARN("Per-install mutex unavailable; requiring exclusive resource ownership.");\n    }\n    }\n#endif')
    autostart_hook('    if (control_token_init(s.resource_dir))\n        LOG_INFO("control: token written to resources/control_token.txt");\n    else\n        LOG_WARN("control: could not write resources/control_token.txt - "\n                 "dashboard /control calls will be refused");',
                   '''    if (!s.autostart) {
        if (control_token_init(s.resource_dir))
            LOG_INFO("control: token written to resources/control_token.txt");
        else
            LOG_WARN("control: could not write resources/control_token.txt - "
                     "dashboard /control calls will be refused");
    }''')
    autostart_hook('#include "mongoose/mongoose.h"', '#include "mongoose/mongoose.h"\n#ifdef _WIN32\n#include "resource_owner_win32.h"\n#endif')
    # Shared listener lifetime policy, applied after listener/log overlays.
    def listener_hook(old, new):
        nonlocal source
        if source.count(old) != 1:
            raise ValueError("listener activity hook changed: " + old[:80])
        source = source.replace(old, new, 1)
    # Preserve raw lifetime counts, as in Android #140. The GUI already
    # handles an invalid denominator; clamping the count hides that evidence.
    listener_hook("    if (blk > req) blk = req;   /* lifetime counters can be inconsistent */\n"
                  "    double block_rate = req > 0 ? (double)blk * 100.0 / (double)req : 0.0;",
                  "    double block_rate = req > 0 && blk <= req ? (double)blk * 100.0 / (double)req : 0.0;")
    # Sync the existing opt-in CONNECT refusal lifecycle, not Android-only
    # response-shedding features. A missing policy means disabled.
    listener_hook('    FILE *fp = fopen(path, "r");\n    if (!fp) return;\n    char line[64];',
                  '    FILE *fp = fopen(path, "r");\n'
                  '    if (!fp) {\n'
                  '        if (errno == ENOENT) { strcpy(s_pin_mode, "off"); s_pin_bypass_count = 0; }\n'
                  '        return;\n'
                  '    }\n    char line[64];')
    listener_hook('    fclose(fp);\n}\n\nstatic bool pin_mode_deny(void)',
                  '    fclose(fp);\n    if (strcmp(s_pin_mode, "deny") != 0) s_pin_bypass_count = 0;\n}\n\nstatic bool pin_mode_deny(void)')
    listener_hook('static bool pin_uid_bypassed(uid_t uid) {\n    if (uid == (uid_t)-1) return false;',
                  'static bool pin_uid_bypassed(uid_t uid) {\n    if (!pin_mode_deny() || uid == (uid_t)-1 || uid == 0) return false;')
    listener_hook('/* 每次 TLS 握手失败都会走到这里：按 uid 记数，窗口内累积到阈值即视为固定证书。 */',
                  '''/* Reuse expired cooldown slots, never evict an active one. */
static bool pin_record_cooldown(uid_t uid, uint64_t now) {
    int slot = -1;
    for (int i = 0; i < s_pin_bypass_count; i++) {
        if (s_pin_bypass[i].uid == uid) { slot = i; break; }
        if (slot < 0 && s_pin_bypass[i].until_ms <= now) slot = i;
    }
    if (slot < 0) {
        if (s_pin_bypass_count >= APP_STATS_MAX) return false;
        slot = s_pin_bypass_count++;
    }
    s_pin_bypass[slot].uid = uid;
    s_pin_bypass[slot].until_ms = now + PIN_BYPASS_MS;
    return true;
}

/* Repeated TLS failures do not establish certificate pinning. */''')
    listener_hook('''    if (s_pin_bypass_count < APP_STATS_MAX) {
        s_pin_bypass[s_pin_bypass_count].uid = uid;
        s_pin_bypass[s_pin_bypass_count].until_ms = now + PIN_BYPASS_MS;
        s_pin_bypass_count++;
    }''', '    if (!pin_record_cooldown(uid, now)) return;')
    listener_hook('''    if (pin_mode_deny() && pin_uid_bypassed(chk_uid) && hm->method.len == 7 &&
        memcmp(hm->method.buf, "CONNECT", 7) == 0) {''',
                  '''    if (hm->method.len == 7 && memcmp(hm->method.buf, "CONNECT", 7) == 0)
        pin_policy_reload(s->resource_dir);
    if (pin_uid_bypassed(chk_uid) && hm->method.len == 7 &&
        memcmp(hm->method.buf, "CONNECT", 7) == 0) {''')
    listener_hook('#include "mongoose/mongoose.h"',
                  '#include "mongoose/mongoose.h"\n#include "listener_activity.h"')
    listener_hook("""        uint64_t t = mg_millis();
        memcpy(c->data, &t, sizeof(t));
        c->data[sizeof(t)] = 1;""", """        listener_touch(c, mg_millis());
        c->data[sizeof(uint64_t)] = 1;""")
    listener_hook("""        proxy_drop_for_client(c);
        /* Unregister from the WS push list. */
        pthread_mutex_lock(&s_sni_mutex);
        for (int i = 0; i < WS_PUSH_MAX; i++) {
            if (ws_clients[i] == c) { ws_clients[i] = NULL; break; }
        }
        pthread_mutex_unlock(&s_sni_mutex);""", """        if (s_proxy_active) proxy_drop_for_client(c);
        if (c->is_websocket) {
            pthread_mutex_lock(&s_sni_mutex);
            for (int i = 0; i < WS_PUSH_MAX; i++) {
                if (ws_clients[i] == c) { ws_clients[i] = NULL; break; }
            }
            pthread_mutex_unlock(&s_sni_mutex);
        }""")
    listener_hook("""    /* Idle-timeout enforcement */
    if (ev == MG_EV_POLL && c->data[sizeof(uint64_t)]) {
        /* A transparent-proxy request may legitimately take longer than the
           idle timeout, so it is exempt while it is in flight. */
        if (proxy_busy(c)) return;
        uint64_t accepted_at; memcpy(&accepted_at, c->data, sizeof(accepted_at));
        if (mg_millis() - accepted_at > IDLE_TIMEOUT_MS) {
            c->is_draining = 1; return;
        }
    }""", """    if (ev == MG_EV_POLL) {
        if (listener_idle_due(c, *(const uint64_t *)ev_data, IDLE_TIMEOUT_MS) &&
            !proxy_busy(c)) c->is_draining = 1;
        else listener_trim_idle(c, *(const uint64_t *)ev_data);
        return;
    }
    if (ev == MG_EV_WRITE) {
        if (c->data[sizeof(uint64_t)] && *(const long *)ev_data > 0)
            listener_touch(c, mg_millis());
        return;
    }""")
    listener_hook("    if (ev != MG_EV_HTTP_MSG) return;",
                  "    if (ev != MG_EV_HTTP_MSG) return;\n    listener_touch(c, mg_millis());")
    # Coalesce stats pushes on the listener loop. A pending bit belongs to
    # a subscriber slot; close clears it before that slot can be reused.
    listener_hook("static struct mg_connection *ws_clients[WS_PUSH_MAX] = {0};",
                  "static struct mg_connection *ws_clients[WS_PUSH_MAX] = {0};\n"
                  "static uint32_t s_ws_pending;\n"
                  "static uint64_t s_ws_last_push_ms;")
    listener_hook("if (ws_clients[i] == c) { ws_clients[i] = NULL; break; }",
                  "if (ws_clients[i] == c) { ws_clients[i] = NULL; s_ws_pending &= ~(UINT32_C(1) << i); break; }")
    left, right = function_span(source, "static void ws_push_broadcast(")
    source = source[:left] + """static void ws_push_broadcast(struct settings *s) {
    if (!s || !s->init) return;
    for (int i = 0; i < WS_PUSH_MAX; ++i)
        if (ws_clients[i] && !ws_clients[i]->is_closing && !ws_clients[i]->is_draining)
            s_ws_pending |= UINT32_C(1) << i;
}

static bool ws_send_snapshot(struct mg_connection *cl, const char *body, size_t len) {
    size_t expected = len + (len < 126 ? 2 : len <= 65535 ? 4 : 10);
    size_t sent = mg_ws_send(cl, body, len, WEBSOCKET_OP_TEXT);
    if (sent == expected) return true;
    if (sent != 0) cl->is_closing = 1; /* incomplete frame */
    return false;
}

/* Event-loop owned; no queue of historical snapshots. Retry slow subscribers
   after their existing output drains, and build at most one snapshot per second. */
static void ws_push_flush(struct settings *s, uint64_t now) {
    if (!s_ws_pending || (s_ws_last_push_ms && now - s_ws_last_push_ms < 1000)) return;
    uint32_t ready = 0;
    for (int i = 0; i < WS_PUSH_MAX; ++i) {
        uint32_t bit = UINT32_C(1) << i;
        if (!(s_ws_pending & bit)) continue;
        struct mg_connection *cl = ws_clients[i];
        if (!cl || cl->is_closing || cl->is_draining) s_ws_pending &= ~bit;
        else if (cl->send.len == 0) ready |= bit;
    }
    if (!ready) return;
    s_ws_last_push_ms = now;
    char body[STATS_JSON_BUF];
    int n = build_stats_json(s, body, sizeof(body));
    if (n <= 0) return;
    for (int i = 0; i < WS_PUSH_MAX; ++i) {
        uint32_t bit = UINT32_C(1) << i;
        if (!(ready & bit)) continue;
        struct mg_connection *cl = ws_clients[i];
        if (ws_send_snapshot(cl, body, (size_t)n)) s_ws_pending &= ~bit;
    }
}""" + source[right:]
    listener_hook("            if (n > 0) mg_ws_send(c, body, (size_t)n, WEBSOCKET_OP_TEXT);",
                  "            if (n > 0 && !ws_send_snapshot(c, body, (size_t)n))\n"
                  "                c->is_closing = 1; /* initial snapshot cannot be silently lost */")
    listener_hook("        mg_mgr_poll(mgr, 1000);\n        uint64_t now_ms = mg_millis();",
                  "        mg_mgr_poll(mgr, 1000);\n        uint64_t now_ms = mg_millis();\n        ws_push_flush(s, now_ms);")
    return source


if __name__ == "__main__":
    source = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
    prepared = prepare(source)
    output = pathlib.Path(sys.argv[2])
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(prepared, encoding="utf-8", newline="\n")
    print("Frozen portable core preserved; reviewed rules + Win32 instance isolation overlays generated")
