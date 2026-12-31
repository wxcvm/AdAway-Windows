"""Extract the real listener registry and close-event guard for a loopback-only test."""
import pathlib
import sys

source = pathlib.Path(sys.argv[1]).read_text()
start = source.index("#define LISTENER_MAX 12")
end = source.index("#ifdef _WIN32\n/* Is another instance already running?", start)
guard = "if (c->is_listening) { listener_closed(c); return; }"
if source.count(guard) != 1:
    raise ValueError("Expected exact production listener close hook")
fixture = r'''
#ifndef _WIN32
#define _DEFAULT_SOURCE
#else
#include <winsock2.h>
#include <windows.h>
#endif
#include "mongoose/mongoose.h"
#include <assert.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#ifndef _WIN32
#include <unistd.h>
#endif
#define LOG_INFO(...) ((void)0)
#define LOG_WARN(...) ((void)0)
''' + source[start:end] + r'''
static int client_closes;
static void event(struct mg_connection *c,int ev,void *data) {
    (void)data;
    if (ev==MG_EV_CLOSE) {
        ''' + guard + r'''
        ++client_closes;
    }
}

int main(void) {
    struct mg_mgr manager;
    mg_mgr_init(&manager);
    struct mg_connection *h=bind_try(&manager,"http://127.0.0.1:0",event,NULL,"http");
    struct mg_connection *s=bind_try(&manager,"http://127.0.0.1:0",event,NULL,"https");
    assert(h && s && h->is_listening && s->is_listening);
    listener_record("missing","http://127.0.0.1:1",NULL);
    s_main_http_bound=true;
    assert(s_listener_count==3 && s_listeners[0].bound && s_listeners[1].bound && !s_listeners[2].bound);
    char url[96];
    snprintf(url,sizeof(url),"http://127.0.0.1:%u",(unsigned)mg_ntohs(h->loc.port));
    struct mg_connection *client=mg_connect(&manager,url,event,NULL);
    assert(client);
    client->is_closing=1;
    for (int i=0;i<10 && !client_closes;i++) mg_mgr_poll(&manager,10);
    assert(client_closes && s_main_http_bound && s_listeners[0].bound && s_listeners[1].bound);
    s->is_closing=1;
    for (int i=0;i<10 && s_listeners[1].bound;i++) mg_mgr_poll(&manager,10);
    assert(!s_listeners[1].bound && !s_listeners[1].connection && s_listeners[0].bound && s_main_http_bound);
    h->is_closing=1;
    for (int i=0;i<10 && s_main_http_bound;i++) mg_mgr_poll(&manager,10);
    assert(!s_main_http_bound && !s_listeners[0].bound && !s_listeners[0].connection);
    assert(!s_listeners[2].bound && !s_listeners[2].connection);
    mg_mgr_free(&manager);
    puts("PASS: actual Mongoose listener closes update registry and main state; client closes and failed rows remain isolated");
    return 0;
}
'''
pathlib.Path(sys.argv[2]).write_text(fixture)
