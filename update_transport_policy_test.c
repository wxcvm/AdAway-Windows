#include "update_transport_policy.h"
#include <assert.h>
#include <stdio.h>

static void endpoint(const wchar_t *url, const wchar_t *host, unsigned port,
                     bool secure, const wchar_t *path) {
    struct update_endpoint parsed;
    assert(update_endpoint_parse(url, &parsed));
    assert(!wcscmp(parsed.host, host));
    assert(parsed.port == port && parsed.secure == secure);
    assert(!wcscmp(parsed.path, path));
}
int main(void) {
    endpoint(L"http://127.0.0.1:12345/rules?x=1#fragment", L"127.0.0.1", 12345, false, L"/rules?x=1");
    endpoint(L"https://lists.example", L"lists.example", 443, true, L"/");
    endpoint(L"HTTP://lists.example?x=1", L"lists.example", 80, false, L"/?x=1");
    endpoint(L"https://lists.example:8443/#fragment", L"lists.example", 8443, true, L"/");
    endpoint(L"http://[::1]:9999/file", L"::1", 9999, false, L"/file");
    endpoint(L"https://[2001:db8::1]/foo%2Fbar", L"2001:db8::1", 443, true, L"/foo%2Fbar");
    endpoint(L"https://example.com#x", L"example.com", 443, true, L"/");
    const wchar_t *invalid[] = {L"ftp://example.com", L"http://", L"https://?x=1",
        L"http://:80", L"http://example.com:0", L"http://example.com:65536",
        L"http://example.com:+80", L"http://example.com:", L"http://example.com:9999999999",
        L"http://user:password@example.com/rules", L"http://example.com\\bad",
        L"http://a b.test/rules", L"http://::1", L"http://[example.com]/",
        L"http://[::1", L"http://[::1]x/path", L"http://example.com%2fother",
        L"http://example.com;proxy"};
    struct update_endpoint e, mirror, mapped;
    for (unsigned i=0; i<sizeof(invalid)/sizeof(invalid[0]); ++i)
        assert(!update_endpoint_parse(invalid[i], &e));

    wchar_t long_url[UPDATE_PATH_CAP + UPDATE_HOST_CAP + 32];
    wcscpy(long_url, L"https://example.com/");
    size_t prefix = wcslen(long_url);
    for (unsigned i=0; i<UPDATE_PATH_CAP; ++i) long_url[prefix+i] = L'x';
    long_url[prefix+UPDATE_PATH_CAP] = 0;
    assert(!update_endpoint_parse(long_url, &e));

    assert(update_endpoint_parse(L"https://github.com/a", &e) && update_official_endpoint(&e));
    assert(update_endpoint_parse(L"https://release-assets.githubusercontent.com/a?q=1", &e) && update_official_endpoint(&e));
    assert(update_endpoint_parse(L"https://github.com.other/a", &e) && !update_official_endpoint(&e));
    assert(update_endpoint_parse(L"http://github.com/a", &e) && !update_official_endpoint(&e));
    assert(update_endpoint_parse(L"https://github.com:444/a", &e) && !update_official_endpoint(&e));
    assert(update_endpoint_parse(L"https://api.github.com/repos/project/assets/1", &e));

    assert(update_mirror_endpoint(L"https://mirror.example:8443/", &mirror));
    assert(update_mirror_request(&e, &mirror, &mapped));
    assert(mapped.secure && mapped.port == 8443 && !wcscmp(mapped.host, L"mirror.example"));
    assert(!wcscmp(mapped.path, L"/https://api.github.com/repos/project/assets/1"));
    assert(update_mirror_endpoint(L"mirror.example", &mirror));
    assert(!update_mirror_endpoint(L"http://mirror.example", &mirror));
    assert(!update_mirror_endpoint(L"https://mirror.example/path", &mirror));
    assert(!update_mirror_endpoint(L"https://mirror.example?q=1", &mirror));
    assert(!update_mirror_endpoint(L"https://user@mirror.example/", &mirror));

    const wchar_t *blocked_targets[]={
        L"http://127.0.0.1",L"http://127.255.255.255",L"http://127.1",
        L"http://0177.0.0.1",L"http://0x7f000001",L"http://0x7f.0x1",
        L"http://2130706433",L"http://127.0.0.1.",L"http://0.0.0.0",
        L"http://LOCALHOST.",L"http://foo.localhost",L"http://localhost.localdomain",
        L"http://loopback",L"http://shortname",L"http://a.local",
        L"http://169.254.1.1",L"http://[::]",L"http://[::1]",
        L"http://[0:0:0:0:0:0:0:1]",L"http://[::ffff:127.0.0.1]",
        L"http://[::ffff:7f00:1]",L"http://[::127.1.2.3]",L"http://[fe80::1]",
        L"http://[::ffff:169.254.1.1]",L"http://[1::2::3]",
        L"http://evil..example",L"http://-foo.example",L"http://foo-.example",
        L"http://foo_example.example",L"http://example.123"
    };
    for (unsigned i=0;i<sizeof(blocked_targets)/sizeof(blocked_targets[0]);++i) {
        assert(update_endpoint_parse(blocked_targets[i],&e));
        assert(!update_explicit_target_allowed(&e));
    }
    const wchar_t *allowed_targets[]={
        L"https://github.com",L"http://lists.example.invalid:1234",
        L"https://A.Example.COM.",L"https://xn--bcher-kva.example",
        L"http://192.0.2.3",L"http://10.0.0.2",
        L"https://[2001:db8::1]",L"http://[2001:db8:0:0:0:0:0:1]",
        L"http://[::ffff:192.0.2.3]"
    };
    for (unsigned i=0;i<sizeof(allowed_targets)/sizeof(allowed_targets[0]);++i) {
        assert(update_endpoint_parse(allowed_targets[i],&e));
        assert(update_explicit_target_allowed(&e));
    }
    assert(update_endpoint_parse(L"https://example.invalid:8443/dir/a?old=1",&e));
    assert(update_redirect_endpoint(&e,L"next?x=2#frag",&mapped));
    assert(mapped.secure && mapped.port==8443 && !wcscmp(mapped.path,L"/dir/next?x=2"));
    assert(update_redirect_endpoint(&e,L"/new?x=2",&mapped) && !wcscmp(mapped.path,L"/new?x=2"));
    assert(update_redirect_endpoint(&e,L"?new=3",&mapped) && !wcscmp(mapped.path,L"/dir/a?new=3"));
    assert(update_redirect_endpoint(&e,L"//other.invalid/path",&mapped) &&
           update_ieq(mapped.host,L"other.invalid") && mapped.secure && mapped.port==443);
    assert(update_redirect_endpoint(&e,L"https://127.0.0.1:5000/",&mapped) &&
           !update_explicit_target_allowed(&mapped));
    assert(!update_redirect_endpoint(&e,L"http://other.invalid/",&mapped));
    assert(!update_redirect_endpoint(&e,L"file:///other",&mapped));
    assert(!update_redirect_endpoint(&e,L"//user:pass@other.invalid/",&mapped));
    assert(!update_redirect_endpoint(&e,L"//other.invalid\\path",&mapped));
    assert(update_endpoint_parse(L"http://[2001:db8::1]:8080/a",&e));
    assert(update_redirect_endpoint(&e,L"/b",&mapped) && update_ieq(mapped.host,L"2001:db8::1") && mapped.port==8080);
    assert(update_redirect_endpoint(&e,L"https://other.invalid/b",&mapped) && mapped.secure);

    wchar_t proxy[UPDATE_PROXY_CAP];
    assert(update_proxy_endpoint(L"127.0.0.1:7890", proxy) && !wcscmp(proxy,L"127.0.0.1:7890"));
    assert(update_proxy_endpoint(L"http://proxy.example:8080/", proxy) && !wcscmp(proxy,L"proxy.example:8080"));
    assert(update_proxy_endpoint(L"[::1]:7890", proxy) && !wcscmp(proxy,L"[::1]:7890"));
    assert(!update_proxy_endpoint(L"HTTPS://proxy.example:8443", proxy));
    assert(!update_proxy_endpoint(L"socks5://proxy.example:1080", proxy));
    assert(!update_proxy_endpoint(L"http://user:secret@proxy.example", proxy));
    assert(!update_proxy_endpoint(L"http://proxy.example/subpath", proxy));
    assert(!update_proxy_endpoint(L"bad:99999", proxy));
    assert(!update_digest_shape(L""));
    assert(!update_digest_shape(L"sha256:1234"));
    assert(update_digest_shape(L"sha256:1177114d9bf58f070579b9da2ad373931010f701bb1f1432941cb15ad2526da9"));
    assert(update_remaining_ms(1000, 1000, 900)==900);
    assert(update_remaining_ms(1899, 1000, 900)==1);
    assert(update_remaining_ms(1900, 1000, 900)==0);
    assert(update_remaining_ms(2000, 1000, 900)==0);
    puts("PASS: HTTP(S) endpoint, authority/port/path bounds, independent official metadata origin, HTTPS mirror, explicit proxy, SHA-256 offer and remaining budget");
    return 0;
}
