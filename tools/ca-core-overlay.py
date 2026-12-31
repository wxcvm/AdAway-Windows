"""Windows CA identity and transaction hooks over the frozen portable source."""
def prepare_ca(source):
    def hook(old, new):
        nonlocal source
        if source.count(old) != 1:
            raise ValueError("CA overlay hook changed: " + old[:100])
        source = source.replace(old, new, 1)

    hook("struct ca_state { X509 *cert; EVP_PKEY *key; };",
         '#include "ca_rotation_files.h"\nstruct ca_state { X509 *cert; EVP_PKEY *key; };')
    root_start=source.index("static int generate_root_ca(")
    root_end=source.index("/* Load CA cert + key",root_start)
    root=source[root_start:root_end]
    if root.count("fopen(")!=2:
        raise ValueError("Root CA generation changed")
    source=source[:root_start]+root.replace("fopen(","ad_ca_fopen(")+source[root_end:]
    start = source.index("static int load_ca(const char *cert_path")
    end = source.index("\n/*", start)
    source = source[:start] + """static int load_ca(const char *cert_path, const char *key_path,
                   struct ca_state *out) {
    return ad_ca_load_pair(cert_path,key_path,&out->cert,&out->key)
        ? EXIT_SUCCESS : EXIT_FAILURE;
}
""" + source[end:]
    hook('static int leaf_files_fresh(const char *crt, const char *key, const char *dir) {',
         'static int leaf_files_fresh(const char *crt, const char *key) {')
    hook('    struct stat lf, cf;\n    if (stat(crt, &lf) != 0) return 0;\n'
         '    if (stat(key, &lf) != 0) return 0;\n    if (stat(crt, &lf) != 0) return 0;\n'
         '    char ca_path[PATH_MAX];\n    snprintf(ca_path, sizeof(ca_path), "%s/localhost-2410.crt", dir);\n'
         '    if (stat(ca_path, &cf) == 0 && lf.st_mtime < cf.st_mtime)\n'
         '        return 0;                                  /* older than the CA */',
         '    struct stat lf, kf;\n    if (stat(crt, &lf) != 0 || stat(key, &kf) != 0) return 0;\n'
         '    if (kf.st_mtime < lf.st_mtime) lf=kf;')
    hook('        if (leaf_files_fresh(crt, keyp, dir)) {\n'
         '            struct mg_str c, k;\n'
         '            if (mg_str_from_file(crt, &c) && mg_str_from_file(keyp, &k)) {',
         '        if (leaf_files_fresh(crt, keyp)) {\n'
         '            struct mg_str c={0}, k={0};\n'
         '            if (mg_str_from_file(crt,&c) && mg_str_from_file(keyp,&k) &&\n'
         '                ad_ca_leaf_matches(ca->cert,c.buf,c.len,k.buf,k.len)) {')
    hook('                LOG_INFO("make_cert(localhost): reusing the stored leaf");\n'
         '                return EXIT_SUCCESS;\n            }',
         '                LOG_INFO("make_cert(localhost): reusing leaf verified against active CA");\n'
         '                return EXIT_SUCCESS;\n            }\n'
         '            free((void *)c.buf); free((void *)k.buf);')
    # Runtime fingerprint is additive metadata on the live HTTP response,
    # separate from the persisted stats file and statistics fixture format.
    hook('        int n = build_stats_json(s, body, sizeof(body));\n'
         '        mg_http_reply(c, 200,\n'
         '                      "Content-Type: application/json\\r\\n"\n'
         '                      "Cache-Control: no-store\\r\\n", "%.*s", n, body);',
         '        int n = build_stats_json(s, body, sizeof(body));\n'
         '        char ca_sha[ADBLOCK_CA_SHA_CAP];\n'
         '        if (n>1 && body[0]==\'{\' && ad_ca_fingerprint(s->ca.cert,ca_sha))\n'
         '            mg_http_reply(c,200,"Content-Type: application/json\\r\\n"\n'
         '                "Cache-Control: no-store\\r\\n",\n'
         '                "{\\"active_ca_sha256\\":\\"%s\\",%.*s",ca_sha,n-1,body+1);\n'
         '        else mg_http_reply(c, 200,\n'
         '                      "Content-Type: application/json\\r\\n"\n'
         '                      "Cache-Control: no-store\\r\\n", "%.*s", n, body);')
    start = source.index('        /*\n         * ── manual, dual-CA rotation')
    end = source.index('        } else if (mg_strcmp(cmd, mg_str("reload_subscriptions"))', start)
    source = source[:start] + r'''        /* Public fingerprints only, sent over the existing token-protected
           loopback control endpoint. No private key or trust-store changes. */
        } else if (mg_strcmp(cmd,mg_str("ca_status")) == 0) {
            struct ad_ca_paths paths;
            char active[ADBLOCK_CA_SHA_CAP], pending[ADBLOCK_CA_SHA_CAP]="";
            if (!s_control_token[0] || !ad_ca_paths_init(&paths,s->resource_dir) || !ad_ca_fingerprint(s->ca.cert,active)) {
                mg_http_reply(c,503,"Content-Type: text/plain\r\n","CA signing identity unavailable");
            } else {
                if (!ad_ca_pending_sha(&paths,pending)) pending[0]=0;
                mg_http_reply(c,200,"Content-Type: text/plain\r\nCache-Control: no-store\r\n",
                              "active=%s pending=%s",active,pending[0]?pending:"-");
            }
        } else if (mg_strcmp(cmd,mg_str("rotate_ca")) == 0) {
            struct ad_ca_paths paths;
            enum ad_ca_result rc=ad_ca_paths_init(&paths,s->resource_dir)
                ? ad_ca_create(&paths,true,(long long)time(NULL),s->ca.cert,generate_root_ca) : AD_CA_IO;
            if (rc==AD_CA_OK) {
                LOG_INFO("CA rotation: new pair verified and committed; active signer unchanged until restart");
                mg_http_reply(c,200,"Content-Type: text/plain\r\n",
                    "OK: new CA staged; trust it explicitly before restarting; old CA files retained");
            } else {
                LOG_WARN("CA rotation refused or failed (result=%d); existing CA remains available",rc);
                mg_http_reply(c,rc==AD_CA_CONFLICT?409:500,"Content-Type: text/plain\r\n",
                    rc==AD_CA_CONFLICT?"ERROR: existing or incomplete CA rotation; no overwrite":
                    "ERROR: could not stage or publish new CA");
            }
        } else if (mg_strcmp(cmd,mg_str("drop_old_ca")) == 0) {
            struct ad_ca_paths paths;
            enum ad_ca_result rc=ad_ca_paths_init(&paths,s->resource_dir)
                ? ad_ca_promote(&paths,(long long)time(NULL),s->ca.cert) : AD_CA_IO;
            if (rc==AD_CA_OK) {
                LOG_INFO("CA rotation: standard pair verified before retirement cleanup");
                mg_http_reply(c,200,"Content-Type: text/plain\r\n",
                    "OK: new CA promoted and old CA files retired (trust stores unchanged)");
            } else {
                LOG_WARN("CA promotion not completed (result=%d); pending signer retained if needed",rc);
                mg_http_reply(c,rc==AD_CA_IO?500:409,"Content-Type: text/plain\r\n",
                    rc==AD_CA_WAIT?"WAIT: 90-day CA rotation period has not ended":
                    rc==AD_CA_RESTART_REQUIRED?"WAIT: trust new CA and restart before retiring old CA":
                    rc==AD_CA_CONFLICT?"ERROR: no validated rotation receipt":
                    "ERROR: promotion incomplete; retry after checking filesystem; signer retained");
            }
''' + source[end:]
    start = source.index('    char cert_path[PATH_MAX], key_path[PATH_MAX];\n'
                         '    snprintf(cert_path, sizeof(cert_path), "%s/localhost-2410.crt", rpath);')
    end = source.index('    /* Load CA into memory for SNI signing */', start)
    source = source[:start] + """    struct ad_ca_paths paths;
    if (!ad_ca_paths_init(&paths,rpath)) {
        LOG_FATAL("CA paths exceed the supported length"); return false;
    }
    enum ad_ca_slot slot=ad_ca_select(&paths);
    if (slot==AD_CA_NO_PAIR) {
        if (ad_ca_create(&paths,false,(long long)time(NULL),NULL,generate_root_ca)!=AD_CA_OK) {
            LOG_FATAL("Failed to create initial CA pair"); return false;
        }
        slot=AD_CA_PRIMARY;
    }
    if (slot==AD_CA_UNSAFE) {
        LOG_FATAL("Existing CA pair/rotation is incomplete or inconsistent; refusing regeneration");
        return false;
    }
    const char *cert_path=slot==AD_CA_PENDING?paths.nc:paths.crt;
    const char *key_path=slot==AD_CA_PENDING?paths.nk:paths.key;
    LOG_INFO("CA selection: %s pair",slot==AD_CA_PENDING?"pending":"primary");

""" + source[end:]
    return source
