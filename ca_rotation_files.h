#ifndef ADBLOCK_CA_ROTATION_FILES_H
#define ADBLOCK_CA_ROTATION_FILES_H
#include "ca_identity.h"
#include <errno.h>
#include <limits.h>
#include <time.h>
#include <sys/stat.h>
#include <openssl/rand.h>
#ifdef _WIN32
#include <windows.h>
#include <sddl.h>
#include <io.h>
#else
#include <fcntl.h>
#include <unistd.h>
#endif

#define AD_CA_PATH_CAP 4096
enum ad_ca_slot { AD_CA_NO_PAIR, AD_CA_PRIMARY, AD_CA_PENDING, AD_CA_UNSAFE };
struct ad_ca_paths {
    char crt[AD_CA_PATH_CAP], key[AD_CA_PATH_CAP], nc[AD_CA_PATH_CAP],
         nk[AD_CA_PATH_CAP], meta[AD_CA_PATH_CAP];
};
struct ad_ca_meta { long long created; char sha[ADBLOCK_CA_SHA_CAP]; };
enum ad_ca_result { AD_CA_OK, AD_CA_CONFLICT, AD_CA_WAIT, AD_CA_RESTART_REQUIRED, AD_CA_IO };
static inline bool ad_ca_path(char *out, size_t cap, const char *dir, const char *name) {
    int n = snprintf(out, cap, "%s/%s", dir, name);
    return n >= 0 && (size_t)n < cap;
}
static inline bool ad_ca_paths_init(struct ad_ca_paths *p, const char *dir) {
    return p && dir && *dir &&
        ad_ca_path(p->crt, sizeof(p->crt), dir, ADBLOCK_CA_PRIMARY_CERT) &&
        ad_ca_path(p->key, sizeof(p->key), dir, ADBLOCK_CA_PRIMARY_KEY) &&
        ad_ca_path(p->nc, sizeof(p->nc), dir, ADBLOCK_CA_PENDING_CERT) &&
        ad_ca_path(p->nk, sizeof(p->nk), dir, ADBLOCK_CA_PENDING_KEY) &&
        ad_ca_path(p->meta, sizeof(p->meta), dir, "ca_rotation.json");
}
/* Missing means ENOENT only; inaccessible/unreadable files are never replaced
   simply because they cannot be opened. */
static inline bool ad_ca_missing(const char *path) {
#ifdef _WIN32
    wchar_t wide[AD_CA_PATH_CAP];
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path, -1, wide, AD_CA_PATH_CAP) <= 0)
        return false;
    DWORD attr = GetFileAttributesW(wide);
    if (attr != INVALID_FILE_ATTRIBUTES) return false;
    DWORD e = GetLastError();
    return e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND;
#else
    struct stat st;
    return lstat(path, &st) != 0 && errno == ENOENT;
#endif
}
static inline FILE *ad_ca_fopen(const char *path, const char *mode) {
#ifdef _WIN32
    wchar_t wide[AD_CA_PATH_CAP], wm[8];
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path, -1, wide, AD_CA_PATH_CAP) <= 0 ||
        MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, mode, -1, wm, 8) <= 0) return NULL;
    return _wfopen(wide, wm);
#else
    return fopen(path, mode);
#endif
}
static inline bool ad_ca_remove(const char *path) {
#ifdef _WIN32
    wchar_t wide[AD_CA_PATH_CAP];
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path, -1, wide, AD_CA_PATH_CAP) <= 0) return false;
    return DeleteFileW(wide) || ad_ca_missing(path);
#else
    return unlink(path) == 0 || errno == ENOENT;
#endif
}
static inline bool ad_ca_move(const char *from, const char *to, bool replace) {
#ifdef _WIN32
    wchar_t wf[AD_CA_PATH_CAP], wt[AD_CA_PATH_CAP];
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, from, -1, wf, AD_CA_PATH_CAP) <= 0 ||
        MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, to, -1, wt, AD_CA_PATH_CAP) <= 0) return false;
    return MoveFileExW(wf, wt, MOVEFILE_WRITE_THROUGH | (replace ? MOVEFILE_REPLACE_EXISTING : 0)) != 0;
#else
    if (replace) return rename(from, to) == 0;
    if (link(from, to) != 0) return false;
    /* The destination is now published; don't report failure if only removal
       of the disposable source fails. */
    (void)unlink(from);
    return true;
#endif
}
/* Reserve exclusive same-directory staging paths. Windows private-key
   stages use a protected DACL granting owner/SYSTEM/administrators only.
   Public cert/metadata stages retain the directory's inherited visibility,
   and replacing a private key with its staged file retains key protection. */
static inline bool ad_ca_stage(const char *target, char out[AD_CA_PATH_CAP]) {
    unsigned char random[12];
    char hex[25];
    out[0] = 0;
    for (unsigned attempt = 0; attempt < 8; ++attempt) {
        if (RAND_bytes(random, sizeof(random)) != 1) return false;
        for (size_t i = 0; i < sizeof(random); ++i) {
            hex[2*i] = "0123456789abcdef"[random[i] >> 4];
            hex[2*i+1] = "0123456789abcdef"[random[i] & 15];
        }
        hex[24] = 0;
        int n = snprintf(out, AD_CA_PATH_CAP, "%s.%s.tmp", target, hex);
        if (n < 0 || n >= AD_CA_PATH_CAP) break;
#ifdef _WIN32
        wchar_t wide[AD_CA_PATH_CAP];
        PSECURITY_DESCRIPTOR sd = NULL;
        size_t len=strlen(target);
        bool is_key=len>=4 && strcmp(target+len-4,".key")==0;
        if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, out, -1, wide, AD_CA_PATH_CAP) <= 0)
            break;
        if (is_key && !ConvertStringSecurityDescriptorToSecurityDescriptorW(
                L"D:P(A;;FA;;;OW)(A;;FA;;;SY)(A;;FA;;;BA)", SDDL_REVISION_1, &sd, NULL))
            break;
        SECURITY_ATTRIBUTES attr = { sizeof(attr), sd, FALSE };
        HANDLE f = CreateFileW(wide, GENERIC_READ | GENERIC_WRITE, 0, is_key?&attr:NULL, CREATE_NEW,
                               FILE_ATTRIBUTE_NORMAL, NULL);
        DWORD e = GetLastError();
        if (sd) LocalFree(sd);
        if (f != INVALID_HANDLE_VALUE) { CloseHandle(f); return true; }
        if (e != ERROR_FILE_EXISTS && e != ERROR_ALREADY_EXISTS) break;
#else
        int fd = open(out, O_CREAT | O_EXCL | O_RDWR, 0600);
        if (fd >= 0) { close(fd); return true; }
        if (errno != EEXIST) break;
#endif
    }
    out[0] = 0;
    return false;
}
static inline bool ad_ca_finish(FILE *f, bool ok) {
    if (ok && fflush(f) != 0) ok = false;
#ifdef _WIN32
    if (ok && _commit(_fileno(f)) != 0) ok = false;
#else
    if (ok && fsync(fileno(f)) != 0) ok = false;
#endif
    return fclose(f) == 0 && ok;
}
static inline bool ad_ca_sync_stage(const char *path) {
    FILE *f=ad_ca_fopen(path,"r+b");
    return f && ad_ca_finish(f,true);
}
static inline bool ad_ca_copy(const char *from, const char *stage) {
    FILE *in = ad_ca_fopen(from, "rb");
    if (!in) return false;
    FILE *out = ad_ca_fopen(stage, "wb");
    if (!out) { fclose(in); return false; }
    unsigned char buf[8192]; size_t n, total = 0;
    bool ok = true;
    while ((n = fread(buf, 1, sizeof(buf), in)) != 0) {
        total += n;
        if (total > 65536 || fwrite(buf, 1, n, out) != n) { ok = false; break; }
    }
    if (ferror(in)) ok = false;
    fclose(in);
    return ad_ca_finish(out, ok && total != 0);
}
static inline X509 *ad_ca_read_cert(const char *path) {
    FILE *f = ad_ca_fopen(path, "rb");
    if (!f) return NULL;
    X509 *cert = PEM_read_X509(f, NULL, NULL, NULL);
    fclose(f);
    return cert;
}
static inline EVP_PKEY *ad_ca_read_key(const char *path) {
    FILE *f = ad_ca_fopen(path, "rb");
    if (!f) return NULL;
    EVP_PKEY *key = PEM_read_PrivateKey(f, NULL, NULL, NULL);
    fclose(f);
    return key;
}
static inline bool ad_ca_load_pair(const char *cert_path, const char *key_path,
                                   X509 **cert_out, EVP_PKEY **key_out) {
    X509 *cert = ad_ca_read_cert(cert_path);
    EVP_PKEY *key = ad_ca_read_key(key_path);
    bool ok = cert && key && X509_check_ca(cert) > 0 &&
        X509_check_private_key(cert, key) == 1 &&
        X509_NAME_cmp(X509_get_subject_name(cert), X509_get_issuer_name(cert)) == 0 &&
        X509_verify(cert, key) == 1;
    if (cert_out) *cert_out = ok ? cert : NULL;
    if (key_out) *key_out = ok ? key : NULL;
    if (!ok || !cert_out) X509_free(cert);
    if (!ok || !key_out) EVP_PKEY_free(key);
    return ok;
}
static inline bool ad_ca_pair_sha(const char *crt, const char *key,
                                  char sha[ADBLOCK_CA_SHA_CAP]) {
    X509 *cert = NULL;
    sha[0] = 0;
    bool ok = ad_ca_load_pair(crt, key, &cert, NULL) && ad_ca_fingerprint(cert, sha);
    X509_free(cert);
    return ok;
}
static inline bool ad_ca_meta_read(const char *path, struct ad_ca_meta *m) {
    FILE *f = ad_ca_fopen(path, "rb");
    if (!f) return false;
    char buf[256] = ""; size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    bool ok = !ferror(f) && n < sizeof(buf) - 1 && !memchr(buf, 0, n);
    fclose(f);
    if (!ok) return false;
    long long created = 0; int used = 0;
    char sha[ADBLOCK_CA_SHA_CAP] = "";
    /* Legacy v1.96 receipt has timestamp only. New receipt binds timestamp
       to the actual pending cert. Reject malformed/trailing/overflow input. */
    const char *prefix = "{\"created_at\":";
    if (strncmp(buf, prefix, strlen(prefix)) != 0) return false;
    const char *start = buf + strlen(prefix);
    while (*start == ' ' || *start == '\t') ++start;
    if (*start < '0' || *start > '9') return false;
    char *end = NULL;
    errno = 0;
    created = strtoll(start, &end, 10);
    if (errno || created <= 0 || !end) return false;
    while (*end == ' ' || *end == '\t') ++end;
    if (*end == ',') {
        if (sscanf(end, ",\"sha256\":\"%64[0-9a-f]\"}%n", sha, &used) != 1 ||
            !used || !ad_ca_sha_valid(sha)) return false;
        end += used;
    } else if (*end == '}') ++end;
    else return false;
    while (*end == '\r' || *end == '\n' || *end == ' ' || *end == '\t') ++end;
    if (*end) return false;
    m->created = created; memcpy(m->sha, sha, sizeof(sha));
    return true;
}
static inline bool ad_ca_meta_write(const char *stage, const struct ad_ca_meta *m) {
    FILE *f = ad_ca_fopen(stage, "wb");
    if (!f) return false;
    bool ok = fprintf(f, "{\"created_at\":%lld,\"sha256\":\"%s\"}\n", m->created, m->sha) > 0;
    return ad_ca_finish(f, ok);
}
static inline bool ad_ca_pending_sha(const struct ad_ca_paths *p, char sha[ADBLOCK_CA_SHA_CAP]) {
    struct ad_ca_meta m;
    if (!ad_ca_pair_sha(p->nc, p->nk, sha)) return false;
    /* A complete legacy pair without metadata may already have been used:
       keep its signing identity so upgrading never silently changes the CA.
       Missing receipt prevents retirement until explicitly recovered. */
    if (ad_ca_missing(p->meta)) return true;
    return ad_ca_meta_read(p->meta, &m) && (!m.sha[0] || strcmp(m.sha, sha) == 0);
}
static inline enum ad_ca_slot ad_ca_select(const struct ad_ca_paths *p) {
    char primary[ADBLOCK_CA_SHA_CAP], pending[ADBLOCK_CA_SHA_CAP];
    bool std_ok = ad_ca_pair_sha(p->crt, p->key, primary);
    if (ad_ca_pending_sha(p, pending)) return AD_CA_PENDING;
    bool pending_absent = ad_ca_missing(p->nc) && ad_ca_missing(p->nk);
    if (std_ok) {
        struct ad_ca_meta m;
        /* New transactional metadata is written before publishing either
           pending file. If interrupted, keep the complete primary. If the
           primary is already promoted, same rule covers partial cleanup. */
        if (pending_absent && ad_ca_missing(p->meta)) return AD_CA_PRIMARY;
        if (ad_ca_meta_read(p->meta, &m) && m.sha[0] &&
            (pending_absent || ad_ca_missing(p->nc) || ad_ca_missing(p->nk) ||
             strcmp(m.sha, primary) == 0)) return AD_CA_PRIMARY;
        /* Ambiguous/corrupt complete pending pair is not a valid new CA. */
        return AD_CA_UNSAFE;
    }
    if (pending_absent && ad_ca_missing(p->meta) && ad_ca_missing(p->crt) && ad_ca_missing(p->key))
        return AD_CA_NO_PAIR;
    return AD_CA_UNSAFE;
}
typedef int (*ad_ca_generate_fn)(const char *cert, const char *key);
static inline void ad_ca_stage_cleanup(const char *path) { if (*path) (void)ad_ca_remove(path); }
/* Publish metadata first, then two exclusive new filenames. In-flight files
   never overwrite an active/pending CA; first startup needs a complete pair. */
static inline enum ad_ca_result ad_ca_create(const struct ad_ca_paths *p, bool rotation,
                                             long long now, X509 *active, ad_ca_generate_fn generate) {
    if (!generate || now <= 0) return AD_CA_IO;
    char expected[ADBLOCK_CA_SHA_CAP];
    if (rotation) {
        if (ad_ca_select(p) != AD_CA_PRIMARY || !ad_ca_missing(p->nc) || !ad_ca_missing(p->nk) ||
            !ad_ca_missing(p->meta) || !ad_ca_pair_sha(p->crt, p->key, expected) ||
            !ad_ca_matches(active, expected)) return AD_CA_CONFLICT;
    } else if (ad_ca_select(p) != AD_CA_NO_PAIR) return AD_CA_CONFLICT;
    const char *crt = rotation ? p->nc : p->crt, *key = rotation ? p->nk : p->key;
    char ct[AD_CA_PATH_CAP] = "", kt[AD_CA_PATH_CAP] = "", mt[AD_CA_PATH_CAP] = "";
    bool cert_done = false, key_done = false, meta_done = false;
    struct ad_ca_meta m = { now, "" };
    enum ad_ca_result result = AD_CA_IO;
    if (!ad_ca_stage(crt, ct) || !ad_ca_stage(key, kt) || generate(ct, kt) != EXIT_SUCCESS ||
        !ad_ca_sync_stage(ct) || !ad_ca_sync_stage(kt) ||
        !ad_ca_pair_sha(ct, kt, m.sha)) goto done;
    if (rotation) {
        if (!ad_ca_stage(p->meta, mt) || !ad_ca_meta_write(mt, &m) ||
            !ad_ca_move(mt, p->meta, false)) goto done;
        meta_done = true;
    }
    if (!ad_ca_move(kt, key, false)) goto done;
    key_done = true;
    if (!ad_ca_move(ct, crt, false)) goto done;
    cert_done = true;
    if (!ad_ca_pair_sha(crt, key, expected) || strcmp(expected, m.sha) != 0) goto done;
    result = AD_CA_OK;
done:
    if (result != AD_CA_OK) {
        /* Remove only publications made by this attempt; leave metadata if
           cleanup did not complete so the partial state is diagnosable. */
        bool cleaned = true;
        if (cert_done && !ad_ca_remove(crt)) cleaned = false;
        if (key_done && !ad_ca_remove(key)) cleaned = false;
        if (cleaned && meta_done) (void)ad_ca_remove(p->meta);
    }
    ad_ca_stage_cleanup(ct); ad_ca_stage_cleanup(kt); ad_ca_stage_cleanup(mt);
    return result;
}
static inline bool ad_ca_partial_matches_primary(const struct ad_ca_paths *p, const char *sha) {
    X509 *primary = NULL;
    if (!ad_ca_load_pair(p->crt, p->key, &primary, NULL) || !ad_ca_matches(primary, sha)) {
        X509_free(primary); return false;
    }
    bool ok = true;
    if (!ad_ca_missing(p->nc)) {
        X509 *candidate = ad_ca_read_cert(p->nc);
        ok = ad_ca_matches(candidate, sha);
        X509_free(candidate);
    }
    if (ok && !ad_ca_missing(p->nk)) {
        EVP_PKEY *candidate = ad_ca_read_key(p->nk);
        ok = candidate && X509_check_private_key(primary, candidate) == 1;
        EVP_PKEY_free(candidate);
    }
    X509_free(primary);
    return ok;
}
/* Keep the complete pending signer available until BOTH standard files have
   been atomically replaced and verified. A crash during either replacement
   can still restart with new.*. A crash during cleanup can still restart with
   the verified standard pair. No in-place certificate/key truncation. */
static inline enum ad_ca_result ad_ca_promote(const struct ad_ca_paths *p, long long now,
                                              X509 *active) {
    struct ad_ca_meta m;
    if (!ad_ca_meta_read(p->meta, &m)) return AD_CA_CONFLICT;
    if (now < m.created || now - m.created < 90LL * 86400) return AD_CA_WAIT;
    char pending[ADBLOCK_CA_SHA_CAP], primary[ADBLOCK_CA_SHA_CAP];
    bool got_pending = ad_ca_pending_sha(p, pending);
    if (!got_pending) {
        /* Resume only cleanup of a previously verified promotion. */
        if (!m.sha[0] || !ad_ca_partial_matches_primary(p, m.sha)) return AD_CA_CONFLICT;
        if (!ad_ca_matches(active, m.sha)) return AD_CA_RESTART_REQUIRED;
        return ad_ca_remove(p->nc) && ad_ca_remove(p->nk) && ad_ca_remove(p->meta) ? AD_CA_OK : AD_CA_IO;
    }
    if (!ad_ca_matches(active, pending)) return AD_CA_RESTART_REQUIRED;
    char ct[AD_CA_PATH_CAP] = "", kt[AD_CA_PATH_CAP] = "", mt[AD_CA_PATH_CAP] = "", backup[AD_CA_PATH_CAP] = "";
    bool backup_owned = false;
    enum ad_ca_result result = AD_CA_IO;
    /* Upgrade legacy metadata to fingerprint-bound receipt before replacing
       anything; this also supports resuming partial cleanup. */
    if (!m.sha[0]) {
        memcpy(m.sha, pending, sizeof(m.sha));
        if (!ad_ca_stage(p->meta, mt) || !ad_ca_meta_write(mt, &m) ||
            !ad_ca_move(mt, p->meta, true)) goto done;
    }
    if (!(ad_ca_pair_sha(p->crt, p->key, primary) && strcmp(primary, pending) == 0)) {
        if (!ad_ca_stage(p->crt, ct) || !ad_ca_stage(p->key, kt) ||
            !ad_ca_copy(p->nc, ct) || !ad_ca_copy(p->nk, kt) ||
            !ad_ca_pair_sha(ct, kt, primary) || strcmp(primary, pending) != 0) goto done;
        if (!ad_ca_missing(p->crt)) {
            if (!ad_ca_stage(p->crt, backup) || !ad_ca_copy(p->crt, backup)) goto done;
            backup_owned = true;
        }
        if (!ad_ca_move(ct, p->crt, true)) goto done;
        if (!ad_ca_move(kt, p->key, true)) {
            /* The old key is untouched; restore its certificate if possible.
               Never remove the complete pending signer on this failure. */
            if (backup_owned) {
                if (!ad_ca_move(backup, p->crt, true)) backup[0] = 0; /* retain recovery copy */
            } else (void)ad_ca_remove(p->crt);
            goto done;
        }
        if (!ad_ca_pair_sha(p->crt, p->key, primary) || strcmp(primary, pending) != 0) goto done;
    }
    if (!ad_ca_remove(p->nc) || !ad_ca_remove(p->nk) || !ad_ca_remove(p->meta)) goto done;
    result = AD_CA_OK;
done:
    ad_ca_stage_cleanup(ct); ad_ca_stage_cleanup(kt); ad_ca_stage_cleanup(mt); ad_ca_stage_cleanup(backup);
    return result;
}
#endif
