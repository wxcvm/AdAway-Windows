#ifndef ADBLOCK_CA_IDENTITY_H
#define ADBLOCK_CA_IDENTITY_H
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/pem.h>

#define ADBLOCK_CA_SHA_CAP 65
#define ADBLOCK_CA_PRIMARY_CERT "localhost-2410.crt"
#define ADBLOCK_CA_PRIMARY_KEY "localhost-2410.key"
#define ADBLOCK_CA_PENDING_CERT "localhost-2410-new.crt"
#define ADBLOCK_CA_PENDING_KEY "localhost-2410-new.key"

static inline bool ad_ca_sha_valid(const char *sha) {
    if (!sha || strlen(sha) != ADBLOCK_CA_SHA_CAP - 1) return false;
    for (size_t i = 0; i < ADBLOCK_CA_SHA_CAP - 1; ++i)
        if (!strchr("0123456789abcdef", sha[i])) return false;
    return true;
}
static inline bool ad_ca_fingerprint(X509 *cert, char out[ADBLOCK_CA_SHA_CAP]) {
    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned int len = 0;
    if (!out) return false;
    out[0] = 0;
    if (!cert || !X509_digest(cert, EVP_sha256(), md, &len) || len != 32) return false;
    for (unsigned int i = 0; i < len; ++i) {
        out[2*i] = "0123456789abcdef"[md[i] >> 4];
        out[2*i+1] = "0123456789abcdef"[md[i] & 15];
    }
    out[64] = 0;
    return true;
}
static inline bool ad_ca_matches(X509 *cert, const char *wanted) {
    char sha[ADBLOCK_CA_SHA_CAP];
    return ad_ca_sha_valid(wanted) && ad_ca_fingerprint(cert, sha) && strcmp(sha, wanted) == 0;
}
static inline bool ad_ca_parse_status(const char *body, char active[ADBLOCK_CA_SHA_CAP],
                                      char pending[ADBLOCK_CA_SHA_CAP]) {
    if (!active || !pending) return false;
    active[0] = pending[0] = 0;
    if (!body || strncmp(body, "active=", 7) != 0 || strlen(body) < 81 ||
        strncmp(body + 71, " pending=", 9) != 0) return false;
    char a[ADBLOCK_CA_SHA_CAP], p[ADBLOCK_CA_SHA_CAP];
    memcpy(a, body + 7, 64); a[64] = 0;
    if (!ad_ca_sha_valid(a)) return false;
    if (strcmp(body + 80, "-") == 0) p[0] = 0;
    else {
        if (strlen(body + 80) != 64) return false;
        memcpy(p, body + 80, sizeof(p));
        if (!ad_ca_sha_valid(p)) return false;
    }
    memcpy(active, a, sizeof(a));
    if (p[0]) memcpy(pending, p, sizeof(p));
    return true;
}
/* Validate the exact PEM bytes offered to the listener (not their timestamps
   or the certificate filename). An old/damaged/mismatched leaf is regenerated. */
static inline bool ad_ca_leaf_matches(X509 *ca, const void *cert, size_t cert_n,
                                      const void *key, size_t key_n) {
    if (!ca || !cert || !key || !cert_n || !key_n || cert_n > 65536 || key_n > 65536)
        return false;
    BIO *cb = BIO_new_mem_buf(cert, (int)cert_n);
    BIO *kb = BIO_new_mem_buf(key, (int)key_n);
    X509 *leaf = cb ? PEM_read_bio_X509(cb, NULL, NULL, NULL) : NULL;
    EVP_PKEY *priv = kb ? PEM_read_bio_PrivateKey(kb, NULL, NULL, NULL) : NULL;
    EVP_PKEY *issuer = X509_get_pubkey(ca);
    bool valid = leaf && priv && issuer && X509_check_ca(leaf) == 0 &&
        X509_check_private_key(leaf, priv) == 1 &&
        X509_NAME_cmp(X509_get_issuer_name(leaf), X509_get_subject_name(ca)) == 0 &&
        X509_verify(leaf, issuer) == 1 &&
        X509_cmp_current_time(X509_get0_notBefore(leaf)) < 0 &&
        X509_cmp_current_time(X509_get0_notAfter(leaf)) > 0 &&
        X509_check_host(leaf, "localhost", 0, X509_CHECK_FLAG_NEVER_CHECK_SUBJECT, NULL) == 1 &&
        X509_check_ip_asc(leaf, "127.0.0.1", 0) == 1 &&
        X509_check_ip_asc(leaf, "::1", 0) == 1;
    X509_free(leaf); EVP_PKEY_free(priv); EVP_PKEY_free(issuer);
    BIO_free(cb); BIO_free(kb);
    return valid;
}
#endif
