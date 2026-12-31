/* Disposable real files and certificates. Never touch a system trust store. */
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif
#include "ca_rotation_files.h"
#include <assert.h>
#include <openssl/x509v3.h>

/* wincrypt.h may define X509_NAME as a numeric object identifier after
   OpenSSL declared its X509_NAME type. This test needs the OpenSSL type
   only; do not let the Windows macro turn a declaration into an expression. */
#ifdef X509_NAME
#undef X509_NAME
#endif

#define CHECK(x) do { if (!(x)) {fprintf(stderr,"FAIL %s:%d: %s\n",__FILE__,__LINE__,#x);exit(1);} } while (0)
static unsigned serial = 1;
static unsigned cases;
static bool extension(X509 *cert, X509 *issuer, int nid, const char *value) {
    X509V3_CTX ctx;
    X509V3_set_ctx(&ctx,issuer,cert,NULL,NULL,0);
    X509_EXTENSION *e=X509V3_EXT_conf_nid(NULL,&ctx,nid,value);
    bool ok=e && X509_add_ext(cert,e,-1);
    X509_EXTENSION_free(e);
    return ok;
}
static X509 *test_cert(EVP_PKEY *key,X509 *issuer,EVP_PKEY *sign) {
    X509 *cert=X509_new(); CHECK(cert);
    CHECK(X509_set_version(cert,2));
    CHECK(ASN1_INTEGER_set(X509_get_serialNumber(cert),serial++));
    CHECK(X509_gmtime_adj(X509_getm_notBefore(cert),-3600));
    CHECK(X509_gmtime_adj(X509_getm_notAfter(cert),86400L*365));
    CHECK(X509_set_pubkey(cert,key));
    X509_NAME *name=X509_get_subject_name(cert);
    CHECK(X509_NAME_add_entry_by_txt(name,"CN",MBSTRING_ASC,
        (const unsigned char *)(issuer?"localhost":"ADBlock Root CA"),-1,-1,0));
    CHECK(X509_set_issuer_name(cert,issuer?X509_get_subject_name(issuer):name));
    CHECK(extension(cert,issuer?issuer:cert,NID_basic_constraints,issuer?"critical,CA:FALSE":"critical,CA:TRUE"));
    CHECK(extension(cert,issuer?issuer:cert,NID_key_usage,issuer?"digitalSignature":"critical,keyCertSign,cRLSign"));
    if (issuer) CHECK(extension(cert,issuer,NID_subject_alt_name,"DNS:localhost,IP:127.0.0.1,IP:::1"));
    CHECK(X509_sign(cert,sign?sign:key,EVP_sha256())>0);
    return cert;
}
static int gen(const char *cp,const char *kp) {
    EVP_PKEY *key=EVP_PKEY_Q_keygen(NULL,NULL,"EC","P-256"); CHECK(key);
    X509 *cert=test_cert(key,NULL,NULL);
    FILE *kf=ad_ca_fopen(kp,"wb"),*cf=ad_ca_fopen(cp,"wb");
    CHECK(kf && cf);
    CHECK(ad_ca_finish(kf,PEM_write_PrivateKey(kf,key,NULL,NULL,0,NULL,NULL)==1));
    CHECK(ad_ca_finish(cf,PEM_write_X509(cf,cert)==1));
    EVP_PKEY_free(key);X509_free(cert);
    return EXIT_SUCCESS;
}
static int fail_gen(const char *cp,const char *kp) {
    (void)cp; FILE *f=ad_ca_fopen(kp,"wb");
    CHECK(f && fputs("deliberate partial stage",f)>=0 && fclose(f)==0);
    return EXIT_FAILURE;
}
static void check_sha(const char *cp,const char *kp,const char *wanted) {
    char got[ADBLOCK_CA_SHA_CAP];CHECK(ad_ca_pair_sha(cp,kp,got)&&!strcmp(got,wanted));
}
static void copy_publish(const char *src,const char *dst) {
    char stage[AD_CA_PATH_CAP];CHECK(ad_ca_stage(dst,stage)&&ad_ca_copy(src,stage));
    CHECK(ad_ca_move(stage,dst,true));ad_ca_stage_cleanup(stage);
}
static void leaf_test(X509 *root,EVP_PKEY *rootkey,X509 *other) {
    EVP_PKEY *key=EVP_PKEY_Q_keygen(NULL,NULL,"EC","P-256");
    EVP_PKEY *wrong=EVP_PKEY_Q_keygen(NULL,NULL,"EC","P-256");
    CHECK(key && wrong);
    X509 *leaf=test_cert(key,root,rootkey);
    BIO *certbio=BIO_new(BIO_s_mem()),*keybio=BIO_new(BIO_s_mem()),*wrongbio=BIO_new(BIO_s_mem());
    CHECK(certbio && keybio && wrongbio);
    CHECK(PEM_write_bio_X509(certbio,leaf));
    CHECK(PEM_write_bio_PrivateKey(keybio,key,NULL,NULL,0,NULL,NULL));
    CHECK(PEM_write_bio_PrivateKey(wrongbio,wrong,NULL,NULL,0,NULL,NULL));
    char *cb=NULL,*kb=NULL,*wb=NULL;
    long cn=BIO_get_mem_data(certbio,&cb),kn=BIO_get_mem_data(keybio,&kb),wn=BIO_get_mem_data(wrongbio,&wb);
    CHECK(cn>0&&kn>0&&wn>0);
    CHECK(ad_ca_leaf_matches(root,cb,(size_t)cn,kb,(size_t)kn)); ++cases;
    CHECK(!ad_ca_leaf_matches(other,cb,(size_t)cn,kb,(size_t)kn)); ++cases;
    CHECK(!ad_ca_leaf_matches(root,cb,(size_t)cn,wb,(size_t)wn)); ++cases;
    CHECK(!ad_ca_leaf_matches(root,cb,5,kb,(size_t)kn)); ++cases;
    BIO_free(certbio);BIO_free(keybio);BIO_free(wrongbio);X509_free(leaf);
    EVP_PKEY_free(key);EVP_PKEY_free(wrong);
}
int main(int argc,char **argv) {
    CHECK(argc==2);
    struct ad_ca_paths p;
    CHECK(ad_ca_paths_init(&p,argv[1]));
    const long long now=1780000000LL, after=now+90LL*86400;
    CHECK(ad_ca_select(&p)==AD_CA_NO_PAIR);
    CHECK(ad_ca_create(&p,false,now,NULL,gen)==AD_CA_OK); ++cases;
    X509 *old=NULL,*next=NULL;
    EVP_PKEY *oldkey=NULL,*nextkey=NULL;
    char a[ADBLOCK_CA_SHA_CAP],b[ADBLOCK_CA_SHA_CAP];
    CHECK(ad_ca_load_pair(p.crt,p.key,&old,&oldkey)&&ad_ca_fingerprint(old,a));
    CHECK(ad_ca_select(&p)==AD_CA_PRIMARY); ++cases;
    CHECK(ad_ca_create(&p,true,now,old,fail_gen)==AD_CA_IO);
    CHECK(ad_ca_select(&p)==AD_CA_PRIMARY&&ad_ca_missing(p.nc)&&ad_ca_missing(p.nk)&&ad_ca_missing(p.meta));
    check_sha(p.crt,p.key,a); ++cases;
    CHECK(ad_ca_create(&p,true,now,old,gen)==AD_CA_OK);
    CHECK(ad_ca_load_pair(p.nc,p.nk,&next,&nextkey)&&ad_ca_fingerprint(next,b)&&strcmp(a,b));
    check_sha(p.crt,p.key,a);
    CHECK(ad_ca_select(&p)==AD_CA_PENDING); ++cases;
    CHECK(ad_ca_create(&p,true,now,old,gen)==AD_CA_CONFLICT);
    check_sha(p.nc,p.nk,b); ++cases;
    CHECK(ad_ca_promote(&p,after-1,next)==AD_CA_WAIT); ++cases;
    CHECK(ad_ca_promote(&p,after,old)==AD_CA_RESTART_REQUIRED); ++cases;
    leaf_test(old,oldkey,next);
    leaf_test(next,nextkey,old);
    /* A crash after the first standard file was replaced cannot orphan the
       active new pair. Simulate the intermediate disk state exactly. */
    copy_publish(p.nc,p.crt);
    CHECK(!ad_ca_load_pair(p.crt,p.key,NULL,NULL));
    CHECK(ad_ca_select(&p)==AD_CA_PENDING); ++cases;
    CHECK(ad_ca_promote(&p,after,next)==AD_CA_OK);
    check_sha(p.crt,p.key,b);
    CHECK(ad_ca_select(&p)==AD_CA_PRIMARY&&ad_ca_missing(p.nc)&&ad_ca_missing(p.nk)&&ad_ca_missing(p.meta)); ++cases;
    /* Simulate verified promotion followed by interrupted deletion of the
       old pending filename. Resume cleanup without regenerating either CA. */
    copy_publish(p.key,p.nk);
    struct ad_ca_meta m={now,""};
    memcpy(m.sha,b,sizeof(b));
    CHECK(ad_ca_meta_write(p.meta,&m));
    CHECK(ad_ca_select(&p)==AD_CA_PRIMARY);
    CHECK(ad_ca_promote(&p,after,next)==AD_CA_OK);
    check_sha(p.crt,p.key,b); ++cases;
    /* Strict receipt parser, including complete current/pending fingerprints
       and the explicit no-pending state. */
    char msg[180],ret_a[ADBLOCK_CA_SHA_CAP],ret_b[ADBLOCK_CA_SHA_CAP];
    snprintf(msg,sizeof(msg),"active=%s pending=%s",a,b);
    CHECK(ad_ca_parse_status(msg,ret_a,ret_b)&&!strcmp(a,ret_a)&&!strcmp(b,ret_b)); ++cases;
    snprintf(msg,sizeof(msg),"active=%s pending=-",b);
    CHECK(ad_ca_parse_status(msg,ret_a,ret_b)&&!strcmp(b,ret_a)&&ret_b[0]==0); ++cases;
    msg[40]='z'; CHECK(!ad_ca_parse_status(msg,ret_a,ret_b)); ++cases;
    CHECK(!ad_ca_parse_status("active=short pending=-",ret_a,ret_b)); ++cases;
    /* Legacy metadata can be promoted; its fingerprint is bound first. */
    CHECK(ad_ca_create(&p,true,now,next,gen)==AD_CA_OK);
    X509 *third=NULL;
    char c[ADBLOCK_CA_SHA_CAP];
    CHECK(ad_ca_load_pair(p.nc,p.nk,&third,NULL)&&ad_ca_fingerprint(third,c));
    FILE *f=ad_ca_fopen(p.meta,"wb");
    CHECK(f&&fprintf(f,"{\"created_at\": %lld}\n",now)>0&&ad_ca_finish(f,true));
    CHECK(ad_ca_select(&p)==AD_CA_PENDING&&ad_ca_promote(&p,after,third)==AD_CA_OK);
    check_sha(p.crt,p.key,c); ++cases;
    /* A legacy incomplete standard pair is an error, not an instruction to
       silently produce an unrelated certificate. */
    CHECK(ad_ca_remove(p.key));
    CHECK(ad_ca_select(&p)==AD_CA_UNSAFE&&ad_ca_create(&p,false,now,NULL,gen)==AD_CA_CONFLICT);
    CHECK(!ad_ca_missing(p.crt)); ++cases;
    CHECK(ad_ca_remove(p.crt));
    X509_free(old);X509_free(next);X509_free(third);EVP_PKEY_free(oldkey);EVP_PKEY_free(nextkey);
    printf("PASS: %u CA lifecycle/issuer/receipt regression scenarios (isolated real OpenSSL files, no trust-store writes)\n",cases);
    return 0;
}
