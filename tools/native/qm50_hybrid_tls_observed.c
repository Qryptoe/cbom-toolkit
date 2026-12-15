/* Local synthetic TLS only: fresh ephemeral keys, memory BIOs, no network. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/x509v3.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/sslerr.h>

#define HOST "qm50.synthetic.invalid"
#define STEPS 128
#define REQUIRE(x) do { if (!(x)) { fprintf(stderr,"Failed: %s\n",#x); goto cleanup; } } while (0)

static int add_ext(X509 *cert, int nid, const char *value) {
    X509_EXTENSION *ext=X509V3_EXT_conf_nid(NULL,NULL,nid,(char *)value);
    int ok=ext && X509_add_ext(cert,ext,-1)==1;
    X509_EXTENSION_free(ext);
    return ok;
}

/* Deliberately pin a fresh self-signed test leaf, not system trust. */
static X509 *make_cert(EVP_PKEY *key) {
    X509 *cert=X509_new();
    X509_NAME *name;
    if (!cert || X509_set_version(cert,2)!=1 ||
        ASN1_INTEGER_set(X509_get_serialNumber(cert),1)!=1 ||
        !X509_gmtime_adj(X509_getm_notBefore(cert),-60) ||
        !X509_gmtime_adj(X509_getm_notAfter(cert),3600) ||
        X509_set_pubkey(cert,key)!=1) goto fail;
    name=X509_get_subject_name(cert);
    if (!name || X509_NAME_add_entry_by_txt(name,"CN",MBSTRING_ASC,
            (const unsigned char *)HOST,-1,-1,0)!=1 || X509_set_issuer_name(cert,name)!=1 ||
        !add_ext(cert,NID_basic_constraints,"critical,CA:FALSE") ||
        !add_ext(cert,NID_subject_alt_name,"DNS:" HOST) ||
        !add_ext(cert,NID_ext_key_usage,"serverAuth") ||
        !add_ext(cert,NID_key_usage,"critical,digitalSignature") ||
        X509_sign(cert,key,EVP_sha256())<=0) goto fail;
    return cert;
fail:
    X509_free(cert); return NULL;
}

/* The client message callback supplies received ServerHello handshake bytes.
 * Retain no other TLS messages. Bounded two-message capture allows one HRR. */
struct hello_capture {
    unsigned char bytes[2][4096];
    size_t lengths[2];
    size_t count;
    int invalid;
};
static void observe_hello(int write_p, int version, int type, const void *buf,
                          size_t len, SSL *ssl, void *arg) {
    struct hello_capture *c=arg;
    const unsigned char *p=buf;
    (void)version; (void)ssl;
    if (write_p || type!=SSL3_RT_HANDSHAKE || len==0 || p[0]!=SSL3_MT_SERVER_HELLO) return;
    if (c->count>=2 || len<4 || len>sizeof(c->bytes[0])) { c->invalid=1; return; }
    memcpy(c->bytes[c->count],p,len);
    c->lengths[c->count++]=len;
}

static int handshake_step(SSL *ssl, int *done, int *err) {
    if (*done) return 1;
    ERR_clear_error();
    int ret=SSL_do_handshake(ssl);
    if (ret==1) { *done=1; return 1; }
    int e=SSL_get_error(ssl,ret);
    if (e==SSL_ERROR_WANT_READ || e==SSL_ERROR_WANT_WRITE) return 1;
    *err=ERR_GET_REASON(ERR_peek_last_error());
    return 0;
}

static int run_case(const char *label,const char *cg,const char *sg,int fault) {
    SSL_CTX *cc=NULL,*sc=NULL;
    SSL *client=NULL,*server=NULL;
    BIO *cb=NULL,*sb=NULL;
    EVP_PKEY *key=NULL;
    X509 *cert=NULL,*peer=NULL;
    int ok=0,cd=0,sd=0,error=0,failed=0;
    const char *group=NULL;
    unsigned char buf[64];
    size_t n=0;
    struct hello_capture capture={0};
    static const char request[]="synthetic request", reply[]="synthetic response";
    key=EVP_PKEY_Q_keygen(NULL,NULL,"EC","prime256v1");
    REQUIRE(key && (cert=make_cert(key)));
    cc=SSL_CTX_new(TLS_client_method()); sc=SSL_CTX_new(TLS_server_method());
    REQUIRE(cc && sc);
    REQUIRE(SSL_CTX_set_min_proto_version(cc,TLS1_3_VERSION)==1 && SSL_CTX_set_max_proto_version(cc,TLS1_3_VERSION)==1);
    REQUIRE(SSL_CTX_set_min_proto_version(sc,TLS1_3_VERSION)==1 && SSL_CTX_set_max_proto_version(sc,TLS1_3_VERSION)==1);
    REQUIRE(SSL_CTX_set1_groups_list(cc,cg)==1 && SSL_CTX_set1_groups_list(sc,sg)==1);
    SSL_CTX_set_verify(cc,SSL_VERIFY_PEER,NULL);
    REQUIRE(X509_STORE_add_cert(SSL_CTX_get_cert_store(cc),cert)==1);
    REQUIRE(SSL_CTX_use_certificate(sc,cert)==1 && SSL_CTX_use_PrivateKey(sc,key)==1 && SSL_CTX_check_private_key(sc)==1);
    client=SSL_new(cc); server=SSL_new(sc); REQUIRE(client && server);
    SSL_set_msg_callback(client,observe_hello);
    SSL_set_msg_callback_arg(client,&capture);
    REQUIRE(SSL_set1_host(client,fault==2?"wrong.synthetic.invalid":HOST)==1);
    REQUIRE(BIO_new_bio_pair(&cb,65536,&sb,65536)==1);
    SSL_set_bio(client,cb,cb); cb=NULL; SSL_set_bio(server,sb,sb); sb=NULL;
    SSL_set_connect_state(client); SSL_set_accept_state(server);
    for (int i=0;i<STEPS && !(cd&&sd);i++) {
        if (!handshake_step(client,&cd,&error) || !handshake_step(server,&sd,&error)) { failed=1; break; }
    }
    if (fault==1) {
        REQUIRE(failed && !(cd&&sd) && error==SSL_R_NO_SUITABLE_KEY_SHARE);
        printf("{\"case\":\"%s\",\"status\":\"handshake_rejected\",\"reason\":\"no_suitable_key_share\",\"application_data_exchanged\":false}\n",label);
    } else if (fault==2) {
        REQUIRE(failed && !(cd&&sd) && SSL_get_verify_result(client)==X509_V_ERR_HOSTNAME_MISMATCH);
        printf("{\"case\":\"%s\",\"status\":\"handshake_rejected\",\"reason\":\"hostname_mismatch\",\"application_data_exchanged\":false}\n",label);
    } else {
        REQUIRE(!failed && cd && sd && SSL_get_verify_result(client)==X509_V_OK);
        REQUIRE(SSL_version(client)==TLS1_3_VERSION && SSL_version(server)==TLS1_3_VERSION);
        peer=SSL_get1_peer_certificate(client); REQUIRE(peer && X509_cmp(peer,cert)==0);
        int cgroup=SSL_get_negotiated_group(client),sgroup=SSL_get_negotiated_group(server);
        REQUIRE(cgroup>0 && cgroup==sgroup && (group=SSL_group_to_name(client,cgroup)));
        REQUIRE(strcasecmp(group,cg)==0);
        REQUIRE(!capture.invalid && capture.count>=1);
        REQUIRE(SSL_write_ex(client,request,sizeof(request),&n)==1 && n==sizeof(request));
        REQUIRE(SSL_read_ex(server,buf,sizeof(buf),&n)==1 && n==sizeof(request) && memcmp(buf,request,n)==0);
        REQUIRE(SSL_write_ex(server,reply,sizeof(reply),&n)==1 && n==sizeof(reply));
        REQUIRE(SSL_read_ex(client,buf,sizeof(buf),&n)==1 && n==sizeof(reply) && memcmp(buf,reply,n)==0);
        printf("{\"case\":\"%s\",\"status\":\"synthetic_tls_passed\",\"tls_version\":\"TLSv1.3\",\"group\":\"%s\",\"peer_verified\":true,\"application_data_exchanged\":true,\"server_hello_messages\":[",label,group);
        for (size_t j=0;j<capture.count;j++) {
            printf("%s\"",j?",":"");
            for (size_t k=0;k<capture.lengths[j];k++) printf("%02x",(unsigned)capture.bytes[j][k]);
            printf("\"");
        }
        printf("]}\n");
    }
    ok=1;
cleanup:
    if (!ok) ERR_print_errors_fp(stderr);
    X509_free(peer); SSL_free(client); SSL_free(server); BIO_free(cb); BIO_free(sb);
    SSL_CTX_free(cc); SSL_CTX_free(sc); X509_free(cert); EVP_PKEY_free(key);
    return ok;
}

int main(void) {
    if (!OPENSSL_init_ssl(OPENSSL_INIT_NO_LOAD_CONFIG,NULL) ||
        strcmp(OPENSSL_VERSION_TEXT,OpenSSL_version(OPENSSL_VERSION))!=0) {
        fprintf(stderr,"OpenSSL initialization or version match failed\n");
        return 1;
    }
    printf("{\"format\":\"qm50-native-hybrid-tls/0.2\",\"headers\":\"%s\",\"runtime\":\"%s\",\"operational_security_verified\":false,\"execution_authorized\":false}\n",OPENSSL_VERSION_TEXT,OpenSSL_version(OPENSSL_VERSION));
    if (!run_case("classical_control","X25519","X25519",0)) return 1;
    if (!run_case("hybrid_only","X25519MLKEM768","X25519MLKEM768",0)) return 1;
    if (!run_case("classical_client_hybrid_server","X25519","X25519MLKEM768",1)) return 1;
    if (!run_case("hybrid_client_classical_server","X25519MLKEM768","X25519",1)) return 1;
    if (!run_case("hybrid_wrong_hostname","X25519MLKEM768","X25519MLKEM768",2)) return 1;
    return 0;
}
