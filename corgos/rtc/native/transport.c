// One application-driven DTLS client. No socket, DNS, wall clock or logging
// callbacks. The authenticated SDP supplies the only peer certificate pin.
#include <stdlib.h>
#include <string.h>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/ssl.h>
#include <mbedtls/sha256.h>
#include <mbedtls/platform_util.h>
#include <srtp.h>

enum { MTU = 1200, FLIGHT = 8 };
struct transport {
    mbedtls_ctr_drbg_context rng;
    mbedtls_ssl_config config;
    mbedtls_ssl_context tls;
    mbedtls_pk_context key;
    mbedtls_x509_crt cert;
    uint64_t now, start;
    uint32_t mid, end;
    const unsigned char *input, *seed;
    size_t remaining;
    size_t len, count;
    unsigned char datagrams[FLIGHT][MTU];
    size_t sizes[FLIGHT];
    srtp_t tx, rx;
    unsigned char pin[32];
    int authenticated;
};

static int receive(void *p, unsigned char *buf, size_t len) {
    struct transport *t = p;
    if (!t->len) return MBEDTLS_ERR_SSL_WANT_READ;
    if (t->len > len) return MBEDTLS_ERR_SSL_BUFFER_TOO_SMALL;
    len = t->len;
    memcpy(buf, t->input, len);
    t->len = 0;
    return (int)len;
}

static int send_packet(void *p, const unsigned char *buf, size_t len) {
    struct transport *t = p;
    if (len > MTU || t->count == FLIGHT) return MBEDTLS_ERR_SSL_BUFFER_TOO_SMALL;
    memcpy(t->datagrams[t->count], buf, len);
    t->sizes[t->count++] = len;
    return (int)len;
}

static void timer(void *p, uint32_t mid, uint32_t end) {
    struct transport *t = p;
    t->start = t->now;
    t->mid = mid;
    t->end = end;
}

static int elapsed(void *p) {
    struct transport *t = p;
    if (!t->end) return -1;
    uint64_t delta = t->now - t->start;
    return delta >= t->end ? 2 : delta >= t->mid;
}

static int verify(void *p, mbedtls_x509_crt *cert, int depth, uint32_t *flags) {
    struct transport *t = p;
    uint8_t hash[32];
    if (depth || mbedtls_sha256(cert->raw.p, cert->raw.len, hash, 0) ||
        memcmp(hash, t->pin, sizeof(hash))) return MBEDTLS_ERR_X509_CERT_VERIFY_FAILED;
    // WebRTC uses self-signed ephemeral certificates authenticated by the
    // signaling channel (RFC 8827), independent of the public Web PKI.
    *flags = 0;
    t->authenticated = 1;
    return 0;
}

static int identity(struct transport *t, uint8_t *fingerprint) {
    unsigned char der[1024], serial[16];
    mbedtls_x509write_cert writer;
    mbedtls_x509write_crt_init(&writer);
    int rc = -1;
    if (mbedtls_pk_setup(&t->key, mbedtls_pk_info_from_type(MBEDTLS_PK_ECKEY)) ||
        mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_SECP256R1, mbedtls_pk_ec(t->key),
                            mbedtls_ctr_drbg_random, &t->rng) ||
        mbedtls_ctr_drbg_random(&t->rng, serial, sizeof(serial))) goto out;
    serial[0] = 1;
    mbedtls_x509write_crt_set_md_alg(&writer, MBEDTLS_MD_SHA256);
    mbedtls_x509write_crt_set_subject_key(&writer, &t->key);
    mbedtls_x509write_crt_set_issuer_key(&writer, &t->key);
    if (mbedtls_x509write_crt_set_serial_raw(&writer, serial, sizeof(serial)) ||
        mbedtls_x509write_crt_set_subject_name(&writer, "CN=Snout") ||
        mbedtls_x509write_crt_set_issuer_name(&writer, "CN=Snout") ||
        mbedtls_x509write_crt_set_validity(&writer, "20200101000000", "20490101000000")) goto out;
    int len = mbedtls_x509write_crt_der(&writer, der, sizeof(der), mbedtls_ctr_drbg_random, &t->rng);
    if (len <= 0 || (size_t)len > sizeof(der)) goto out;
    const unsigned char *data = der + sizeof(der) - len;
    if (mbedtls_x509_crt_parse_der(&t->cert, data, len)) goto out;
    rc = mbedtls_sha256(data, len, fingerprint, 0);
out:
    mbedtls_x509write_crt_free(&writer);
    return rc;
}

void rtc_destroy(struct transport *t) {
    if (!t) return;
    if (t->rx) srtp_dealloc(t->rx);
    if (t->tx) srtp_dealloc(t->tx);
    mbedtls_ssl_free(&t->tls);
    mbedtls_ssl_config_free(&t->config);
    mbedtls_x509_crt_free(&t->cert);
    mbedtls_pk_free(&t->key);
    mbedtls_ctr_drbg_free(&t->rng);
    mbedtls_platform_zeroize(t, sizeof(*t));
    free(t);
}

// Never reuse a seed. A new call, or a required reseed, needs fresh OS entropy.
static int entropy(void *p, unsigned char *dest, size_t n) {
    struct transport *t = p;
    if (t->remaining < n) return -1;
    memcpy(dest, t->seed, n);
    t->seed += n;
    t->remaining -= n;
    return 0;
}

struct transport *rtc_new(const uint8_t *seed, const uint8_t *pin, uint8_t *fingerprint) {
    static const mbedtls_ssl_srtp_profile profiles[] = {
        MBEDTLS_TLS_SRTP_AES128_CM_HMAC_SHA1_80, MBEDTLS_TLS_SRTP_UNSET
    };
    struct transport *t = calloc(1, sizeof(*t));
    if (!t) return NULL;
    memcpy(t->pin, pin, 32);
    mbedtls_ctr_drbg_init(&t->rng);
    mbedtls_ssl_config_init(&t->config);
    mbedtls_ssl_init(&t->tls);
    mbedtls_x509_crt_init(&t->cert);
    mbedtls_pk_init(&t->key);
    t->seed = seed;
    t->remaining = 64;
    int rc = mbedtls_ctr_drbg_seed(&t->rng, entropy, t, NULL, 0);
    t->seed = NULL;
    t->remaining = 0;
    if (rc || identity(t, fingerprint) ||
        mbedtls_ssl_config_defaults(&t->config, MBEDTLS_SSL_IS_CLIENT,
                                    MBEDTLS_SSL_TRANSPORT_DATAGRAM, MBEDTLS_SSL_PRESET_DEFAULT) ||
        mbedtls_ssl_conf_dtls_srtp_protection_profiles(&t->config, profiles) ||
        mbedtls_ssl_conf_own_cert(&t->config, &t->cert, &t->key)) goto error;
    mbedtls_ssl_conf_rng(&t->config, mbedtls_ctr_drbg_random, &t->rng);
    mbedtls_ssl_conf_authmode(&t->config, MBEDTLS_SSL_VERIFY_REQUIRED);
    mbedtls_ssl_conf_ca_chain(&t->config, &t->cert, NULL);
    mbedtls_ssl_conf_verify(&t->config, verify, t);
    mbedtls_ssl_conf_handshake_timeout(&t->config, 300, 4000);
    if (mbedtls_ssl_setup(&t->tls, &t->config) || mbedtls_ssl_set_hostname(&t->tls, NULL))
        goto error;
    mbedtls_ssl_set_mtu(&t->tls, MTU);
    mbedtls_ssl_set_bio(&t->tls, t, send_packet, receive, NULL);
    mbedtls_ssl_set_timer_cb(&t->tls, t, timer, elapsed);
    return t;
error:
    rtc_destroy(t);
    return NULL;
}

static int media_keys(struct transport *t) {
    static const char label[] = "EXTRACTOR-dtls_srtp";
    mbedtls_dtls_srtp_info info;
    mbedtls_ssl_get_dtls_srtp_negotiation_result(&t->tls, &info);
    if (!t->authenticated || mbedtls_ssl_get_verify_result(&t->tls) != 0 ||
        info.MBEDTLS_PRIVATE(chosen_dtls_srtp_profile) != MBEDTLS_TLS_SRTP_AES128_CM_HMAC_SHA1_80)
        return -1;
    unsigned char material[60], key[30];
    srtp_policy_t policy = {0};
    srtp_crypto_policy_set_rtp_default(&policy.rtp);
    srtp_crypto_policy_set_rtcp_default(&policy.rtcp);
    policy.window_size = 128;
    policy.key = key;
    int status = mbedtls_ssl_export_keying_material(&t->tls, material, sizeof(material),
                                                   label, sizeof(label) - 1, NULL, 0, 0);
    // RFC 5764 section 4.2. Client and server master keys, then both salts.
    for (int i = 0; i < 2 && !status; ++i) {
        memcpy(key, material + 16 * i, 16);
        memcpy(key + 16, material + 32 + 14 * i, 14);
        policy.ssrc.type = i ? ssrc_any_inbound : ssrc_any_outbound;
        status = srtp_create(i ? &t->rx : &t->tx, &policy);
    }
    mbedtls_platform_zeroize(material, sizeof(material));
    mbedtls_platform_zeroize(key, sizeof(key));
    return status ? -1 : 1;
}

// An offerer learns its peer's fingerprint only in the authenticated
// answer. Rust permits installing it once, before the first handshake step.
void rtc_pin(struct transport *t, const uint8_t *pin) {
    memcpy(t->pin, pin, sizeof(t->pin));
}

int rtc_step(struct transport *t, uint64_t ms, const uint8_t *input, size_t len) {
    t->input = input;
    t->len = len;
    t->now = ms;
    t->count = 0;
    int rc = mbedtls_ssl_handshake(&t->tls);
    t->input = NULL;
    t->len = 0;
    if (rc == MBEDTLS_ERR_SSL_WANT_READ || rc == MBEDTLS_ERR_SSL_WANT_WRITE) return 0;
    return rc ? rc : media_keys(t);
}

size_t rtc_output(struct transport *t, size_t n, uint8_t *dst) {
    if (n >= t->count) return 0;
    memcpy(dst, t->datagrams[n], t->sizes[n]);
    return t->sizes[n];
}

int rtc_packet(struct transport *t, int tx, int rtcp, uint8_t *data, int size) {
    int rc;
    if (tx)
        rc = rtcp ? srtp_protect_rtcp(t->tx, data, &size) : srtp_protect(t->tx, data, &size);
    else
        rc = rtcp ? srtp_unprotect_rtcp(t->rx, data, &size) : srtp_unprotect(t->rx, data, &size);
    return rc ? 0 : size;
}
