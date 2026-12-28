/* Element Call's LiveKit worker uses a 128-bit GCM key and a 16-byte tag.
 * Rust provides disjoint buffers, the header as AAD and a 12-byte IV. */
#include <mbedtls/gcm.h>

int rtc_frame_gcm(int seal, const unsigned char *key, const unsigned char *iv,
                  const unsigned char *header, size_t clear,
                  const unsigned char *src, size_t len, unsigned char *dst,
                  unsigned char *tag) {
    mbedtls_gcm_context ctx;
    mbedtls_gcm_init(&ctx);
    int status = mbedtls_gcm_setkey(&ctx, MBEDTLS_CIPHER_ID_AES, key, 128);
    if (status == 0) {
        if (seal) {
            status = mbedtls_gcm_crypt_and_tag(&ctx, MBEDTLS_GCM_ENCRYPT, len,
                iv, 12, header, clear, src, dst, 16, tag);
        } else {
            status = mbedtls_gcm_auth_decrypt(&ctx, len, iv, 12, header, clear,
                tag, 16, src, dst);
        }
    }
    mbedtls_gcm_free(&ctx);
    return status;
}
