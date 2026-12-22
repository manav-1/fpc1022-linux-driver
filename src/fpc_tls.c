#include "fpc_tls.h"

#include <limits.h>
#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/ssl.h>
#include <string.h>

/* Protocol key-derivation constants (including trailing NUL byte) */
static const char FPC_AAD_LITERAL[] = "FPC TLS Keys";
static const char FPC_HMAC_KEY_LABEL[] = "FPC_HMAC_KEY";
static const char FPC_SEALING_KEY_LABEL[] = "FPC_SEALING_KEY";

static const char FPC_TLS_CIPHER_LIST[] =
    "ECDHE-PSK-AES128-CBC-SHA256:"
    "ECDHE-PSK-AES256-CBC-SHA384:"
    "PSK-AES128-CBC-SHA256:"
    "PSK-AES256-CBC-SHA384:"
    "PSK-AES128-CBC-SHA:"
    "PSK-AES256-CBC-SHA:"
    "PSK-AES128-GCM-SHA256:"
    "PSK-AES256-GCM-SHA384";

struct FpcTlsSession {
    FpcPsk psk;
    FpcTlsSendFunc send_fn;
    void *send_ctx;
    SSL_CTX *ctx;
    SSL *ssl;
    BIO *bio_in;  /* encrypted bytes from device */
    BIO *bio_out; /* encrypted bytes to device   */
    bool established;
};

void fpc_psk_clear(FpcPsk *psk)
{
    if (!psk) {
        return;
    }
    OPENSSL_cleanse(psk->psk, sizeof(psk->psk));
    psk->psk_len = 0;
}

static bool sha256_bytes(const void *data, size_t len, uint8_t out[FPC_SHA256_LEN])
{
    unsigned int out_len = 0;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) {
        return false;
    }
    bool ok = (EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) == 1) &&
              (EVP_DigestUpdate(ctx, data, len) == 1) &&
              (EVP_DigestFinal_ex(ctx, out, &out_len) == 1) &&
              (out_len == FPC_SHA256_LEN);
    EVP_MD_CTX_free(ctx);
    return ok;
}

static bool hmac_sha256_two(const uint8_t key[FPC_SHA256_LEN],
                            const uint8_t *a, size_t a_len,
                            const uint8_t *b, size_t b_len,
                            uint8_t out[FPC_SHA256_LEN])
{
    bool ok = false;
    EVP_MAC *mac = EVP_MAC_fetch(NULL, "HMAC", NULL);
    if (!mac) {
        return false;
    }
    EVP_MAC_CTX *mctx = EVP_MAC_CTX_new(mac);
    if (!mctx) {
        EVP_MAC_free(mac);
        return false;
    }

    char digest_name[] = "SHA256";
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string("digest", digest_name, 0),
        OSSL_PARAM_construct_end()
    };
    size_t out_len = FPC_SHA256_LEN;

    ok = (EVP_MAC_init(mctx, key, FPC_SHA256_LEN, params) == 1) &&
         (EVP_MAC_update(mctx, a, a_len) == 1) &&
         (EVP_MAC_update(mctx, b, b_len) == 1) &&
         (EVP_MAC_final(mctx, out, &out_len, FPC_SHA256_LEN) == 1) &&
         (out_len == FPC_SHA256_LEN);

    EVP_MAC_CTX_free(mctx);
    EVP_MAC_free(mac);
    return ok;
}

static bool aes256_cbc_nopad(bool encrypt,
                             const uint8_t key[FPC_SHA256_LEN],
                             const uint8_t *in, size_t in_len,
                             uint8_t *out, size_t out_cap, size_t *out_len)
{
    if (in_len == 0 || (in_len % FPC_AES_BLOCK_SIZE) != 0 || in_len > out_cap) {
        return false;
    }
    if (in_len > (size_t)INT_MAX) {
        return false;
    }

    uint8_t zero_iv[FPC_AES_BLOCK_SIZE];
    memset(zero_iv, 0, sizeof(zero_iv));

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        return false;
    }

    int len1 = 0;
    int len2 = 0;
    bool ok = (EVP_CipherInit_ex(ctx, EVP_aes_256_cbc(), NULL, key, zero_iv,
                                 encrypt ? 1 : 0) == 1) &&
              (EVP_CIPHER_CTX_set_padding(ctx, 0) == 1) &&
              (EVP_CipherUpdate(ctx, out, &len1, in, (int)in_len) == 1) &&
              (EVP_CipherFinal_ex(ctx, out + len1, &len2) == 1);

    EVP_CIPHER_CTX_free(ctx);

    if (ok && out_len) {
        *out_len = (size_t)len1 + (size_t)len2;
    }
    return ok;
}

FpcStatus fpc_tls_unwrap_key_envelope(const uint8_t *envelope,
                                      size_t envelope_len,
                                      FpcPsk *out_psk)
{
    if (!envelope || !out_psk) {
        return FPC_ERR_INVALID_ARG;
    }
    fpc_psk_clear(out_psk);

    if (envelope_len < FPC_TLS_KEY_HDR_LEN) {
        return FPC_ERR_CRYPTO;
    }

    uint32_t magic = fpc_read_le32(envelope + 0);
    uint32_t key_off = fpc_read_le32(envelope + 4);
    uint32_t key_len = fpc_read_le32(envelope + 8);
    uint32_t aad_off = fpc_read_le32(envelope + 12);
    uint32_t aad_len = fpc_read_le32(envelope + 16);
    uint32_t sig_off = fpc_read_le32(envelope + 20);
    uint32_t sig_len = fpc_read_le32(envelope + 24);

    if (magic != FPC_TLS_KEY_MAGIC) {
        return FPC_ERR_CRYPTO;
    }

    /* Overflow-safe bounds checks against remaining bytes after each offset */
    if (key_off > envelope_len || key_len > envelope_len - key_off ||
        aad_off > envelope_len || aad_len > envelope_len - aad_off ||
        sig_off > envelope_len || sig_len > envelope_len - sig_off) {
        return FPC_ERR_CRYPTO;
    }

    /* Reject fields overlapping the 28-byte header */
    if (key_off < FPC_TLS_KEY_HDR_LEN ||
        aad_off < FPC_TLS_KEY_HDR_LEN ||
        sig_off < FPC_TLS_KEY_HDR_LEN) {
        return FPC_ERR_CRYPTO;
    }

    /* Accept either NUL-terminated (13 B) or raw (12 B) AAD literal */
    size_t aad_raw_len = sizeof(FPC_AAD_LITERAL) - 1;
    if (!((aad_len == sizeof(FPC_AAD_LITERAL) &&
           memcmp(envelope + aad_off, FPC_AAD_LITERAL, sizeof(FPC_AAD_LITERAL)) == 0) ||
          (aad_len == aad_raw_len &&
           memcmp(envelope + aad_off, FPC_AAD_LITERAL, aad_raw_len) == 0))) {
        return FPC_ERR_CRYPTO;
    }

    if (sig_len != FPC_SHA256_LEN) {
        return FPC_ERR_CRYPTO;
    }

    if (key_len == 0 || key_len > FPC_TLS_PSK_MAX_LEN ||
        (key_len % FPC_AES_BLOCK_SIZE) != 0) {
        return FPC_ERR_CRYPTO;
    }

    uint8_t hmac_key[FPC_SHA256_LEN];
    uint8_t computed_sig[FPC_SHA256_LEN];
    uint8_t sealing_key[FPC_SHA256_LEN];
    FpcStatus ret = FPC_ERR_CRYPTO;

    if (!sha256_bytes(FPC_HMAC_KEY_LABEL, sizeof(FPC_HMAC_KEY_LABEL), hmac_key)) {
        goto cleanup;
    }

    if (!hmac_sha256_two(hmac_key,
                         envelope + aad_off, aad_len,
                         envelope + key_off, key_len,
                         computed_sig)) {
        goto cleanup;
    }

    if (CRYPTO_memcmp(computed_sig, envelope + sig_off, FPC_SHA256_LEN) != 0) {
        goto cleanup;
    }

    if (!sha256_bytes(FPC_SEALING_KEY_LABEL, sizeof(FPC_SEALING_KEY_LABEL), sealing_key)) {
        goto cleanup;
    }

    size_t plain_len = 0;
    if (!aes256_cbc_nopad(false, sealing_key,
                          envelope + key_off, key_len,
                          out_psk->psk, sizeof(out_psk->psk), &plain_len)) {
        fpc_psk_clear(out_psk);
        goto cleanup;
    }

    out_psk->psk_len = plain_len;
    ret = FPC_OK;

cleanup:
    OPENSSL_cleanse(hmac_key, sizeof(hmac_key));
    OPENSSL_cleanse(computed_sig, sizeof(computed_sig));
    OPENSSL_cleanse(sealing_key, sizeof(sealing_key));
    return ret;
}

FpcStatus fpc_tls_wrap_key_envelope(const uint8_t *psk,
                                    size_t psk_len,
                                    uint8_t *out,
                                    size_t out_cap,
                                    size_t *out_len)
{
    if (!psk || !out || !out_len) {
        return FPC_ERR_INVALID_ARG;
    }
    if (psk_len == 0 || psk_len > FPC_TLS_PSK_MAX_LEN ||
        (psk_len % FPC_AES_BLOCK_SIZE) != 0) {
        return FPC_ERR_INVALID_ARG;
    }

    const uint32_t key_off = FPC_TLS_KEY_HDR_LEN;
    const uint32_t key_len = (uint32_t)psk_len;
    const uint32_t gap_len = 16U; /* matches hardware envelope 60..76 layout */
    const uint32_t aad_off = key_off + key_len + gap_len;
    const uint32_t aad_len = (uint32_t)sizeof(FPC_AAD_LITERAL);
    const uint32_t sig_off = aad_off + aad_len;
    const uint32_t sig_len = FPC_SHA256_LEN;
    const size_t total = (size_t)sig_off + sig_len;

    if (out_cap < total) {
        return FPC_ERR_INVALID_ARG;
    }

    uint8_t sealing_key[FPC_SHA256_LEN];
    uint8_t hmac_key[FPC_SHA256_LEN];
    FpcStatus ret = FPC_ERR_CRYPTO;

    memset(out, 0, total);
    fpc_write_le32(out + 0, FPC_TLS_KEY_MAGIC);
    fpc_write_le32(out + 4, key_off);
    fpc_write_le32(out + 8, key_len);
    fpc_write_le32(out + 12, aad_off);
    fpc_write_le32(out + 16, aad_len);
    fpc_write_le32(out + 20, sig_off);
    fpc_write_le32(out + 24, sig_len);

    if (!sha256_bytes(FPC_SEALING_KEY_LABEL, sizeof(FPC_SEALING_KEY_LABEL), sealing_key)) {
        goto cleanup;
    }
    size_t enc_len = 0;
    if (!aes256_cbc_nopad(true, sealing_key, psk, psk_len, out + key_off, key_len, &enc_len) ||
        enc_len != key_len) {
        goto cleanup;
    }

    memcpy(out + aad_off, FPC_AAD_LITERAL, aad_len);

    if (!sha256_bytes(FPC_HMAC_KEY_LABEL, sizeof(FPC_HMAC_KEY_LABEL), hmac_key)) {
        goto cleanup;
    }
    if (!hmac_sha256_two(hmac_key,
                         out + aad_off, aad_len,
                         out + key_off, key_len,
                         out + sig_off)) {
        goto cleanup;
    }

    *out_len = total;
    ret = FPC_OK;

cleanup:
    OPENSSL_cleanse(sealing_key, sizeof(sealing_key));
    OPENSSL_cleanse(hmac_key, sizeof(hmac_key));
    return ret;
}

static unsigned int psk_server_cb(SSL *ssl,
                                  const char *identity,
                                  unsigned char *psk,
                                  unsigned int max_psk_len)
{
    (void)identity; /* hardware client sends "Disum PSK" */
    FpcTlsSession *s = SSL_get_app_data(ssl);
    if (!s || s->psk.psk_len == 0 || s->psk.psk_len > max_psk_len) {
        return 0;
    }
    memcpy(psk, s->psk.psk, s->psk.psk_len);
    return (unsigned int)s->psk.psk_len;
}

static FpcStatus flush_tx(FpcTlsSession *s)
{
    int pending = BIO_ctrl_pending(s->bio_out);
    while (pending > 0) {
        uint8_t chunk[FPC_USB_BULK_PKT_SIZE];
        int want = pending < (int)sizeof(chunk) ? pending : (int)sizeof(chunk);
        int n = BIO_read(s->bio_out, chunk, want);
        if (n <= 0) {
            break;
        }
        FpcStatus st = s->send_fn(chunk, (size_t)n, s->send_ctx);
        if (st != FPC_OK) {
            return st;
        }
        pending = BIO_ctrl_pending(s->bio_out);
    }
    return FPC_OK;
}

FpcStatus fpc_tls_session_new(const FpcPsk *psk,
                              FpcTlsSendFunc send_fn,
                              void *send_ctx,
                              FpcTlsSession **out_session)
{
    if (!psk || psk->psk_len == 0 || psk->psk_len > FPC_TLS_PSK_MAX_LEN ||
        !send_fn || !out_session) {
        return FPC_ERR_INVALID_ARG;
    }

    *out_session = NULL;
    FpcTlsSession *s = calloc(1, sizeof(*s));
    if (!s) {
        return FPC_ERR_NOMEM;
    }
    memcpy(s->psk.psk, psk->psk, psk->psk_len);
    s->psk.psk_len = psk->psk_len;
    s->send_fn = send_fn;
    s->send_ctx = send_ctx;

    s->ctx = SSL_CTX_new(TLS_server_method());
    if (!s->ctx) {
        fpc_tls_session_free(s);
        return FPC_ERR_TLS;
    }

    /* Disable compression and session tickets so TLS 1.2 ServerHello always
     * carries a non-empty 32-byte session_id (required by sensor firmware). */
    SSL_CTX_set_options(s->ctx, SSL_OP_NO_COMPRESSION | SSL_OP_NO_TICKET);
    /* Sensor uses TLS 1.2 PSK (RFC 4279 / RFC 5489), not TLS 1.3 PSK */
    if (!SSL_CTX_set_min_proto_version(s->ctx, TLS1_2_VERSION) ||
        !SSL_CTX_set_max_proto_version(s->ctx, TLS1_2_VERSION)) {
        fpc_tls_session_free(s);
        return FPC_ERR_TLS;
    }
    SSL_CTX_use_psk_identity_hint(s->ctx, NULL);
    SSL_CTX_set_psk_server_callback(s->ctx, psk_server_cb);

    static const unsigned char sid_ctx[] = "fpc1022-moh";
    SSL_CTX_set_session_id_context(s->ctx, sid_ctx, sizeof(sid_ctx) - 1);

    if (!SSL_CTX_set_cipher_list(s->ctx, FPC_TLS_CIPHER_LIST)) {
        fpc_tls_session_free(s);
        return FPC_ERR_TLS;
    }

    s->ssl = SSL_new(s->ctx);
    if (!s->ssl) {
        fpc_tls_session_free(s);
        return FPC_ERR_TLS;
    }
    SSL_set_app_data(s->ssl, s);

    s->bio_in = BIO_new(BIO_s_mem());
    s->bio_out = BIO_new(BIO_s_mem());
    if (!s->bio_in || !s->bio_out) {
        if (s->bio_in) {
            BIO_free(s->bio_in);
            s->bio_in = NULL;
        }
        if (s->bio_out) {
            BIO_free(s->bio_out);
            s->bio_out = NULL;
        }
        fpc_tls_session_free(s);
        return FPC_ERR_NOMEM;
    }
    BIO_set_mem_eof_return(s->bio_in, -1);
    BIO_set_mem_eof_return(s->bio_out, -1);
    SSL_set_bio(s->ssl, s->bio_in, s->bio_out); /* SSL takes ownership of both BIOs */

    SSL_set_accept_state(s->ssl);
    if (!SSL_set_max_send_fragment(s->ssl, 4096)) {
        fpc_tls_session_free(s);
        return FPC_ERR_TLS;
    }

    *out_session = s;
    return FPC_OK;
}

void fpc_tls_session_free(FpcTlsSession *session)
{
    if (!session) {
        return;
    }
    if (session->ssl) {
        SSL_free(session->ssl); /* frees bio_in and bio_out */
    }
    if (session->ctx) {
        SSL_CTX_free(session->ctx);
    }
    fpc_psk_clear(&session->psk);
    free(session);
}

FpcStatus fpc_tls_session_feed_rx(FpcTlsSession *session,
                                  const uint8_t *data,
                                  size_t len)
{
    if (!session || !session->bio_in) {
        return FPC_ERR_INVALID_ARG;
    }
    if (len == 0) {
        return FPC_OK;
    }
    if (!data || len > (size_t)INT_MAX) {
        return FPC_ERR_INVALID_ARG;
    }
    int n = BIO_write(session->bio_in, data, (int)len);
    return (n > 0 && (size_t)n == len) ? FPC_OK : FPC_ERR_TLS;
}

FpcStatus fpc_tls_session_handshake_step(FpcTlsSession *session,
                                         bool *established)
{
    if (!session || !established) {
        return FPC_ERR_INVALID_ARG;
    }
    *established = false;

    if (session->established) {
        FpcStatus fst = flush_tx(session);
        if (fst != FPC_OK) {
            return fst;
        }
        *established = true;
        return FPC_OK;
    }

    int ret = SSL_do_handshake(session->ssl);
    if (ret == 1) {
        /* Crucial: flush final ChangeCipherSpec + Finished before declaring ready */
        FpcStatus fst = flush_tx(session);
        if (fst != FPC_OK) {
            return fst;
        }
        session->established = true;
        *established = true;
        return FPC_OK;
    }

    int ssl_err = SSL_get_error(session->ssl, ret);
    if (ssl_err == SSL_ERROR_WANT_READ || ssl_err == SSL_ERROR_WANT_WRITE) {
        return flush_tx(session);
    }

    /* Flush any fatal alert generated by OpenSSL before returning error */
    (void)flush_tx(session);
    return FPC_ERR_TLS;
}

FpcStatus fpc_tls_session_read(FpcTlsSession *session,
                               uint8_t *out_buf,
                               size_t out_cap,
                               size_t *out_len)
{
    if (!session || !out_buf || out_cap == 0 || !out_len) {
        return FPC_ERR_INVALID_ARG;
    }
    *out_len = 0;

    if (!session->established) {
        return FPC_ERR_TLS;
    }

    size_t total = 0;
    while (total < out_cap) {
        size_t rem = out_cap - total;
        int want = rem > (size_t)INT_MAX ? INT_MAX : (int)rem;
        int n = SSL_read(session->ssl, out_buf + total, want);
        if (n > 0) {
            total += (size_t)n;
            continue;
        }

        int ssl_err = SSL_get_error(session->ssl, n);
        if (ssl_err == SSL_ERROR_WANT_READ || ssl_err == SSL_ERROR_WANT_WRITE) {
            break;
        }
        if (ssl_err == SSL_ERROR_ZERO_RETURN) {
            (void)flush_tx(session);
            *out_len = total;
            return total > 0 ? FPC_OK : FPC_ERR_TLS;
        }
        (void)flush_tx(session);
        *out_len = total;
        return FPC_ERR_TLS;
    }

    *out_len = total;
    return flush_tx(session);
}

const char *fpc_tls_session_version(const FpcTlsSession *session)
{
    if (!session || !session->ssl) {
        return "unknown";
    }
    const char *v = SSL_get_version(session->ssl);
    return v ? v : "unknown";
}

const char *fpc_tls_session_cipher(const FpcTlsSession *session)
{
    if (!session || !session->ssl) {
        return "unknown";
    }
    const SSL_CIPHER *c = SSL_get_current_cipher(session->ssl);
    return c ? SSL_CIPHER_get_name(c) : "unknown";
}
