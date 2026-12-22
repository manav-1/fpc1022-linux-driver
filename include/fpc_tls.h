#ifndef FPC_TLS_H
#define FPC_TLS_H

#include "fpc_proto.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Parsed & verified TLS PSK extracted from GET_TLS_KEY (0x0B) envelope.
 * Zero with fpc_psk_clear() when no longer needed.
 */
typedef struct {
    uint8_t psk[FPC_TLS_PSK_MAX_LEN];
    size_t psk_len;
} FpcPsk;

void fpc_psk_clear(FpcPsk *psk);

/*
 * Verify magic (0x0DEC0DED), overflow-safe bounds, AAD ("FPC TLS Keys"),
 * HMAC-SHA256 using key SHA256("FPC_HMAC_KEY\0"), and decrypt PSK using
 * AES-256-CBC (no padding, zero IV) with key SHA256("FPC_SEALING_KEY\0").
 */
FpcStatus fpc_tls_unwrap_key_envelope(const uint8_t *envelope,
                                      size_t envelope_len,
                                      FpcPsk *out_psk);

/*
 * Build a valid encrypted/authenticated key envelope (used by tests/tools).
 */
FpcStatus fpc_tls_wrap_key_envelope(const uint8_t *psk,
                                    size_t psk_len,
                                    uint8_t *out,
                                    size_t out_cap,
                                    size_t *out_len);

/* Callback to send outgoing TLS bytes to device via CMD_TLS_DATA (<= 64 B) */
typedef FpcStatus (*FpcTlsSendFunc)(const uint8_t *data, size_t len, void *ctx);

/* Opaque TLS 1.2 PSK server session using OpenSSL memory BIOs */
typedef struct FpcTlsSession FpcTlsSession;

FpcStatus fpc_tls_session_new(const FpcPsk *psk,
                              FpcTlsSendFunc send_fn,
                              void *send_ctx,
                              FpcTlsSession **out_session);
void fpc_tls_session_free(FpcTlsSession *session);

/* Feed raw TLS record bytes received from L2 EVT_TLS payload */
FpcStatus fpc_tls_session_feed_rx(FpcTlsSession *session,
                                  const uint8_t *data,
                                  size_t len);

/*
 * Advance TLS handshake; flushes any generated ServerHello / CCS / Finished
 * records in <= 64-byte chunks via send_fn.
 * Sets *established = true ONLY after SSL_do_handshake() == 1 AND all pending
 * outgoing handshake bytes have been flushed to the device.
 */
FpcStatus fpc_tls_session_handshake_step(FpcTlsSession *session,
                                         bool *established);

/*
 * Drain decrypted application data into out_buf (up to out_cap).
 * Sets *out_len to bytes read (0 when more encrypted bytes are needed).
 * Flushes any TLS output generated (e.g. alerts) via send_fn.
 */
FpcStatus fpc_tls_session_read(FpcTlsSession *session,
                               uint8_t *out_buf,
                               size_t out_cap,
                               size_t *out_len);

/* Query negotiated protocol version and cipher after handshake completes */
const char *fpc_tls_session_version(const FpcTlsSession *session);
const char *fpc_tls_session_cipher(const FpcTlsSession *session);

#ifdef __cplusplus
}
#endif

#endif /* FPC_TLS_H */
