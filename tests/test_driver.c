#include "fpc_driver.h"
#include "fpc_match.h"
#include "fpc_proto.h"
#include "fpc_tls.h"

#include <assert.h>
#include <math.h>
#include <openssl/bio.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

static int g_tests_run = 0;

#define CHECK(cond)                                                               \
    do {                                                                          \
        if (!(cond)) {                                                            \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);       \
            exit(1);                                                              \
        }                                                                         \
    } while (0)

#define RUN_TEST(fn)                                                              \
    do {                                                                          \
        fprintf(stderr, "[RUN ] %s\n", #fn);                                      \
        fn();                                                                     \
        g_tests_run++;                                                            \
        fprintf(stderr, "[PASS] %s\n", #fn);                                      \
    } while (0)

/* ---- 1. Parser tests ---- */

typedef struct {
    FpcFrame frames[16];
    uint8_t payloads[16][128];
    size_t count;
    bool reject_next;
} FrameRec;

static bool record_frame(const FpcFrame *f, void *ud)
{
    FrameRec *r = ud;
    if (r->reject_next) {
        return false;
    }
    if (r->count < 16) {
        r->frames[r->count] = *f;
        size_t copy = f->payload_len < 128 ? f->payload_len : 128;
        if (copy > 0) {
            memcpy(r->payloads[r->count], f->payload, copy);
        }
        r->frames[r->count].payload = r->payloads[r->count];
        r->count++;
    }
    return true;
}

static void build_frame(uint8_t *out, uint32_t code, uint32_t val,
                        const uint8_t *payload, size_t plen)
{
    fpc_write_be32(out + 0, code);
    fpc_write_be32(out + 4, (uint32_t)(FPC_FRAME_HDR_LEN + plen));
    fpc_write_be32(out + 8, val);
    if (plen > 0) {
        memcpy(out + FPC_FRAME_HDR_LEN, payload, plen);
    }
}

static void test_parser_fragmented_and_coalesced(void)
{
    FrameRec rec;
    memset(&rec, 0, sizeof(rec));
    FpcFrameParser p;
    CHECK(fpc_parser_init(&p, FPC_STREAM_L2_EVENT, record_frame, &rec) == FPC_OK);

    uint8_t p1[70];
    for (size_t i = 0; i < sizeof(p1); i++) p1[i] = (uint8_t)i;
    uint8_t stream[256];
    build_frame(stream, FPC_EVT_INIT_RESULT, 0x12345678U, p1, sizeof(p1));
    size_t f1_len = FPC_FRAME_HDR_LEN + sizeof(p1);
    build_frame(stream + f1_len, FPC_EVT_HELLO, 4U, NULL, 0);
    size_t total = f1_len + FPC_FRAME_HDR_LEN;

    /* Feed 1 byte at a time with ZLP in between */
    for (size_t i = 0; i < total; i++) {
        CHECK(fpc_parser_feed(&p, NULL, 0) == FPC_OK);
        CHECK(fpc_parser_feed(&p, stream + i, 1) == FPC_OK);
    }

    CHECK(rec.count == 2);
    CHECK(rec.frames[0].code == FPC_EVT_INIT_RESULT);
    CHECK(rec.frames[0].total_len == f1_len);
    CHECK(rec.frames[0].value == 0x12345678U);
    CHECK(rec.frames[0].payload_len == sizeof(p1));
    CHECK(memcmp(rec.frames[0].payload, p1, sizeof(p1)) == 0);
    CHECK(rec.frames[1].code == FPC_EVT_HELLO);
    CHECK(rec.frames[1].total_len == FPC_FRAME_HDR_LEN);
    CHECK(rec.frames[1].value == 4U);

    /* Coalesced burst */
    memset(&rec, 0, sizeof(rec));
    CHECK(fpc_parser_feed(&p, stream, total) == FPC_OK);
    CHECK(rec.count == 2);

    /* Invalid length rejected immediately at 8 bytes */
    fpc_parser_reset(&p);
    uint8_t bad8[8];
    fpc_write_be32(bad8 + 0, FPC_EVT_TLS);
    fpc_write_be32(bad8 + 4, 8U); /* < 12 */
    CHECK(fpc_parser_feed(&p, bad8, sizeof(bad8)) == FPC_ERR_PROTO);
    /* Subsequent feeds remain refused */
    CHECK(fpc_parser_feed(&p, bad8, 1) == FPC_ERR_PROTO);

    fpc_parser_reset(&p);
    fpc_write_be32(bad8 + 4, FPC_FRAME_MAX_LEN + 1U);
    CHECK(fpc_parser_feed(&p, bad8, sizeof(bad8)) == FPC_ERR_PROTO);

    fpc_parser_free(&p);
}

static void test_image_extract_and_pgm(void)
{
    uint8_t raw[FPC_IMG_TOTAL_LEN];
    uint8_t meta[12] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 };
    uint8_t pix[FPC_IMG_PIXELS];
    for (size_t i = 0; i < FPC_IMG_PIXELS; i++) {
        pix[i] = (uint8_t)(i & 0xFFU);
    }

    fpc_write_be32(raw + 0, FPC_EVT_IMAGE);
    fpc_write_be32(raw + 4, FPC_IMG_TOTAL_LEN);
    fpc_write_be32(raw + 8, 0);
    memcpy(raw + 12, meta, 12);
    memcpy(raw + 24, pix, FPC_IMG_PIXELS);

    FpcFrame f = {
        .code = FPC_EVT_IMAGE,
        .total_len = FPC_IMG_TOTAL_LEN,
        .value = 0,
        .payload = raw + 12,
        .payload_len = FPC_IMG_TOTAL_LEN - 12,
    };

    FpcImage img;
    CHECK(fpc_frame_extract_image(&f, &img) == FPC_OK);
    CHECK(img.width == 112 && img.height == 88);
    CHECK(memcmp(img.meta, meta, 12) == 0);
    CHECK(memcmp(img.pixels, pix, FPC_IMG_PIXELS) == 0);

    /* Reject bad length and wrong code */
    f.total_len = FPC_IMG_TOTAL_LEN - 1;
    CHECK(fpc_frame_extract_image(&f, &img) == FPC_ERR_PROTO);
    f.total_len = FPC_IMG_TOTAL_LEN;
    f.code = FPC_EVT_FINGER_DOWN;
    CHECK(fpc_frame_extract_image(&f, &img) == FPC_ERR_PROTO);

    /* Save PGM at scale 1 and scale 2 */
    char p1[] = "/tmp/fpc_test_1x.pgm";
    char p2[] = "/tmp/fpc_test_2x.pgm";
    CHECK(fpc_image_save_pgm(&img, p1, 1) == FPC_OK);
    CHECK(fpc_image_save_pgm(&img, p2, 2) == FPC_OK);

    struct stat st1, st2;
    CHECK(stat(p1, &st1) == 0);
    CHECK(stat(p2, &st2) == 0);
    /* "P5\n112 88\n255\n" = 14 bytes */
    CHECK((size_t)st1.st_size == 14 + FPC_IMG_PIXELS);
    /* "P5\n224 176\n255\n" = 15 bytes */
    CHECK((size_t)st2.st_size == 15 + (size_t)224 * 176);

    unlink(p1);
    unlink(p2);
}

/* ---- 2. Envelope crypto tests ---- */

static void test_key_envelope_crypto(void)
{
    uint8_t secret[32];
    for (size_t i = 0; i < sizeof(secret); i++) secret[i] = (uint8_t)(0xA0U + i);

    uint8_t env[256];
    size_t env_len = 0;
    CHECK(fpc_tls_wrap_key_envelope(secret, sizeof(secret), env, sizeof(env), &env_len) == FPC_OK);
    CHECK(env_len == 121U); /* Matches real FPC1022 hardware envelope length */
    CHECK(fpc_read_le32(env + 0) == FPC_TLS_KEY_MAGIC);
    CHECK(fpc_read_le32(env + 4) == 28U);
    CHECK(fpc_read_le32(env + 8) == 32U);
    CHECK(fpc_read_le32(env + 12) == 76U);
    CHECK(fpc_read_le32(env + 16) == 13U);
    CHECK(fpc_read_le32(env + 20) == 89U);
    CHECK(fpc_read_le32(env + 24) == 32U);

    FpcPsk psk;
    CHECK(fpc_tls_unwrap_key_envelope(env, env_len, &psk) == FPC_OK);
    CHECK(psk.psk_len == 32U);
    CHECK(memcmp(psk.psk, secret, 32) == 0);
    fpc_psk_clear(&psk);

    /* Non-hardcoded offsets (reorder AAD, sig, key) must still succeed */
    uint8_t reord[121];
    memcpy(reord, env, 28);
    memcpy(reord + 28, env + 76, 13);  /* AAD at 28 */
    memcpy(reord + 41, env + 89, 32);  /* SIG at 41 */
    memcpy(reord + 73, env + 28, 32);  /* KEY at 73 */
    fpc_write_le32(reord + 4, 73U);
    fpc_write_le32(reord + 12, 28U);
    fpc_write_le32(reord + 20, 41U);
    CHECK(fpc_tls_unwrap_key_envelope(reord, 105U, &psk) == FPC_OK);
    CHECK(memcmp(psk.psk, secret, 32) == 0);
    fpc_psk_clear(&psk);

    /* Tampered ciphertext fails HMAC */
    uint8_t bad[121];
    memcpy(bad, env, env_len);
    bad[30] ^= 0x01U;
    CHECK(fpc_tls_unwrap_key_envelope(bad, env_len, &psk) == FPC_ERR_CRYPTO);

    /* Tampered signature fails HMAC */
    memcpy(bad, env, env_len);
    bad[95] ^= 0x80U;
    CHECK(fpc_tls_unwrap_key_envelope(bad, env_len, &psk) == FPC_ERR_CRYPTO);

    /* Bad magic */
    memcpy(bad, env, env_len);
    fpc_write_le32(bad + 0, 0xDEADBEEFU);
    CHECK(fpc_tls_unwrap_key_envelope(bad, env_len, &psk) == FPC_ERR_CRYPTO);

    /* Signature offset out of bounds */
    memcpy(bad, env, env_len);
    fpc_write_le32(bad + 20, 95U);
    CHECK(fpc_tls_unwrap_key_envelope(bad, env_len, &psk) == FPC_ERR_CRYPTO);

    /* uint32 overflow attempt (key_off + key_len wraps around 2^32) */
    memcpy(bad, env, env_len);
    fpc_write_le32(bad + 4, 0xFFFFFFF0U);
    fpc_write_le32(bad + 8, 32U);
    CHECK(fpc_tls_unwrap_key_envelope(bad, env_len, &psk) == FPC_ERR_CRYPTO);

    /* Header overlap rejected */
    memcpy(bad, env, env_len);
    fpc_write_le32(bad + 4, 16U);
    CHECK(fpc_tls_unwrap_key_envelope(bad, env_len, &psk) == FPC_ERR_CRYPTO);

    /* Short packet */
    CHECK(fpc_tls_unwrap_key_envelope(env, 20U, &psk) == FPC_ERR_CRYPTO);
}

/* ---- 3. Full end-to-end mock FPC1022 sensor with REAL TLS 1.2 PSK ---- */

typedef struct {
    uint8_t psk[32];
    size_t psk_len;
    bool wrong_psk;
    const char *cipher;
    bool finger_via_tls;
    bool simulate_init_disconnect;
    bool disconnected_once;
    bool saw_nonempty_session_id;
    bool first_server_hello_checked;

    uint8_t cmd_log[64];
    size_t cmd_log_len;

    SSL_CTX *ctx;
    SSL *ssl;
    BIO *bio_in;
    BIO *bio_out;
    bool tls_active;
    bool tls_established;

    uint8_t out_q[65536];
    size_t out_head;
    size_t out_len;

    uint8_t expected_meta[12];
    uint8_t expected_pixels[FPC_IMG_PIXELS];
    uint8_t expected_kpi[FPC_GET_KPI_REQ_LEN];
    bool pending_finger_down;
    int poll_before_finger;
    bool enroll_wvalue_seen;
} MockSensor;

static unsigned int mock_psk_client_cb(SSL *ssl,
                                       const char *hint,
                                       char *identity,
                                       unsigned int max_identity_len,
                                       unsigned char *psk,
                                       unsigned int max_psk_len)
{
    (void)hint;
    MockSensor *m = SSL_get_app_data(ssl);
    const char id[] = "Disum PSK";
    if (sizeof(id) > max_identity_len || m->psk_len > max_psk_len) {
        return 0;
    }
    memcpy(identity, id, sizeof(id));
    memcpy(psk, m->psk, m->psk_len);
    if (m->wrong_psk) {
        psk[0] ^= 0xFFU;
    }
    return (unsigned int)m->psk_len;
}

static void mock_enqueue_raw(MockSensor *m, const uint8_t *data, size_t len)
{
    CHECK(m->out_len + len <= sizeof(m->out_q));
    memcpy(m->out_q + m->out_len, data, len);
    m->out_len += len;
}

static void mock_enqueue_l2(MockSensor *m, uint32_t code, uint32_t val,
                            const uint8_t *payload, size_t plen)
{
    uint8_t hdr[12];
    fpc_write_be32(hdr + 0, code);
    fpc_write_be32(hdr + 4, (uint32_t)(12 + plen));
    fpc_write_be32(hdr + 8, val);
    mock_enqueue_raw(m, hdr, 12);
    if (plen > 0) {
        mock_enqueue_raw(m, payload, plen);
    }
}

static void mock_flush_tls_to_bulk(MockSensor *m, size_t max_chunk)
{
    int pending = BIO_ctrl_pending(m->bio_out);
    while (pending > 0) {
        uint8_t buf[2048];
        size_t want = (size_t)pending;
        if (want > max_chunk) want = max_chunk;
        if (want > sizeof(buf)) want = sizeof(buf);
        int n = BIO_read(m->bio_out, buf, (int)want);
        if (n <= 0) break;
        mock_enqueue_l2(m, FPC_EVT_TLS, 0, buf, (size_t)n);
        pending = BIO_ctrl_pending(m->bio_out);
    }
}

static void mock_tls_step(MockSensor *m)
{
    if (!m->tls_active || m->tls_established) {
        return;
    }
    int ret = SSL_do_handshake(m->ssl);
    if (ret == 1) {
        m->tls_established = true;
    }
    mock_flush_tls_to_bulk(m, 1024);
}

static FpcStatus mock_open(FpcTransport *t, FpcDeviceInfo *info)
{
    (void)t;
    if (info) {
        memset(info, 0, sizeof(*info));
        info->vid = FPC_USB_VID;
        info->pid = FPC_USB_PID_9200;
        info->bcd_device = 0x0154;
        snprintf(info->manufacturer, sizeof(info->manufacturer), "FPC");
        snprintf(info->product, sizeof(info->product), "FPC Sensor Controller (Mock)");
    }
    return FPC_OK;
}

static FpcStatus mock_reopen(FpcTransport *t, uint32_t timeout_ms, FpcDeviceInfo *info)
{
    (void)timeout_ms;
    return mock_open(t, info);
}

static void mock_close(FpcTransport *t)
{
    MockSensor *m = t->impl;
    if (m->ssl) {
        SSL_free(m->ssl);
        m->ssl = NULL;
    }
    if (m->ctx) {
        SSL_CTX_free(m->ctx);
        m->ctx = NULL;
    }
}

static FpcStatus mock_ctrl_out(FpcTransport *t, uint8_t req, uint16_t val, uint16_t idx,
                               const uint8_t *data, uint16_t len, uint32_t timeout_ms)
{
    (void)idx;
    (void)timeout_ms;
    MockSensor *m = t->impl;
    if (m->cmd_log_len < sizeof(m->cmd_log)) {
        m->cmd_log[m->cmd_log_len++] = req;
    }

    switch (req) {
    case FPC_CMD_INDICATE_S_STATE:
        CHECK(val == FPC_S_STATE_S0 && len == 0);
        return FPC_OK;

    case FPC_CMD_INIT: {
        CHECK(val == 0x0001U && len == 4 && data[0] == FPC_OP_INIT);
        if (m->simulate_init_disconnect && !m->disconnected_once) {
            m->disconnected_once = true;
            /* Queue EVT_HELLO + EVT_INIT_RESULT for after reopen */
            mock_enqueue_l2(m, FPC_EVT_HELLO, 4, NULL, 0);
            uint8_t ir[26];
            memset(ir, 0x33, sizeof(ir));
            mock_enqueue_l2(m, FPC_EVT_INIT_RESULT, 0, ir, sizeof(ir));
            return FPC_ERR_NO_DEVICE;
        }
        mock_enqueue_l2(m, FPC_EVT_HELLO, 4, NULL, 0);
        uint8_t ir[26];
        memset(ir, 0x33, sizeof(ir));
        mock_enqueue_l2(m, FPC_EVT_INIT_RESULT, 0, ir, sizeof(ir));
        return FPC_OK;
    }

    case FPC_CMD_TLS_INIT: {
        CHECK(val == 0x0001U && len == 0);
        m->ctx = SSL_CTX_new(TLS_client_method());
        CHECK(m->ctx != NULL);
        CHECK(SSL_CTX_set_min_proto_version(m->ctx, TLS1_2_VERSION) == 1);
        CHECK(SSL_CTX_set_max_proto_version(m->ctx, TLS1_2_VERSION) == 1);
        CHECK(SSL_CTX_set_cipher_list(m->ctx, m->cipher) == 1);
        SSL_CTX_set_psk_client_callback(m->ctx, mock_psk_client_cb);
        m->ssl = SSL_new(m->ctx);
        CHECK(m->ssl != NULL);
        SSL_set_app_data(m->ssl, m);
        m->bio_in = BIO_new(BIO_s_mem());
        m->bio_out = BIO_new(BIO_s_mem());
        BIO_set_mem_eof_return(m->bio_in, -1);
        BIO_set_mem_eof_return(m->bio_out, -1);
        SSL_set_bio(m->ssl, m->bio_in, m->bio_out);
        SSL_set_connect_state(m->ssl);
        m->tls_active = true;
        mock_tls_step(m); /* emits ClientHello */
        return FPC_OK;
    }

    case FPC_CMD_TLS_DATA: {
        CHECK(val == 0x0001U);
        CHECK(len <= FPC_USB_BULK_PKT_SIZE);
        /* Peek ServerHello record (content_type=22, handshake=2) to verify non-empty session_id */
        if (!m->first_server_hello_checked && len >= 44 && data[0] == 22 && data[5] == 2) {
            uint8_t sid_len = data[43];
            fprintf(stderr, "       ServerHello session_id_len=%u\n", sid_len);
            m->saw_nonempty_session_id = (sid_len > 0);
            m->first_server_hello_checked = true;
        }
        CHECK(BIO_write(m->bio_in, data, (int)len) == (int)len);
        mock_tls_step(m);
        return FPC_OK;
    }

    case FPC_CMD_ARM:
        CHECK(len == 4);
        if (data[0] == FPC_OP_ARM_START) {
            if (val == FPC_ARM_MODE_ENROLL) m->enroll_wvalue_seen = true;
            m->pending_finger_down = true;
            m->poll_before_finger = 2;
        }
        return FPC_OK;

    case FPC_CMD_GET_IMG: {
        CHECK(val == 0 && len == 0 && m->tls_established);
        uint8_t app[FPC_IMG_TOTAL_LEN];
        fpc_write_be32(app + 0, FPC_EVT_IMAGE);
        fpc_write_be32(app + 4, FPC_IMG_TOTAL_LEN);
        fpc_write_be32(app + 8, 0);
        memcpy(app + 12, m->expected_meta, 12);
        memcpy(app + 24, m->expected_pixels, FPC_IMG_PIXELS);
        /* Split encrypted writes across 12 records like real hardware */
        size_t off = 0;
        while (off < sizeof(app)) {
            size_t chunk = sizeof(app) - off;
            if (chunk > 850) chunk = 850;
            int w = SSL_write(m->ssl, app + off, (int)chunk);
            CHECK(w == (int)chunk);
            off += chunk;
        }
        mock_flush_tls_to_bulk(m, 900);
        return FPC_OK;
    }

    case FPC_CMD_ABORT:
    case FPC_CMD_FINGERPRINT_OFF:
    case FPC_CMD_END_ENROL:
        return FPC_OK;

    default:
        return FPC_ERR_PROTO;
    }
}

static FpcStatus mock_ctrl_in(FpcTransport *t, uint8_t req, uint16_t val, uint16_t idx,
                              uint8_t *buf, uint16_t req_len, size_t *actual_len, uint32_t timeout_ms)
{
    (void)val;
    (void)idx;
    (void)timeout_ms;
    MockSensor *m = t->impl;
    if (m->cmd_log_len < sizeof(m->cmd_log)) {
        m->cmd_log[m->cmd_log_len++] = req;
    }

    if (req == FPC_CMD_GET_STATE) {
        CHECK(req_len == FPC_GET_STATE_REQ_LEN);
        memset(buf, 0, req_len);
        buf[0] = 11; buf[1] = 2; buf[2] = 1; buf[3] = 54;
        *actual_len = 72;
        return FPC_OK;
    }
    if (req == FPC_CMD_GET_TLS_KEY) {
        CHECK(req_len >= 121);
        return fpc_tls_wrap_key_envelope(m->psk, m->psk_len, buf, req_len, actual_len);
    }
    if (req == FPC_CMD_GET_KPI) {
        CHECK(req_len == FPC_GET_KPI_REQ_LEN);
        memcpy(buf, m->expected_kpi, FPC_GET_KPI_REQ_LEN);
        *actual_len = FPC_GET_KPI_REQ_LEN;
        return FPC_OK;
    }
    return FPC_ERR_PROTO;
}

static FpcStatus mock_bulk_start(FpcTransport *t) { (void)t; return FPC_OK; }
static void mock_bulk_stop(FpcTransport *t) { (void)t; }

static FpcStatus mock_bulk_read(FpcTransport *t, uint8_t *buf, size_t cap,
                                size_t *actual_len, uint32_t timeout_ms)
{
    (void)timeout_ms;
    MockSensor *m = t->impl;
    *actual_len = 0;

    if (m->out_head >= m->out_len) {
        if (m->pending_finger_down) {
            if (m->poll_before_finger > 0) {
                m->poll_before_finger--;
                return FPC_ERR_TIMEOUT;
            }
            m->pending_finger_down = false;
            m->out_head = 0;
            m->out_len = 0;
            if (m->finger_via_tls) {
                uint8_t msg[12];
                fpc_write_be32(msg + 0, FPC_EVT_FINGER_DOWN);
                fpc_write_be32(msg + 4, 12);
                fpc_write_be32(msg + 8, 0);
                CHECK(SSL_write(m->ssl, msg, 12) == 12);
                mock_flush_tls_to_bulk(m, 64);
            } else {
                mock_enqueue_l2(m, FPC_EVT_FINGER_DOWN, 0, NULL, 0);
            }
        } else {
            return FPC_ERR_TIMEOUT;
        }
    }

    size_t avail = m->out_len - m->out_head;
    /* Deliver at most 64 bytes per read to mirror USB bulk packetization */
    size_t n = avail;
    if (n > 64) n = 64;
    if (n > cap) n = cap;
    memcpy(buf, m->out_q + m->out_head, n);
    m->out_head += n;
    if (m->out_head == m->out_len) {
        m->out_head = 0;
        m->out_len = 0;
    }
    *actual_len = n;
    return FPC_OK;
}

static void mock_destroy(FpcTransport *t)
{
    mock_close(t);
    free(t->impl);
    free(t);
}

static const FpcTransportOps MOCK_OPS = {
    .open = mock_open,
    .reopen = mock_reopen,
    .close = mock_close,
    .ctrl_out = mock_ctrl_out,
    .ctrl_in = mock_ctrl_in,
    .bulk_start = mock_bulk_start,
    .bulk_read = mock_bulk_read,
    .bulk_stop = mock_bulk_stop,
    .destroy = mock_destroy,
};

static FpcTransport *make_mock_sensor(const char *cipher, bool finger_via_tls,
                                      bool init_disc, bool wrong_psk,
                                      MockSensor **out_m)
{
    MockSensor *m = calloc(1, sizeof(*m));
    CHECK(m != NULL);
    CHECK(RAND_bytes(m->psk, sizeof(m->psk)) == 1);
    m->psk_len = sizeof(m->psk);
    m->cipher = cipher;
    m->finger_via_tls = finger_via_tls;
    m->simulate_init_disconnect = init_disc;
    m->wrong_psk = wrong_psk;
    for (size_t i = 0; i < 12; i++) m->expected_meta[i] = (uint8_t)(0x50 + i);
    for (size_t i = 0; i < FPC_IMG_PIXELS; i++) m->expected_pixels[i] = (uint8_t)((i * 37) & 0xFF);
    for (size_t i = 0; i < FPC_GET_KPI_REQ_LEN; i++) m->expected_kpi[i] = (uint8_t)(0xC0 + i);

    FpcTransport *t = calloc(1, sizeof(*t));
    CHECK(t != NULL);
    t->ops = &MOCK_OPS;
    t->impl = m;
    if (out_m) *out_m = m;
    return t;
}

static int g_finger_events = 0;
static void test_finger_cb(bool present, void *ctx)
{
    (void)ctx;
    (void)present;
    g_finger_events++;
}

static void run_e2e_variant(const char *cipher, bool finger_via_tls, bool init_disc)
{
    MockSensor *m = NULL;
    FpcTransport *t = make_mock_sensor(cipher, finger_via_tls, init_disc, false, &m);
    FpcConfig cfg = { .fetch_kpi = true, .init_timeout_ms = 5000, .data_timeout_ms = 5000 };
    FpcDevice *dev = NULL;

    CHECK(fpc_open_with_transport(&cfg, t, &dev) == FPC_OK);
    const FpcDeviceInfo *info = fpc_get_info(dev);
    CHECK(info->vid == FPC_USB_VID && info->pid == FPC_USB_PID_9200);
    CHECK(info->fw_version[0] == 11 && info->fw_version[3] == 54);
    CHECK(strcmp(info->tls_version, "TLSv1.2") == 0);
    CHECK(m->tls_established);
    CHECK(m->saw_nonempty_session_id);
    if (init_disc) CHECK(m->disconnected_once);

    /* Capture image */
    g_finger_events = 0;
    FpcImage img;
    CHECK(fpc_capture(dev, true, 5000, NULL, test_finger_cb, NULL, &img) == FPC_OK);
    CHECK(m->enroll_wvalue_seen);
    CHECK(g_finger_events == 2); /* down + up */
    CHECK(memcmp(img.meta, m->expected_meta, 12) == 0);
    CHECK(memcmp(img.pixels, m->expected_pixels, FPC_IMG_PIXELS) == 0);
    CHECK(img.kpi_len == FPC_GET_KPI_REQ_LEN);
    CHECK(memcmp(img.kpi, m->expected_kpi, FPC_GET_KPI_REQ_LEN) == 0);
    CHECK(fpc_end_enroll(dev) == FPC_OK);

    /* Verify initial command sequence starts properly */
    CHECK(m->cmd_log[0] == FPC_CMD_INDICATE_S_STATE);
    CHECK(m->cmd_log[1] == FPC_CMD_GET_STATE);
    CHECK(m->cmd_log[2] == FPC_CMD_INIT);

    fpc_close(dev);
}

static void test_e2e_psk_cbc_raw_finger(void)
{
    run_e2e_variant("PSK-AES128-CBC-SHA256", false, false);
}

static void test_e2e_ecdhe_psk_tls_finger_and_reenum(void)
{
    run_e2e_variant("ECDHE-PSK-AES128-CBC-SHA256", true, true);
}

static void test_e2e_wrong_psk_fails_tls(void)
{
    FpcTransport *t = make_mock_sensor("PSK-AES128-CBC-SHA256", false, false, true, NULL);
    FpcConfig cfg = { .init_timeout_ms = 5000, .data_timeout_ms = 5000 };
    FpcDevice *dev = NULL;
    FpcStatus st = fpc_open_with_transport(&cfg, t, &dev);
    CHECK(st == FPC_ERR_TLS);
    CHECK(dev == NULL);
}

static void test_e2e_cancel_capture(void)
{
    MockSensor *m = NULL;
    FpcTransport *t = make_mock_sensor("PSK-AES128-CBC-SHA256", false, false, false, &m);
    FpcConfig cfg = { .init_timeout_ms = 5000, .data_timeout_ms = 5000 };
    FpcDevice *dev = NULL;
    CHECK(fpc_open_with_transport(&cfg, t, &dev) == FPC_OK);

    m->poll_before_finger = 1000;
    volatile int cancel = 1;
    FpcImage img;
    CHECK(fpc_capture(dev, false, 5000, &cancel, NULL, NULL, &img) == FPC_ERR_CANCELLED);
    fpc_close(dev);
}

/* ---- 4. Synthetic ridge fingerprint matcher + template store tests ---- */

static void gen_synth_finger(FpcImage *img, int pattern_id,
                             float shift_x, float shift_y,
                             float rot_deg, float brightness_off,
                             uint32_t seed)
{
    memset(img, 0, sizeof(*img));
    img->width = FPC_IMG_WIDTH;
    img->height = FPC_IMG_HEIGHT;

    float rad = rot_deg * (float)M_PI / 180.0f;
    float cs = cosf(rad), sn = sinf(rad);
    float cx = (float)FPC_IMG_WIDTH * 0.5f;
    float cy = (float)FPC_IMG_HEIGHT * 0.5f;
    uint32_t rng = seed;

    for (uint32_t y = 0; y < FPC_IMG_HEIGHT; y++) {
        for (uint32_t x = 0; x < FPC_IMG_WIDTH; x++) {
            /* Map sensor pixel into finger coordinate frame */
            float dx = (float)x - cx - shift_x;
            float dy = (float)y - cy - shift_y;
            float fx = dx * cs - dy * sn;
            float fy = dx * sn + dy * cs;

            float val = 0.0f;
            if (pattern_id == 0) {
                /* Multi-core curved ridge field with localized phase breaks */
                float r1 = sqrtf((fx + 10.0f) * (fx + 10.0f) + (fy - 4.0f) * (fy - 4.0f));
                float a1 = atan2f(fy - 4.0f, fx + 10.0f);
                float r2 = sqrtf((fx - 18.0f) * (fx - 18.0f) + (fy + 11.0f) * (fy + 11.0f));
                float phase = r1 * 0.62f + 0.9f * sinf(2.0f * a1) +
                              2.4f * sinf(r2 * 0.14f) +
                              1.8f * expf(-((fx - 3.0f) * (fx - 3.0f) + (fy + 7.0f) * (fy + 7.0f)) / 90.0f);
                float mod = 0.35f * sinf(fx * 0.23f - fy * 0.17f);
                val = 128.0f + 78.0f * sinf(phase) + 34.0f * cosf(fx * 0.31f + fy * 0.41f + mod);
            } else {
                /* Distinct whorl-arch interference pattern */
                float r = sqrtf((fx - 6.0f) * (fx - 6.0f) + (fy + 8.0f) * (fy + 8.0f));
                float a = atan2f(fy + 8.0f, fx - 6.0f);
                float phase = r * 0.48f - 1.6f * a + 0.18f * fx;
                val = 128.0f + 85.0f * sinf(phase) +
                      30.0f * sinf((fx * fx - fy * fy) * 0.012f);
            }

            /* Uneven illumination + deterministic pseudo-random noise */
            val += brightness_off + 0.25f * ((float)x - cx);
            rng = rng * 1664525U + 1013904223U;
            float noise = ((float)(rng >> 24) / 127.5f - 1.0f) * 5.0f;
            val += noise;
            if (val < 0.0f) val = 0.0f;
            if (val > 255.0f) val = 255.0f;
            img->pixels[y * FPC_IMG_WIDTH + x] = (uint8_t)val;
        }
    }
}

static void test_matcher_and_template_store(void)
{
    FpcImage base, moved, other, blank;
    gen_synth_finger(&base, 0, 0.0f, 0.0f, 0.0f, 0.0f, 11U);
    gen_synth_finger(&moved, 0, 6.0f, -5.0f, 14.0f, 12.0f, 99U);
    gen_synth_finger(&other, 1, 0.0f, 0.0f, 0.0f, 0.0f, 22U);

    memset(&blank, 128, sizeof(blank));
    blank.width = FPC_IMG_WIDTH;
    blank.height = FPC_IMG_HEIGHT;

    FpcFeatureSet fs_base, fs_moved, fs_other, fs_blank;
    FpcQuality q;
    CHECK(fpc_match_extract(&blank, &fs_blank, &q) == FPC_ERR_BAD_QUALITY);
    FpcStatus st_b = fpc_match_extract(&base, &fs_base, &q);
    fprintf(stderr, "       base quality: st=%d mean=%.1f std=%.1f grad=%.1f range=[%u,%u] kp=%u\n",
            (int)st_b, q.mean, q.stddev, q.grad_energy, q.min_val, q.max_val, q.keypoints);
    CHECK(st_b == FPC_OK);
    CHECK(q.acceptable && fs_base.count >= 20U);
    CHECK(fpc_match_extract(&moved, &fs_moved, &q) == FPC_OK);
    CHECK(fpc_match_extract(&other, &fs_other, &q) == FPC_OK);

    FpcMatchResult r_same, r_moved, r_diff;
    CHECK(fpc_match_pair(&fs_base, &fs_base, &r_same) == FPC_OK);
    CHECK(fpc_match_pair(&fs_moved, &fs_base, &r_moved) == FPC_OK);
    CHECK(fpc_match_pair(&fs_other, &fs_base, &r_diff) == FPC_OK);

    fprintf(stderr, "       matcher scores: self=%u moved(6,-5,14deg)=%u (ratio=%u) diff=%u (ratio=%u)\n",
            r_same.consistent_inliers,
            r_moved.consistent_inliers, r_moved.ratio_matches,
            r_diff.consistent_inliers, r_diff.ratio_matches);

    CHECK(r_same.consistent_inliers >= FPC_MATCH_DEFAULT_THRESH);
    CHECK(r_moved.consistent_inliers >= FPC_MATCH_DEFAULT_THRESH);
    CHECK(r_diff.consistent_inliers < FPC_MATCH_DEFAULT_THRESH);

    /* Template store save/load/list/match/delete + permissions + traversal rejection */
    char dir_tmpl[] = "/tmp/fpc_store_XXXXXX";
    char *dir = mkdtemp(dir_tmpl);
    CHECK(dir != NULL);

    FpcTemplate bad_t;
    CHECK(fpc_template_init(&bad_t, "../escape") == FPC_ERR_INVALID_ARG);

    FpcTemplate tmpl;
    CHECK(fpc_template_init(&tmpl, "right_index") == FPC_OK);
    CHECK(fpc_template_add_sample(&tmpl, &fs_base) == FPC_OK);
    CHECK(fpc_template_save(&tmpl, dir) == FPC_OK);

    char path[512];
    snprintf(path, sizeof(path), "%s/right_index.fpt", dir);
    struct stat st;
    CHECK(stat(path, &st) == 0);
    CHECK((st.st_mode & 0777) == 0600);

    char names[8][FPC_MATCH_NAME_MAX];
    size_t cnt = 0;
    CHECK(fpc_template_list(dir, names, 8, &cnt) == FPC_OK);
    CHECK(cnt == 1 && strcmp(names[0], "right_index") == 0);

    FpcTemplate loaded;
    CHECK(fpc_template_load(dir, "right_index", &loaded) == FPC_OK);
    bool matched = false;
    FpcMatchResult mr;
    CHECK(fpc_match_template(&fs_moved, &loaded, FPC_MATCH_DEFAULT_THRESH, &mr, &matched) == FPC_OK);
    CHECK(matched);
    CHECK(fpc_match_template(&fs_other, &loaded, FPC_MATCH_DEFAULT_THRESH, &mr, &matched) == FPC_OK);
    CHECK(!matched);

    CHECK(fpc_template_delete(dir, "right_index") == FPC_OK);
    CHECK(fpc_template_load(dir, "right_index", &loaded) == FPC_ERR_NOT_FOUND);
    rmdir(dir);
}

int main(void)
{
    RUN_TEST(test_parser_fragmented_and_coalesced);
    RUN_TEST(test_image_extract_and_pgm);
    RUN_TEST(test_key_envelope_crypto);
    RUN_TEST(test_e2e_psk_cbc_raw_finger);
    RUN_TEST(test_e2e_ecdhe_psk_tls_finger_and_reenum);
    RUN_TEST(test_e2e_wrong_psk_fails_tls);
    RUN_TEST(test_e2e_cancel_capture);
    RUN_TEST(test_matcher_and_template_store);
    fprintf(stderr, "ALL %d TESTS PASSED\n", g_tests_run);
    return 0;
}
