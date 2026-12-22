#include "fpc_fprintd.h"
#include "fpc_proto.h"
#include "fpc_tls.h"

#include <gio/gio.h>
#include <math.h>
#include <openssl/bio.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

#define CHECK(cond)                                                         \
    do {                                                                    \
        if (!(cond)) {                                                      \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            exit(1);                                                        \
        }                                                                   \
    } while (0)

/* ---- Synthetic fingerprint generator ---- */

static void gen_finger_pixels(uint8_t out[FPC_IMG_PIXELS], int pattern_id,
                              float sx, float sy, float rot_deg, uint32_t seed)
{
    float rad = rot_deg * (float)M_PI / 180.0f;
    float cs = cosf(rad), sn = sinf(rad);
    float cx = (float)FPC_IMG_WIDTH * 0.5f;
    float cy = (float)FPC_IMG_HEIGHT * 0.5f;
    uint32_t rng = seed;

    for (uint32_t y = 0; y < FPC_IMG_HEIGHT; y++) {
        for (uint32_t x = 0; x < FPC_IMG_WIDTH; x++) {
            float dx = (float)x - cx - sx;
            float dy = (float)y - cy - sy;
            float fx = dx * cs - dy * sn;
            float fy = dx * sn + dy * cs;
            float val;
            if (pattern_id == 0) {
                float r1 = sqrtf((fx + 10.0f) * (fx + 10.0f) + (fy - 4.0f) * (fy - 4.0f));
                float a1 = atan2f(fy - 4.0f, fx + 10.0f);
                float r2 = sqrtf((fx - 18.0f) * (fx - 18.0f) + (fy + 11.0f) * (fy + 11.0f));
                float phase = r1 * 0.62f + 0.9f * sinf(2.0f * a1) +
                              2.4f * sinf(r2 * 0.14f) +
                              1.8f * expf(-((fx - 3.0f) * (fx - 3.0f) + (fy + 7.0f) * (fy + 7.0f)) / 90.0f);
                val = 128.0f + 78.0f * sinf(phase) + 34.0f * cosf(fx * 0.31f + fy * 0.41f);
            } else {
                float r = sqrtf((fx - 6.0f) * (fx - 6.0f) + (fy + 8.0f) * (fy + 8.0f));
                float a = atan2f(fy + 8.0f, fx - 6.0f);
                float phase = r * 0.48f - 1.6f * a + 0.18f * fx;
                val = 128.0f + 85.0f * sinf(phase) +
                      30.0f * sinf((fx * fx - fy * fy) * 0.012f);
            }
            rng = rng * 1664525U + 1013904223U;
            val += ((float)(rng >> 24) / 127.5f - 1.0f) * 4.0f;
            if (val < 0.0f) val = 0.0f;
            if (val > 255.0f) val = 255.0f;
            out[y * FPC_IMG_WIDTH + x] = (uint8_t)val;
        }
    }
}

/* ---- TLS 1.2 PSK mock sensor ---- */

typedef struct {
    int next_pattern;
    int capture_idx;
    bool present;
    bool allow_auth;
} TestHarness;

typedef struct {
    TestHarness *h;
    uint8_t psk[32];
    SSL_CTX *ctx;
    SSL *ssl;
    BIO *bio_in;
    BIO *bio_out;
    bool tls_established;
    bool pending_finger;
    uint8_t out_q[65536];
    size_t out_head;
    size_t out_len;
} MockDev;

static unsigned int mock_psk_cb(SSL *ssl, const char *hint, char *id,
                                unsigned int max_id, unsigned char *psk, unsigned int max_psk)
{
    (void)hint;
    MockDev *m = SSL_get_app_data(ssl);
    const char name[] = "Disum PSK";
    if (sizeof(name) > max_id || sizeof(m->psk) > max_psk) return 0;
    memcpy(id, name, sizeof(name));
    memcpy(psk, m->psk, sizeof(m->psk));
    return (unsigned int)sizeof(m->psk);
}

static void q_l2(MockDev *m, uint32_t code, uint32_t val, const uint8_t *p, size_t plen)
{
    uint8_t hdr[12];
    fpc_write_be32(hdr + 0, code);
    fpc_write_be32(hdr + 4, (uint32_t)(12 + plen));
    fpc_write_be32(hdr + 8, val);
    CHECK(m->out_len + 12 + plen <= sizeof(m->out_q));
    memcpy(m->out_q + m->out_len, hdr, 12);
    m->out_len += 12;
    if (plen > 0) {
        memcpy(m->out_q + m->out_len, p, plen);
        m->out_len += plen;
    }
}

static void flush_tls(MockDev *m)
{
    int pending;
    while ((pending = BIO_ctrl_pending(m->bio_out)) > 0) {
        uint8_t buf[1024];
        int want = pending < 900 ? pending : 900;
        int n = BIO_read(m->bio_out, buf, want);
        if (n <= 0) break;
        q_l2(m, FPC_EVT_TLS, 0, buf, (size_t)n);
    }
}

static FpcStatus md_open(FpcTransport *t, FpcDeviceInfo *info)
{
    (void)t;
    if (info) {
        memset(info, 0, sizeof(*info));
        info->vid = FPC_USB_VID;
        info->pid = FPC_USB_PID_9200;
    }
    return FPC_OK;
}

static FpcStatus md_reopen(FpcTransport *t, uint32_t ms, FpcDeviceInfo *info)
{
    (void)ms;
    return md_open(t, info);
}

static void md_close(FpcTransport *t)
{
    MockDev *m = t->impl;
    if (m->ssl) {
        SSL_free(m->ssl);
        m->ssl = NULL;
    }
    if (m->ctx) {
        SSL_CTX_free(m->ctx);
        m->ctx = NULL;
    }
}

static FpcStatus md_ctrl_out(FpcTransport *t, uint8_t req, uint16_t val, uint16_t idx,
                             const uint8_t *data, uint16_t len, uint32_t ms)
{
    (void)val; (void)idx; (void)ms;
    MockDev *m = t->impl;
    if (req == FPC_CMD_INIT) {
        uint8_t ir[26];
        memset(ir, 0, sizeof(ir));
        q_l2(m, FPC_EVT_INIT_RESULT, 0, ir, sizeof(ir));
        return FPC_OK;
    }
    if (req == FPC_CMD_TLS_INIT) {
        m->ctx = SSL_CTX_new(TLS_client_method());
        CHECK(m->ctx != NULL);
        CHECK(SSL_CTX_set_min_proto_version(m->ctx, TLS1_2_VERSION) == 1);
        CHECK(SSL_CTX_set_max_proto_version(m->ctx, TLS1_2_VERSION) == 1);
        CHECK(SSL_CTX_set_cipher_list(m->ctx, "PSK-AES128-CBC-SHA256") == 1);
        SSL_CTX_set_psk_client_callback(m->ctx, mock_psk_cb);
        m->ssl = SSL_new(m->ctx);
        SSL_set_app_data(m->ssl, m);
        m->bio_in = BIO_new(BIO_s_mem());
        m->bio_out = BIO_new(BIO_s_mem());
        BIO_set_mem_eof_return(m->bio_in, -1);
        BIO_set_mem_eof_return(m->bio_out, -1);
        SSL_set_bio(m->ssl, m->bio_in, m->bio_out);
        SSL_set_connect_state(m->ssl);
        (void)SSL_do_handshake(m->ssl);
        flush_tls(m);
        return FPC_OK;
    }
    if (req == FPC_CMD_TLS_DATA) {
        CHECK(BIO_write(m->bio_in, data, (int)len) == (int)len);
        if (!m->tls_established && SSL_do_handshake(m->ssl) == 1) {
            m->tls_established = true;
        }
        flush_tls(m);
        return FPC_OK;
    }
    if (req == FPC_CMD_ARM && data && len == 4 && data[0] == FPC_OP_ARM_START) {
        m->pending_finger = true;
        return FPC_OK;
    }
    if (req == FPC_CMD_GET_IMG) {
        uint8_t app[FPC_IMG_TOTAL_LEN];
        memset(app, 0, sizeof(app));
        fpc_write_be32(app + 0, FPC_EVT_IMAGE);
        fpc_write_be32(app + 4, FPC_IMG_TOTAL_LEN);
        int idx_s = m->h->capture_idx++;
        float shift = (float)((idx_s % 3) - 1) * 3.0f;
        float rot = (float)((idx_s % 3) - 1) * 6.0f;
        gen_finger_pixels(app + 24, m->h->next_pattern, shift, -shift, rot, (uint32_t)(100 + idx_s));
        size_t off = 0;
        while (off < sizeof(app)) {
            size_t chunk = sizeof(app) - off;
            if (chunk > 950) chunk = 950;
            CHECK(SSL_write(m->ssl, app + off, (int)chunk) == (int)chunk);
            off += chunk;
        }
        flush_tls(m);
        return FPC_OK;
    }
    return FPC_OK;
}

static FpcStatus md_ctrl_in(FpcTransport *t, uint8_t req, uint16_t val, uint16_t idx,
                            uint8_t *buf, uint16_t req_len, size_t *actual_len, uint32_t ms)
{
    (void)val; (void)idx; (void)ms;
    MockDev *m = t->impl;
    if (req == FPC_CMD_GET_STATE) {
        memset(buf, 0, req_len);
        buf[0] = 11; buf[1] = 26; buf[2] = 1; buf[3] = 54;
        *actual_len = 72;
        return FPC_OK;
    }
    if (req == FPC_CMD_GET_TLS_KEY) {
        return fpc_tls_wrap_key_envelope(m->psk, sizeof(m->psk), buf, req_len, actual_len);
    }
    return FPC_ERR_PROTO;
}

static FpcStatus md_bulk_start(FpcTransport *t) { (void)t; return FPC_OK; }
static void md_bulk_stop(FpcTransport *t) { (void)t; }

static FpcStatus md_bulk_read(FpcTransport *t, uint8_t *buf, size_t cap,
                              size_t *actual_len, uint32_t ms)
{
    (void)ms;
    MockDev *m = t->impl;
    *actual_len = 0;
    if (m->out_head >= m->out_len) {
        if (m->pending_finger) {
            m->pending_finger = false;
            m->out_head = 0;
            m->out_len = 0;
            q_l2(m, FPC_EVT_FINGER_DOWN, 0, NULL, 0);
        } else {
            return FPC_ERR_TIMEOUT;
        }
    }
    size_t n = m->out_len - m->out_head;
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

static void md_destroy(FpcTransport *t)
{
    md_close(t);
    free(t->impl);
    free(t);
}

static const FpcTransportOps MD_OPS = {
    .open = md_open,
    .reopen = md_reopen,
    .close = md_close,
    .ctrl_out = md_ctrl_out,
    .ctrl_in = md_ctrl_in,
    .bulk_start = md_bulk_start,
    .bulk_read = md_bulk_read,
    .bulk_stop = md_bulk_stop,
    .destroy = md_destroy,
};

static FpcTransport *hook_create_transport(bool debug, void *ctx)
{
    (void)debug;
    MockDev *m = g_new0(MockDev, 1);
    m->h = ctx;
    CHECK(RAND_bytes(m->psk, sizeof(m->psk)) == 1);
    FpcTransport *t = g_new0(FpcTransport, 1);
    t->ops = &MD_OPS;
    t->impl = m;
    return t;
}

static bool hook_device_present(void *ctx)
{
    return ((TestHarness *)ctx)->present;
}

static void hook_check_auth(GDBusConnection *conn, const char *sender,
                            const char *action_id, FpcAuthCallback cb,
                            void *cb_data, void *ctx)
{
    (void)conn; (void)sender; (void)action_id;
    cb(((TestHarness *)ctx)->allow_auth, cb_data);
}

/* ---- Client thread ---- */

typedef struct {
    GMutex mu;
    GCond cond;
    int stage_passed;
    char final_status[64];
    bool got_done;
    char selected_finger[64];
} SigState;

typedef struct {
    const char *bus_addr;
    const char *store_dir;
    GMainLoop *srv_loop;
    TestHarness *h;
    SigState ss;
} ClientCtx;

static void sig_reset(SigState *ss)
{
    g_mutex_lock(&ss->mu);
    ss->stage_passed = 0;
    ss->final_status[0] = '\0';
    ss->got_done = false;
    ss->selected_finger[0] = '\0';
    g_mutex_unlock(&ss->mu);
}

static void on_sig(GDBusConnection *conn, const gchar *sender, const gchar *path,
                   const gchar *iface, const gchar *sig, GVariant *params, gpointer ud)
{
    (void)conn; (void)sender; (void)path; (void)iface;
    SigState *ss = ud;
    g_mutex_lock(&ss->mu);
    if (strcmp(sig, "VerifyFingerSelected") == 0) {
        const char *f = NULL;
        g_variant_get(params, "(&s)", &f);
        snprintf(ss->selected_finger, sizeof(ss->selected_finger), "%s", f);
    } else if (strcmp(sig, "EnrollStatus") == 0 || strcmp(sig, "VerifyStatus") == 0) {
        const char *res = NULL;
        gboolean done = FALSE;
        g_variant_get(params, "(&sb)", &res, &done);
        if (strcmp(res, "enroll-stage-passed") == 0) {
            ss->stage_passed++;
        }
        if (done) {
            snprintf(ss->final_status, sizeof(ss->final_status), "%s", res);
            ss->got_done = true;
            g_cond_signal(&ss->cond);
        }
    }
    g_mutex_unlock(&ss->mu);
}

static void wait_done(SigState *ss)
{
    gint64 end = g_get_monotonic_time() + 10 * G_TIME_SPAN_SECOND;
    g_mutex_lock(&ss->mu);
    while (!ss->got_done) {
        if (!g_cond_wait_until(&ss->cond, &ss->mu, end)) {
            g_mutex_unlock(&ss->mu);
            fprintf(stderr, "FAIL: timed out waiting for D-Bus done signal\n");
            exit(1);
        }
    }
    g_mutex_unlock(&ss->mu);
}

static GVariant *call_dev(GDBusConnection *c, const char *method, GVariant *params, GError **err)
{
    return g_dbus_connection_call_sync(c,
                                       FPC_FPRINTD_BUS_NAME,
                                       FPC_FPRINTD_DEVICE_PATH,
                                       "net.reactivated.Fprint.Device",
                                       method,
                                       params,
                                       NULL,
                                       G_DBUS_CALL_FLAGS_NONE,
                                       5000,
                                       NULL,
                                       err);
}

static int32_t get_prop_i32(GDBusConnection *c, const char *prop)
{
    GError *err = NULL;
    GVariant *r = g_dbus_connection_call_sync(c,
                                              FPC_FPRINTD_BUS_NAME,
                                              FPC_FPRINTD_DEVICE_PATH,
                                              "org.freedesktop.DBus.Properties",
                                              "Get",
                                              g_variant_new("(ss)", "net.reactivated.Fprint.Device", prop),
                                              G_VARIANT_TYPE("(v)"),
                                              G_DBUS_CALL_FLAGS_NONE,
                                              5000,
                                              NULL,
                                              &err);
    CHECK(r != NULL && err == NULL);
    GVariant *v = NULL;
    g_variant_get(r, "(v)", &v);
    int32_t out = g_variant_get_int32(v);
    g_variant_unref(v);
    g_variant_unref(r);
    return out;
}

static void check_dbus_err(GError *err, const char *expected_suffix)
{
    CHECK(err != NULL);
    char *remote = g_dbus_error_get_remote_error(err);
    CHECK(remote != NULL);
    char full[128];
    snprintf(full, sizeof(full), "net.reactivated.Fprint.Error.%s", expected_suffix);
    if (strcmp(remote, full) != 0) {
        fprintf(stderr, "FAIL: expected D-Bus error %s, got %s (%s)\n",
                full, remote, err->message);
        exit(1);
    }
    g_free(remote);
}

static gpointer client_thread_fn(gpointer data)
{
    ClientCtx *cc = data;
    GError *err = NULL;

    GDBusConnection *cli = g_dbus_connection_new_for_address_sync(
        cc->bus_addr,
        G_DBUS_CONNECTION_FLAGS_AUTHENTICATION_CLIENT |
            G_DBUS_CONNECTION_FLAGS_MESSAGE_BUS_CONNECTION,
        NULL, NULL, &err);
    CHECK(cli != NULL && err == NULL);

    GDBusConnection *cli2 = g_dbus_connection_new_for_address_sync(
        cc->bus_addr,
        G_DBUS_CONNECTION_FLAGS_AUTHENTICATION_CLIENT |
            G_DBUS_CONNECTION_FLAGS_MESSAGE_BUS_CONNECTION,
        NULL, NULL, &err);
    CHECK(cli2 != NULL && err == NULL);

    guint sub = g_dbus_connection_signal_subscribe(cli,
                                                   FPC_FPRINTD_BUS_NAME,
                                                   "net.reactivated.Fprint.Device",
                                                   NULL,
                                                   FPC_FPRINTD_DEVICE_PATH,
                                                   NULL,
                                                   G_DBUS_SIGNAL_FLAGS_NONE,
                                                   on_sig,
                                                   &cc->ss,
                                                   NULL);

    /* 1. Manager: GetDevices / GetDefaultDevice */
    GVariant *r = g_dbus_connection_call_sync(cli, FPC_FPRINTD_BUS_NAME,
                                              FPC_FPRINTD_MANAGER_PATH,
                                              "net.reactivated.Fprint.Manager",
                                              "GetDevices", NULL,
                                              G_VARIANT_TYPE("(ao)"),
                                              G_DBUS_CALL_FLAGS_NONE, 5000, NULL, &err);
    CHECK(r != NULL && err == NULL);
    GVariantIter *iter = NULL;
    g_variant_get(r, "(ao)", &iter);
    const char *path = NULL;
    CHECK(g_variant_iter_next(iter, "&o", &path) && strcmp(path, FPC_FPRINTD_DEVICE_PATH) == 0);
    g_variant_iter_free(iter);
    g_variant_unref(r);

    r = g_dbus_connection_call_sync(cli, FPC_FPRINTD_BUS_NAME,
                                    FPC_FPRINTD_MANAGER_PATH,
                                    "net.reactivated.Fprint.Manager",
                                    "GetDefaultDevice", NULL,
                                    G_VARIANT_TYPE("(o)"),
                                    G_DBUS_CALL_FLAGS_NONE, 5000, NULL, &err);
    CHECK(r != NULL && err == NULL);
    g_variant_get(r, "(&o)", &path);
    CHECK(strcmp(path, FPC_FPRINTD_DEVICE_PATH) == 0);
    g_variant_unref(r);
    fprintf(stderr, "[PASS] Manager GetDevices & GetDefaultDevice\n");

    /* 2. Unclaimed num-enroll-stages == -1; ListEnrolledFingers -> NoEnrolledPrints */
    CHECK(get_prop_i32(cli, "num-enroll-stages") == -1);
    r = call_dev(cli, "ListEnrolledFingers", g_variant_new("(s)", ""), &err);
    CHECK(r == NULL);
    check_dbus_err(err, "NoEnrolledPrints");
    g_clear_error(&err);

    /* 3. Claim + AlreadyInUse + InvalidFingername */
    r = call_dev(cli, "Claim", g_variant_new("(s)", ""), &err);
    CHECK(r != NULL && err == NULL);
    g_variant_unref(r);
    CHECK(get_prop_i32(cli, "num-enroll-stages") == 5);

    r = call_dev(cli2, "Claim", g_variant_new("(s)", ""), &err);
    CHECK(r == NULL);
    check_dbus_err(err, "AlreadyInUse");
    g_clear_error(&err);

    r = call_dev(cli, "EnrollStart", g_variant_new("(s)", "any"), &err);
    CHECK(r == NULL);
    check_dbus_err(err, "InvalidFingername");
    g_clear_error(&err);
    fprintf(stderr, "[PASS] Claim, AlreadyInUse, InvalidFingername, properties\n");

    /* 4. Enroll 5 stages over real TLS 1.2 PSK mock sensor */
    sig_reset(&cc->ss);
    cc->h->next_pattern = 0;
    r = call_dev(cli, "EnrollStart", g_variant_new("(s)", "right-index-finger"), &err);
    CHECK(r != NULL && err == NULL);
    g_variant_unref(r);
    wait_done(&cc->ss);
    CHECK(cc->ss.stage_passed == 4);
    CHECK(strcmp(cc->ss.final_status, "enroll-completed") == 0);

    r = call_dev(cli, "EnrollStop", NULL, &err);
    CHECK(r != NULL && err == NULL);
    g_variant_unref(r);

    /* Duplicate finger enroll must fail with FingerAlreadyEnrolled */
    r = call_dev(cli, "EnrollStart", g_variant_new("(s)", "right-index-finger"), &err);
    CHECK(r == NULL);
    check_dbus_err(err, "FingerAlreadyEnrolled");
    g_clear_error(&err);

    /* ListEnrolledFingers now returns ["right-index-finger"] */
    r = call_dev(cli, "ListEnrolledFingers", g_variant_new("(s)", ""), &err);
    CHECK(r != NULL && err == NULL);
    g_variant_get(r, "(as)", &iter);
    const char *fname = NULL;
    CHECK(g_variant_iter_next(iter, "&s", &fname) && strcmp(fname, "right-index-finger") == 0);
    g_variant_iter_free(iter);
    g_variant_unref(r);
    fprintf(stderr, "[PASS] Enroll (5 stages), FingerAlreadyEnrolled, ListEnrolledFingers\n");

    /* 5. Verify "any" -> match for pattern 0 */
    sig_reset(&cc->ss);
    cc->h->next_pattern = 0;
    r = call_dev(cli, "VerifyStart", g_variant_new("(s)", "any"), &err);
    CHECK(r != NULL && err == NULL);
    g_variant_unref(r);
    wait_done(&cc->ss);
    CHECK(strcmp(cc->ss.selected_finger, "any") == 0);
    CHECK(strcmp(cc->ss.final_status, "verify-match") == 0);
    r = call_dev(cli, "VerifyStop", NULL, &err);
    CHECK(r != NULL && err == NULL);
    g_variant_unref(r);

    /* 6. Verify "any" -> no-match for pattern 1 */
    sig_reset(&cc->ss);
    cc->h->next_pattern = 1;
    r = call_dev(cli, "VerifyStart", g_variant_new("(s)", "any"), &err);
    CHECK(r != NULL && err == NULL);
    g_variant_unref(r);
    wait_done(&cc->ss);
    CHECK(strcmp(cc->ss.final_status, "verify-no-match") == 0);
    r = call_dev(cli, "VerifyStop", NULL, &err);
    CHECK(r != NULL && err == NULL);
    g_variant_unref(r);
    fprintf(stderr, "[PASS] Verify match & no-match over D-Bus\n");

    /* 7. Polkit denial returns PermissionDenied */
    cc->h->allow_auth = false;
    r = call_dev(cli, "DeleteEnrolledFinger", g_variant_new("(s)", "right-index-finger"), &err);
    CHECK(r == NULL);
    check_dbus_err(err, "PermissionDenied");
    g_clear_error(&err);
    cc->h->allow_auth = true;

    /* 8. Delete + Release + verify cli2 can now claim */
    r = call_dev(cli, "DeleteEnrolledFinger", g_variant_new("(s)", "right-index-finger"), &err);
    CHECK(r != NULL && err == NULL);
    g_variant_unref(r);

    r = call_dev(cli, "Release", NULL, &err);
    CHECK(r != NULL && err == NULL);
    g_variant_unref(r);

    r = call_dev(cli2, "Claim", g_variant_new("(s)", ""), &err);
    CHECK(r != NULL && err == NULL);
    g_variant_unref(r);
    fprintf(stderr, "[PASS] PermissionDenied, DeleteEnrolledFinger, Release\n");

    /* 9. Abrupt disconnect auto-releases claim so cli can reclaim */
    g_dbus_connection_close_sync(cli2, NULL, NULL);
    g_object_unref(cli2);
    g_usleep(100000);
    r = call_dev(cli, "Claim", g_variant_new("(s)", ""), &err);
    CHECK(r != NULL && err == NULL);
    g_variant_unref(r);
    r = call_dev(cli, "Release", NULL, &err);
    CHECK(r != NULL && err == NULL);
    g_variant_unref(r);
    fprintf(stderr, "[PASS] Caller disconnect auto-release\n");

    /* 10. Unplugged device returns [] and NoSuchDevice */
    cc->h->present = false;
    r = g_dbus_connection_call_sync(cli, FPC_FPRINTD_BUS_NAME,
                                    FPC_FPRINTD_MANAGER_PATH,
                                    "net.reactivated.Fprint.Manager",
                                    "GetDefaultDevice", NULL,
                                    G_VARIANT_TYPE("(o)"),
                                    G_DBUS_CALL_FLAGS_NONE, 5000, NULL, &err);
    CHECK(r == NULL);
    check_dbus_err(err, "NoSuchDevice");
    g_clear_error(&err);
    fprintf(stderr, "[PASS] Unplugged NoSuchDevice handling\n");

    g_dbus_connection_signal_unsubscribe(cli, sub);
    g_object_unref(cli);
    g_main_loop_quit(cc->srv_loop);
    return NULL;
}

int main(void)
{
    char dir_tmpl[] = "/tmp/fpc_fprintd_test_XXXXXX";
    char *store_dir = mkdtemp(dir_tmpl);
    CHECK(store_dir != NULL);

    GTestDBus *bus = g_test_dbus_new(G_TEST_DBUS_NONE);
    g_test_dbus_up(bus);

    GError *err = NULL;
    GDBusConnection *srv = g_bus_get_sync(G_BUS_TYPE_SESSION, NULL, &err);
    CHECK(srv != NULL && err == NULL);

    GVariant *nr = g_dbus_connection_call_sync(srv,
                                               "org.freedesktop.DBus",
                                               "/org/freedesktop/DBus",
                                               "org.freedesktop.DBus",
                                               "RequestName",
                                               g_variant_new("(su)", FPC_FPRINTD_BUS_NAME, 0U),
                                               G_VARIANT_TYPE("(u)"),
                                               G_DBUS_CALL_FLAGS_NONE,
                                               5000, NULL, &err);
    CHECK(nr != NULL && err == NULL);
    g_variant_unref(nr);

    TestHarness h = { .next_pattern = 0, .present = true, .allow_auth = true };
    FpcFprintdConfig cfg = {
        .store_dir = store_dir,
        .threshold = 10U,
        .finger_timeout_ms = 5000U,
        .enroll_stages = 5U,
        .hooks = {
            .create_transport = hook_create_transport,
            .device_present = hook_device_present,
            .check_auth = hook_check_auth,
            .ctx = &h,
        },
    };
    FpcFprintd *daemon = fpc_fprintd_new(srv, &cfg, &err);
    CHECK(daemon != NULL && err == NULL);

    GMainLoop *srv_loop = g_main_loop_new(NULL, FALSE);
    ClientCtx cc = {
        .bus_addr = g_test_dbus_get_bus_address(bus),
        .store_dir = store_dir,
        .srv_loop = srv_loop,
        .h = &h,
    };
    g_mutex_init(&cc.ss.mu);
    g_cond_init(&cc.ss.cond);

    GThread *cli_thread = g_thread_new("fprintd-test-client", client_thread_fn, &cc);
    g_main_loop_run(srv_loop);
    g_thread_join(cli_thread);

    g_mutex_clear(&cc.ss.mu);
    g_cond_clear(&cc.ss.cond);
    g_main_loop_unref(srv_loop);
    fpc_fprintd_free(daemon);
    g_object_unref(srv);
    g_test_dbus_down(bus);
    g_object_unref(bus);

    /* Remove temporary user directory created by test */
    char udir[640];
    snprintf(udir, sizeof(udir), "%s/%s", store_dir, g_get_user_name());
    rmdir(udir);
    rmdir(store_dir);

    fprintf(stderr, "ALL FPRINTD D-BUS INTEGRATION TESTS PASSED\n");
    return 0;
}
