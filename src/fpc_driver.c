#include "fpc_driver.h"
#include "fpc_tls.h"
#include "fpc_usb.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define DEFAULT_INIT_TIMEOUT_MS 15000U
#define DEFAULT_DATA_TIMEOUT_MS 15000U
#define DEFAULT_CTRL_TIMEOUT_MS 2000U
#define POLL_SLICE_MS           200U

typedef enum {
    PHASE_IDLE = 0,
    PHASE_WAIT_INIT,
    PHASE_HANDSHAKE,
    PHASE_WAIT_FINGER,
    PHASE_WAIT_IMAGE
} DriverPhase;

struct FpcDevice {
    FpcTransport *transport;
    FpcConfig cfg;
    FpcDeviceInfo info;

    FpcFrameParser l2_parser;
    FpcFrameParser l3_parser;
    FpcTlsSession *tls;
    bool tls_ready;

    DriverPhase phase;
    bool got_init_result;
    bool finger_down;
    bool finger_reported;
    bool got_image;
    FpcStatus cb_status;

    FpcImage *target_img;
    FpcFingerCallback finger_cb;
    void *finger_ctx;

    /* Scratch buffer holding raw EVT_TLS bytes pulled during L2 parse */
    uint8_t tls_rx_pending[FPC_FRAME_MAX_LEN];
    size_t tls_rx_pending_len;
};

static uint64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static FpcStatus send_tls_chunk(const uint8_t *data, size_t len, void *ctx)
{
    FpcDevice *dev = ctx;
    if (len > UINT16_MAX) {
        return FPC_ERR_INVALID_ARG;
    }
    return dev->transport->ops->ctrl_out(dev->transport,
                                         FPC_CMD_TLS_DATA,
                                         0x0001U,
                                         0,
                                         data,
                                         (uint16_t)len,
                                         dev->cfg.ctrl_timeout_ms);
}

static void send_cleanup_sequence(FpcDevice *dev)
{
    if (!dev || !dev->transport) {
        return;
    }
    uint8_t stop_payload[FPC_OP_PAYLOAD_LEN];
    fpc_build_op_payload(FPC_OP_ARM_STOP, stop_payload);

    (void)dev->transport->ops->ctrl_out(dev->transport,
                                        FPC_CMD_ARM,
                                        FPC_ARM_MODE_VERIFY,
                                        0,
                                        stop_payload,
                                        sizeof(stop_payload),
                                        dev->cfg.ctrl_timeout_ms);
    (void)dev->transport->ops->ctrl_out(dev->transport,
                                        FPC_CMD_ABORT,
                                        0,
                                        0,
                                        NULL,
                                        0,
                                        dev->cfg.ctrl_timeout_ms);
    (void)dev->transport->ops->ctrl_out(dev->transport,
                                        FPC_CMD_FINGERPRINT_OFF,
                                        0,
                                        0,
                                        NULL,
                                        0,
                                        dev->cfg.ctrl_timeout_ms);
}

static void notify_finger(FpcDevice *dev, bool present)
{
    if (dev->finger_cb && dev->finger_reported != present) {
        dev->finger_reported = present;
        dev->finger_cb(present, dev->finger_ctx);
    } else {
        dev->finger_reported = present;
    }
}

static bool on_l3_frame(const FpcFrame *frame, void *user_data)
{
    FpcDevice *dev = user_data;
    if (dev->cfg.debug) {
        fprintf(stderr, "[fpc-drv] L3 %s (code=0x%02x len=%u val=0x%x)\n",
                fpc_event_name(frame->code), frame->code, frame->total_len, frame->value);
    }

    switch (frame->code) {
    case FPC_EVT_FINGER_DOWN:
        dev->finger_down = true;
        notify_finger(dev, true);
        return true;

    case FPC_EVT_FINGER_UP:
        notify_finger(dev, false);
        return true;

    case FPC_EVT_ARM_RESULT:
        if (frame->value == FPC_ARM_RESULT_WARN_CODE && dev->cfg.debug) {
            fprintf(stderr, "[fpc-drv] warning: L3 EVT_ARM_RESULT value=0x%x\n", frame->value);
        }
        return true;

    case FPC_EVT_IMAGE:
        if (dev->target_img) {
            FpcStatus st = fpc_frame_extract_image(frame, dev->target_img);
            if (st != FPC_OK) {
                dev->cb_status = st;
                return false;
            }
            dev->got_image = true;
            notify_finger(dev, false);
        }
        return true;

    case FPC_EVT_DEAD_PIXEL_REPORT:
    case FPC_EVT_USB_LOGS:
    default:
        return true;
    }
}

static bool on_l2_frame(const FpcFrame *frame, void *user_data)
{
    FpcDevice *dev = user_data;
    if (dev->cfg.debug) {
        fprintf(stderr, "[fpc-drv] L2 %s (code=0x%02x len=%u val=0x%x phase=%d)\n",
                fpc_event_name(frame->code), frame->code, frame->total_len,
                frame->value, (int)dev->phase);
    }

    switch (dev->phase) {
    case PHASE_WAIT_INIT:
        if (frame->code == FPC_EVT_INIT_RESULT) {
            dev->got_init_result = true;
        }
        return true;

    case PHASE_HANDSHAKE:
        if (frame->code == FPC_EVT_TLS && frame->payload_len > 0) {
            if (frame->payload_len > sizeof(dev->tls_rx_pending) - dev->tls_rx_pending_len) {
                dev->cb_status = FPC_ERR_PROTO;
                return false;
            }
            memcpy(dev->tls_rx_pending + dev->tls_rx_pending_len,
                   frame->payload,
                   frame->payload_len);
            dev->tls_rx_pending_len += frame->payload_len;
        }
        return true;

    case PHASE_WAIT_FINGER:
    case PHASE_WAIT_IMAGE:
        if (frame->code == FPC_EVT_TLS && frame->payload_len > 0) {
            if (frame->payload_len > sizeof(dev->tls_rx_pending) - dev->tls_rx_pending_len) {
                dev->cb_status = FPC_ERR_PROTO;
                return false;
            }
            memcpy(dev->tls_rx_pending + dev->tls_rx_pending_len,
                   frame->payload,
                   frame->payload_len);
            dev->tls_rx_pending_len += frame->payload_len;
            return true;
        }
        if (frame->code == FPC_EVT_FINGER_DOWN) {
            dev->finger_down = true;
            notify_finger(dev, true);
            return true;
        }
        if (frame->code == FPC_EVT_FINGER_UP) {
            notify_finger(dev, false);
            return true;
        }
        if (frame->code == FPC_EVT_ARM_RESULT &&
            frame->value == FPC_ARM_RESULT_WARN_CODE &&
            dev->cfg.debug) {
            fprintf(stderr, "[fpc-drv] warning: L2 EVT_ARM_RESULT value=0x%x\n", frame->value);
        }
        return true;

    default:
        return true;
    }
}

static FpcStatus drain_pending_tls_rx(FpcDevice *dev)
{
    if (dev->tls_rx_pending_len == 0) {
        return FPC_OK;
    }
    FpcStatus st = fpc_tls_session_feed_rx(dev->tls,
                                           dev->tls_rx_pending,
                                           dev->tls_rx_pending_len);
    dev->tls_rx_pending_len = 0;
    return st;
}

static FpcStatus drain_tls_app_data(FpcDevice *dev)
{
    FpcStatus st = drain_pending_tls_rx(dev);
    if (st != FPC_OK) {
        return st;
    }

    uint8_t plain[8192];
    size_t got = 0;
    st = fpc_tls_session_read(dev->tls, plain, sizeof(plain), &got);
    if (got > 0) {
        FpcStatus pst = fpc_parser_feed(&dev->l3_parser, plain, got);
        if (pst != FPC_OK) {
            return dev->cb_status != FPC_OK ? dev->cb_status : pst;
        }
    }
    return st;
}

static FpcStatus run_open_sequence(FpcDevice *dev)
{
    FpcStatus st;

    st = dev->transport->ops->open(dev->transport, &dev->info);
    if (st != FPC_OK) {
        return st;
    }

    /* 1. Indicate S0 power state */
    st = dev->transport->ops->ctrl_out(dev->transport,
                                       FPC_CMD_INDICATE_S_STATE,
                                       FPC_S_STATE_S0,
                                       0,
                                       NULL,
                                       0,
                                       dev->cfg.ctrl_timeout_ms);
    if (st != FPC_OK) {
        return st;
    }

    /* 2. Query device state / firmware version (request 72B capacity) */
    size_t state_len = 0;
    st = dev->transport->ops->ctrl_in(dev->transport,
                                      FPC_CMD_GET_STATE,
                                      0,
                                      0,
                                      dev->info.raw_state,
                                      FPC_GET_STATE_REQ_LEN,
                                      &state_len,
                                      dev->cfg.ctrl_timeout_ms);
    if (st != FPC_OK) {
        return st;
    }
    dev->info.raw_state_len = state_len;
    if (state_len >= 4) {
        memcpy(dev->info.fw_version, dev->info.raw_state, 4);
    }

    /* 3. Start bulk IN reader BEFORE CMD_INIT so early EVT_INIT_RESULT is never missed */
    st = dev->transport->ops->bulk_start(dev->transport);
    if (st != FPC_OK) {
        return st;
    }

    /* 4. Send CMD_INIT with 4-byte op payload */
    dev->phase = PHASE_WAIT_INIT;
    dev->got_init_result = false;
    dev->cb_status = FPC_OK;

    uint8_t init_payload[FPC_OP_PAYLOAD_LEN];
    fpc_build_op_payload(FPC_OP_INIT, init_payload);
    st = dev->transport->ops->ctrl_out(dev->transport,
                                       FPC_CMD_INIT,
                                       0x0001U,
                                       0,
                                       init_payload,
                                       sizeof(init_payload),
                                       dev->cfg.ctrl_timeout_ms);
    bool reopened = false;
    if (st == FPC_ERR_NO_DEVICE || st == FPC_ERR_IO) {
        if (dev->cfg.debug) {
            fprintf(stderr, "[fpc-drv] CMD_INIT triggered disconnect (%s); reopening\n",
                    fpc_status_str(st));
        }
        st = dev->transport->ops->reopen(dev->transport, 3000U, NULL);
        if (st != FPC_OK) {
            return st;
        }
        reopened = true;
        st = dev->transport->ops->bulk_start(dev->transport);
        if (st != FPC_OK) {
            return st;
        }
    } else if (st != FPC_OK) {
        return st;
    }

    /* 5. Wait for EVT_INIT_RESULT (0x02) on bulk IN 0x82 */
    uint64_t deadline = now_ms() + dev->cfg.init_timeout_ms;
    uint8_t rx[256];
    while (!dev->got_init_result) {
        if (now_ms() >= deadline) {
            return FPC_ERR_TIMEOUT;
        }
        size_t got = 0;
        st = dev->transport->ops->bulk_read(dev->transport, rx, sizeof(rx), &got, POLL_SLICE_MS);
        if (got > 0) {
            FpcStatus pst = fpc_parser_feed(&dev->l2_parser, rx, got);
            if (pst != FPC_OK) {
                return dev->cb_status != FPC_OK ? dev->cb_status : pst;
            }
        }
        if (st == FPC_ERR_TIMEOUT) {
            continue;
        }
        if ((st == FPC_ERR_NO_DEVICE || st == FPC_ERR_IO) && !reopened) {
            if (dev->cfg.debug) {
                fprintf(stderr, "[fpc-drv] bulk disconnect during init; reopening\n");
            }
            st = dev->transport->ops->reopen(dev->transport, 3000U, NULL);
            if (st != FPC_OK) {
                return st;
            }
            reopened = true;
            st = dev->transport->ops->bulk_start(dev->transport);
            if (st != FPC_OK) {
                return st;
            }
            continue;
        }
        if (st != FPC_OK) {
            return st;
        }
    }

    /* 6. Fetch and unwrap encrypted/HMAC-protected TLS PSK envelope */
    uint8_t env[FPC_GET_TLS_KEY_REQ_LEN];
    size_t env_len = 0;
    st = dev->transport->ops->ctrl_in(dev->transport,
                                      FPC_CMD_GET_TLS_KEY,
                                      0,
                                      0,
                                      env,
                                      sizeof(env),
                                      &env_len,
                                      dev->cfg.ctrl_timeout_ms);
    if (st != FPC_OK) {
        return st;
    }

    FpcPsk psk;
    memset(&psk, 0, sizeof(psk));
    st = fpc_tls_unwrap_key_envelope(env, env_len, &psk);
    if (st != FPC_OK) {
        fpc_psk_clear(&psk);
        return st;
    }

    st = fpc_tls_session_new(&psk, send_tls_chunk, dev, &dev->tls);
    fpc_psk_clear(&psk);
    if (st != FPC_OK) {
        return st;
    }

    /* 7. Start TLS 1.2 PSK handshake (host = server, sensor = client) */
    dev->phase = PHASE_HANDSHAKE;
    dev->tls_rx_pending_len = 0;
    dev->cb_status = FPC_OK;

    st = dev->transport->ops->ctrl_out(dev->transport,
                                       FPC_CMD_TLS_INIT,
                                       0x0001U,
                                       0,
                                       NULL,
                                       0,
                                       dev->cfg.ctrl_timeout_ms);
    if (st != FPC_OK) {
        return st;
    }

    deadline = now_ms() + dev->cfg.data_timeout_ms;
    bool established = false;
    while (!established) {
        st = drain_pending_tls_rx(dev);
        if (st != FPC_OK) {
            return st;
        }
        st = fpc_tls_session_handshake_step(dev->tls, &established);
        if (st != FPC_OK) {
            return st;
        }
        if (established) {
            break;
        }
        if (now_ms() >= deadline) {
            return FPC_ERR_TIMEOUT;
        }

        size_t got = 0;
        st = dev->transport->ops->bulk_read(dev->transport, rx, sizeof(rx), &got, POLL_SLICE_MS);
        if (got > 0) {
            FpcStatus pst = fpc_parser_feed(&dev->l2_parser, rx, got);
            if (pst != FPC_OK) {
                return dev->cb_status != FPC_OK ? dev->cb_status : pst;
            }
        }
        if (st == FPC_ERR_TIMEOUT) {
            continue;
        }
        if (st != FPC_OK) {
            return st;
        }
    }

    dev->tls_ready = true;
    dev->phase = PHASE_IDLE;
    snprintf(dev->info.tls_version, sizeof(dev->info.tls_version),
             "%s", fpc_tls_session_version(dev->tls));
    snprintf(dev->info.tls_cipher, sizeof(dev->info.tls_cipher),
             "%s", fpc_tls_session_cipher(dev->tls));

    if (dev->cfg.debug) {
        fprintf(stderr, "[fpc-drv] TLS ready: %s / %s\n",
                dev->info.tls_version, dev->info.tls_cipher);
    }

    return FPC_OK;
}

FpcStatus fpc_open_with_transport(const FpcConfig *cfg,
                                  FpcTransport *transport,
                                  FpcDevice **out_dev)
{
    if (!transport || !out_dev) {
        if (transport && transport->ops && transport->ops->destroy) {
            transport->ops->destroy(transport);
        }
        return FPC_ERR_INVALID_ARG;
    }
    *out_dev = NULL;

    FpcDevice *dev = calloc(1, sizeof(*dev));
    if (!dev) {
        transport->ops->destroy(transport);
        return FPC_ERR_NOMEM;
    }

    dev->transport = transport;
    if (cfg) {
        dev->cfg = *cfg;
    }
    if (dev->cfg.init_timeout_ms == 0) {
        dev->cfg.init_timeout_ms = DEFAULT_INIT_TIMEOUT_MS;
    }
    if (dev->cfg.data_timeout_ms == 0) {
        dev->cfg.data_timeout_ms = DEFAULT_DATA_TIMEOUT_MS;
    }
    if (dev->cfg.ctrl_timeout_ms == 0) {
        dev->cfg.ctrl_timeout_ms = DEFAULT_CTRL_TIMEOUT_MS;
    }

    FpcStatus st = fpc_parser_init(&dev->l2_parser, FPC_STREAM_L2_EVENT, on_l2_frame, dev);
    if (st != FPC_OK) {
        fpc_close(dev);
        return st;
    }
    st = fpc_parser_init(&dev->l3_parser, FPC_STREAM_L3_APP, on_l3_frame, dev);
    if (st != FPC_OK) {
        fpc_close(dev);
        return st;
    }

    st = run_open_sequence(dev);
    if (st != FPC_OK) {
        fpc_close(dev);
        return st;
    }

    *out_dev = dev;
    return FPC_OK;
}

FpcStatus fpc_open(const FpcConfig *cfg, FpcDevice **out_dev)
{
    if (!out_dev) {
        return FPC_ERR_INVALID_ARG;
    }
    uint16_t vid = cfg ? cfg->vid : 0;
    uint16_t pid = cfg ? cfg->pid : 0;
    bool debug = cfg ? cfg->debug : false;

    FpcTransport *t = fpc_usb_transport_new(vid, pid, debug);
    if (!t) {
        return FPC_ERR_NOMEM;
    }
    return fpc_open_with_transport(cfg, t, out_dev);
}

const FpcDeviceInfo *fpc_get_info(const FpcDevice *dev)
{
    return dev ? &dev->info : NULL;
}

FpcStatus fpc_capture(FpcDevice *dev,
                      bool enroll_mode,
                      uint32_t timeout_ms,
                      const volatile int *cancel_flag,
                      FpcFingerCallback finger_cb,
                      void *finger_ctx,
                      FpcImage *out_img)
{
    if (!dev || !out_img) {
        return FPC_ERR_INVALID_ARG;
    }
    if (!dev->tls_ready || !dev->tls) {
        return FPC_ERR_TLS;
    }

    memset(out_img, 0, sizeof(*out_img));
    dev->target_img = out_img;
    dev->finger_cb = finger_cb;
    dev->finger_ctx = finger_ctx;
    dev->finger_down = false;
    dev->finger_reported = false;
    dev->got_image = false;
    dev->cb_status = FPC_OK;
    dev->tls_rx_pending_len = 0;
    fpc_parser_reset(&dev->l3_parser);

    /* Ensure clean disarmed state before arming */
    send_cleanup_sequence(dev);

    FpcStatus st = dev->transport->ops->bulk_start(dev->transport);
    if (st != FPC_OK) {
        goto done;
    }

    dev->phase = PHASE_WAIT_FINGER;
    uint8_t arm_payload[FPC_OP_PAYLOAD_LEN];
    fpc_build_op_payload(FPC_OP_ARM_START, arm_payload);
    st = dev->transport->ops->ctrl_out(dev->transport,
                                       FPC_CMD_ARM,
                                       enroll_mode ? FPC_ARM_MODE_ENROLL : FPC_ARM_MODE_VERIFY,
                                       0,
                                       arm_payload,
                                       sizeof(arm_payload),
                                       dev->cfg.ctrl_timeout_ms);
    if (st != FPC_OK) {
        goto done;
    }

    uint64_t wait_deadline = (timeout_ms > 0) ? (now_ms() + timeout_ms) : 0;
    uint8_t rx[256];

    while (!dev->finger_down && !dev->got_image) {
        if (cancel_flag && *cancel_flag) {
            st = FPC_ERR_CANCELLED;
            goto done;
        }
        if (wait_deadline > 0 && now_ms() >= wait_deadline) {
            st = FPC_ERR_TIMEOUT;
            goto done;
        }

        size_t got = 0;
        st = dev->transport->ops->bulk_read(dev->transport, rx, sizeof(rx), &got, POLL_SLICE_MS);
        if (got > 0) {
            FpcStatus pst = fpc_parser_feed(&dev->l2_parser, rx, got);
            if (pst != FPC_OK) {
                st = dev->cb_status != FPC_OK ? dev->cb_status : pst;
                goto done;
            }
            FpcStatus tst = drain_tls_app_data(dev);
            if (tst != FPC_OK) {
                st = tst;
                goto done;
            }
        }
        if (st == FPC_ERR_TIMEOUT) {
            continue;
        }
        if (st != FPC_OK) {
            goto done;
        }
    }

    /* Request image capture if sensor hasn't already sent it */
    if (!dev->got_image) {
        dev->phase = PHASE_WAIT_IMAGE;
        st = dev->transport->ops->ctrl_out(dev->transport,
                                           FPC_CMD_GET_IMG,
                                           0,
                                           0,
                                           NULL,
                                           0,
                                           dev->cfg.ctrl_timeout_ms);
        if (st != FPC_OK) {
            goto done;
        }
    }

    uint64_t img_deadline = now_ms() + dev->cfg.data_timeout_ms;
    while (!dev->got_image) {
        if (cancel_flag && *cancel_flag) {
            st = FPC_ERR_CANCELLED;
            goto done;
        }
        st = drain_tls_app_data(dev);
        if (st != FPC_OK) {
            goto done;
        }
        if (dev->got_image) {
            break;
        }
        if (now_ms() >= img_deadline) {
            st = FPC_ERR_TIMEOUT;
            goto done;
        }

        size_t got = 0;
        st = dev->transport->ops->bulk_read(dev->transport, rx, sizeof(rx), &got, POLL_SLICE_MS);
        if (got > 0) {
            FpcStatus pst = fpc_parser_feed(&dev->l2_parser, rx, got);
            if (pst != FPC_OK) {
                st = dev->cb_status != FPC_OK ? dev->cb_status : pst;
                goto done;
            }
        }
        if (st == FPC_ERR_TIMEOUT) {
            continue;
        }
        if (st != FPC_OK) {
            goto done;
        }
    }

    /* Optionally read 28-byte KPI diagnostics */
    if (dev->cfg.fetch_kpi) {
        size_t kpi_len = 0;
        FpcStatus kst = dev->transport->ops->ctrl_in(dev->transport,
                                                     FPC_CMD_GET_KPI,
                                                     0,
                                                     0,
                                                     out_img->kpi,
                                                     FPC_GET_KPI_REQ_LEN,
                                                     &kpi_len,
                                                     dev->cfg.ctrl_timeout_ms);
        if (kst == FPC_OK) {
            out_img->kpi_len = kpi_len;
        }
    }

    st = FPC_OK;

done:
    send_cleanup_sequence(dev);
    dev->phase = PHASE_IDLE;
    dev->target_img = NULL;
    dev->finger_cb = NULL;
    dev->finger_ctx = NULL;
    return st;
}

FpcStatus fpc_end_enroll(FpcDevice *dev)
{
    if (!dev || !dev->transport) {
        return FPC_ERR_INVALID_ARG;
    }
    return dev->transport->ops->ctrl_out(dev->transport,
                                         FPC_CMD_END_ENROL,
                                         0,
                                         0,
                                         NULL,
                                         0,
                                         dev->cfg.ctrl_timeout_ms);
}

void fpc_close(FpcDevice *dev)
{
    if (!dev) {
        return;
    }
    if (dev->tls_ready && dev->transport) {
        send_cleanup_sequence(dev);
    }
    if (dev->tls) {
        fpc_tls_session_free(dev->tls);
        dev->tls = NULL;
    }
    dev->tls_ready = false;
    fpc_parser_free(&dev->l2_parser);
    fpc_parser_free(&dev->l3_parser);
    if (dev->transport && dev->transport->ops && dev->transport->ops->destroy) {
        dev->transport->ops->destroy(dev->transport);
        dev->transport = NULL;
    }
    free(dev);
}
