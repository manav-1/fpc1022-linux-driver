#ifndef FPC_DRIVER_H
#define FPC_DRIVER_H

#include "fpc_proto.h"
#include "fpc_transport.h"

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct FpcDevice FpcDevice;

/* Optional event callback for UI feedback (e.g., "place finger" / "lift finger") */
typedef void (*FpcFingerCallback)(bool finger_present, void *user_data);

typedef struct {
    bool debug;
    uint32_t init_timeout_ms;    /* 0 -> default 15000 ms */
    uint32_t data_timeout_ms;    /* 0 -> default 15000 ms */
    uint32_t ctrl_timeout_ms;    /* 0 -> default 2000 ms  */
    uint16_t vid;                /* 0 -> default 0x10A5   */
    uint16_t pid;                /* 0 -> match 0x9200 or 0x9201 */
    bool fetch_kpi;              /* issue CMD_GET_KPI (0x0C) after image */
} FpcConfig;

/* Open device via libusb backend. */
FpcStatus fpc_open(const FpcConfig *cfg, FpcDevice **out_dev);

/*
 * Open device using a caller-supplied transport.
 * Always takes ownership of transport (destroys it on error and in fpc_close).
 */
FpcStatus fpc_open_with_transport(const FpcConfig *cfg,
                                  FpcTransport *transport,
                                  FpcDevice **out_dev);

const FpcDeviceInfo *fpc_get_info(const FpcDevice *dev);

/*
 * Arm the sensor, wait for finger press (polling cancel_flag if non-NULL),
 * send CMD_GET_IMG, decrypt the TLS application image, and optionally fetch KPI.
 *
 * enroll_mode=true uses CMD_ARM wValue=0x0002; false uses wValue=0x0001.
 * timeout_ms=0 waits indefinitely (until cancel_flag becomes non-zero).
 */
FpcStatus fpc_capture(FpcDevice *dev,
                      bool enroll_mode,
                      uint32_t timeout_ms,
                      const volatile int *cancel_flag,
                      FpcFingerCallback finger_cb,
                      void *finger_ctx,
                      FpcImage *out_img);

/* Notify firmware that enrollment finished (CMD_END_ENROL, 0x13). */
FpcStatus fpc_end_enroll(FpcDevice *dev);

/*
 * Run cleanup sequence (ARM_STOP, ABORT, FINGERPRINT_OFF), cleanse PSK,
 * free TLS session, and release USB interface.
 */
void fpc_close(FpcDevice *dev);

#ifdef __cplusplus
}
#endif

#endif /* FPC_DRIVER_H */
