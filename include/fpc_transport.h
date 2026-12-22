#ifndef FPC_TRANSPORT_H
#define FPC_TRANSPORT_H

#include "fpc_proto.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct FpcTransport FpcTransport;

typedef struct {
    FpcStatus (*open)(FpcTransport *t, FpcDeviceInfo *info);
    FpcStatus (*reopen)(FpcTransport *t, uint32_t timeout_ms, FpcDeviceInfo *info);
    void (*close)(FpcTransport *t);

    /* Host -> Device vendor control transfer on EP0 (bmRequestType = 0x40) */
    FpcStatus (*ctrl_out)(FpcTransport *t,
                          uint8_t request,
                          uint16_t value,
                          uint16_t index,
                          const uint8_t *data,
                          uint16_t len,
                          uint32_t timeout_ms);

    /* Device -> Host vendor control transfer on EP0 (bmRequestType = 0xC0) */
    FpcStatus (*ctrl_in)(FpcTransport *t,
                         uint8_t request,
                         uint16_t value,
                         uint16_t index,
                         uint8_t *buf,
                         uint16_t req_len,
                         size_t *actual_len,
                         uint32_t timeout_ms);

    /* Ensure background/continuous bulk IN reader on EP 0x82 is armed */
    FpcStatus (*bulk_start)(FpcTransport *t);

    /*
     * Read available bulk IN bytes from EP 0x82.
     * On timeout, *actual_len may still be > 0 if partial data arrived before
     * expiry; callers MUST feed *actual_len bytes before inspecting status.
     */
    FpcStatus (*bulk_read)(FpcTransport *t,
                           uint8_t *buf,
                           size_t cap,
                           size_t *actual_len,
                           uint32_t timeout_ms);

    void (*bulk_stop)(FpcTransport *t);
    void (*destroy)(FpcTransport *t);
} FpcTransportOps;

struct FpcTransport {
    const FpcTransportOps *ops;
    void *impl;
};

#ifdef __cplusplus
}
#endif

#endif /* FPC_TRANSPORT_H */
