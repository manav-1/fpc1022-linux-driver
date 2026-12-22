#include "fpc_usb.h"

#include <libusb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define USB_RING_CAP 65536U

typedef struct {
    uint16_t match_vid;
    uint16_t match_pid;
    bool debug;

    libusb_context *ctx;
    libusb_device_handle *handle;
    bool claimed;
    bool detached_kernel;

    /* Continuous async bulk IN reader on EP 0x82 (64B packets) */
    struct libusb_transfer *bulk_xfer;
    uint8_t bulk_pkt[FPC_USB_BULK_PKT_SIZE];
    bool reader_active;
    bool inflight;
    bool paused_for_space;
    FpcStatus reader_err;

    uint8_t ring[USB_RING_CAP];
    size_t ring_head;
    size_t ring_tail;
    size_t ring_len;
} FpcUsbImpl;

static uint64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static void sleep_ms(uint32_t ms)
{
    struct timespec ts;
    ts.tv_sec = ms / 1000U;
    ts.tv_nsec = (long)(ms % 1000U) * 1000000L;
    nanosleep(&ts, NULL);
}

static FpcStatus map_libusb_err(int err)
{
    switch (err) {
    case LIBUSB_SUCCESS:
        return FPC_OK;
    case LIBUSB_ERROR_ACCESS:
        return FPC_ERR_PERMISSION;
    case LIBUSB_ERROR_NO_DEVICE:
    case LIBUSB_ERROR_NOT_FOUND:
        return FPC_ERR_NO_DEVICE;
    case LIBUSB_ERROR_BUSY:
        return FPC_ERR_BUSY;
    case LIBUSB_ERROR_TIMEOUT:
        return FPC_ERR_TIMEOUT;
    case LIBUSB_ERROR_INVALID_PARAM:
        return FPC_ERR_INVALID_ARG;
    case LIBUSB_ERROR_NO_MEM:
        return FPC_ERR_NOMEM;
    case LIBUSB_ERROR_INTERRUPTED:
        return FPC_ERR_CANCELLED;
    default:
        return FPC_ERR_IO;
    }
}

static size_t ring_free(const FpcUsbImpl *u)
{
    return USB_RING_CAP - u->ring_len;
}

static void ring_push(FpcUsbImpl *u, const uint8_t *data, size_t len)
{
    if (len > ring_free(u)) {
        len = ring_free(u);
    }
    for (size_t i = 0; i < len; i++) {
        u->ring[u->ring_head] = data[i];
        u->ring_head = (u->ring_head + 1U) % USB_RING_CAP;
    }
    u->ring_len += len;
}

static size_t ring_pop(FpcUsbImpl *u, uint8_t *out, size_t cap)
{
    size_t n = u->ring_len < cap ? u->ring_len : cap;
    for (size_t i = 0; i < n; i++) {
        out[i] = u->ring[u->ring_tail];
        u->ring_tail = (u->ring_tail + 1U) % USB_RING_CAP;
    }
    u->ring_len -= n;
    return n;
}

static void ring_clear(FpcUsbImpl *u)
{
    u->ring_head = 0;
    u->ring_tail = 0;
    u->ring_len = 0;
}

static void LIBUSB_CALL on_bulk_complete(struct libusb_transfer *xfer)
{
    FpcUsbImpl *u = xfer->user_data;
    u->inflight = false;

    /* Preserve any bytes delivered before timeout/cancellation */
    if (xfer->actual_length > 0) {
        if (u->debug) {
            fprintf(stderr, "[fpc-usb] bulk IN: %d bytes (status=%d)\n",
                    xfer->actual_length, (int)xfer->status);
        }
        ring_push(u, xfer->buffer, (size_t)xfer->actual_length);
    }

    if (!u->reader_active) {
        return;
    }

    if (xfer->status == LIBUSB_TRANSFER_COMPLETED ||
        xfer->status == LIBUSB_TRANSFER_TIMED_OUT) {
        if (ring_free(u) < FPC_USB_BULK_PKT_SIZE) {
            u->paused_for_space = true;
            return;
        }
        int rc = libusb_submit_transfer(xfer);
        if (rc == LIBUSB_SUCCESS) {
            u->inflight = true;
        } else {
            u->reader_err = map_libusb_err(rc);
            u->reader_active = false;
        }
        return;
    }

    if (xfer->status == LIBUSB_TRANSFER_CANCELLED) {
        return;
    }

    if (xfer->status == LIBUSB_TRANSFER_NO_DEVICE) {
        u->reader_err = FPC_ERR_NO_DEVICE;
    } else {
        u->reader_err = FPC_ERR_IO;
    }
    u->reader_active = false;
    if (u->debug) {
        fprintf(stderr, "[fpc-usb] bulk reader stopped (status=%d)\n", (int)xfer->status);
    }
}

static FpcStatus submit_bulk_if_needed(FpcUsbImpl *u)
{
    if (!u->reader_active || u->inflight || !u->handle) {
        return FPC_OK;
    }
    if (ring_free(u) < FPC_USB_BULK_PKT_SIZE) {
        u->paused_for_space = true;
        return FPC_OK;
    }
    if (!u->bulk_xfer) {
        u->bulk_xfer = libusb_alloc_transfer(0);
        if (!u->bulk_xfer) {
            return FPC_ERR_NOMEM;
        }
    }
    libusb_fill_bulk_transfer(u->bulk_xfer,
                              u->handle,
                              FPC_USB_EP_IN,
                              u->bulk_pkt,
                              (int)sizeof(u->bulk_pkt),
                              on_bulk_complete,
                              u,
                              250);
    int rc = libusb_submit_transfer(u->bulk_xfer);
    if (rc != LIBUSB_SUCCESS) {
        u->reader_err = map_libusb_err(rc);
        u->reader_active = false;
        return u->reader_err;
    }
    u->inflight = true;
    u->paused_for_space = false;
    return FPC_OK;
}

static void usb_bulk_stop(FpcTransport *t)
{
    FpcUsbImpl *u = t->impl;
    u->reader_active = false;
    u->paused_for_space = false;

    if (u->inflight && u->bulk_xfer) {
        (void)libusb_cancel_transfer(u->bulk_xfer);
        uint64_t deadline = now_ms() + 1000ULL;
        while (u->inflight && now_ms() < deadline) {
            struct timeval tv = { .tv_sec = 0, .tv_usec = 50000 };
            (void)libusb_handle_events_timeout_completed(u->ctx, &tv, NULL);
        }
    }
    if (!u->inflight && u->bulk_xfer) {
        libusb_free_transfer(u->bulk_xfer);
        u->bulk_xfer = NULL;
    }
    ring_clear(u);
    u->reader_err = FPC_OK;
}

static bool pid_matches(const FpcUsbImpl *u, uint16_t vid, uint16_t pid)
{
    uint16_t want_vid = u->match_vid ? u->match_vid : FPC_USB_VID;
    if (vid != want_vid) {
        return false;
    }
    if (u->match_pid != 0) {
        return pid == u->match_pid;
    }
    return pid == FPC_USB_PID_9200 || pid == FPC_USB_PID_9201;
}

static void read_usb_string(libusb_device_handle *h, uint8_t idx, char *out, size_t cap)
{
    out[0] = '\0';
    if (idx == 0 || cap == 0) {
        return;
    }
    unsigned char tmp[128];
    int n = libusb_get_string_descriptor_ascii(h, idx, tmp, (int)sizeof(tmp) - 1);
    if (n > 0) {
        size_t copy = (size_t)n < cap - 1 ? (size_t)n : cap - 1;
        memcpy(out, tmp, copy);
        out[copy] = '\0';
    }
}

static void close_handle_only(FpcUsbImpl *u)
{
    usb_bulk_stop(&(FpcTransport){ .impl = u });
    if (u->handle) {
        if (u->claimed) {
            (void)libusb_release_interface(u->handle, FPC_USB_INTERFACE);
            u->claimed = false;
        }
        if (u->detached_kernel) {
            (void)libusb_attach_kernel_driver(u->handle, FPC_USB_INTERFACE);
            u->detached_kernel = false;
        }
        libusb_close(u->handle);
        u->handle = NULL;
    }
}

static FpcStatus usb_open_once(FpcUsbImpl *u, FpcDeviceInfo *info)
{
    if (!u->ctx) {
        int rc = libusb_init(&u->ctx);
        if (rc != LIBUSB_SUCCESS) {
            return map_libusb_err(rc);
        }
    }

    libusb_device **list = NULL;
    ssize_t cnt = libusb_get_device_list(u->ctx, &list);
    if (cnt < 0) {
        return map_libusb_err((int)cnt);
    }

    libusb_device *found = NULL;
    struct libusb_device_descriptor desc;
    memset(&desc, 0, sizeof(desc));

    for (ssize_t i = 0; i < cnt; i++) {
        struct libusb_device_descriptor d;
        if (libusb_get_device_descriptor(list[i], &d) == LIBUSB_SUCCESS) {
            if (pid_matches(u, d.idVendor, d.idProduct)) {
                found = list[i];
                desc = d;
                break;
            }
        }
    }

    if (!found) {
        libusb_free_device_list(list, 1);
        return FPC_ERR_NO_DEVICE;
    }

    libusb_device_handle *h = NULL;
    int rc = libusb_open(found, &h);
    uint8_t bus = libusb_get_bus_number(found);
    uint8_t addr = libusb_get_device_address(found);
    libusb_free_device_list(list, 1);

    if (rc != LIBUSB_SUCCESS) {
        return map_libusb_err(rc);
    }

    u->handle = h;
    u->claimed = false;
    u->detached_kernel = false;

    int kd = libusb_kernel_driver_active(h, FPC_USB_INTERFACE);
    if (kd == 1) {
        rc = libusb_detach_kernel_driver(h, FPC_USB_INTERFACE);
        if (rc == LIBUSB_SUCCESS) {
            u->detached_kernel = true;
        }
    }

    rc = libusb_claim_interface(h, FPC_USB_INTERFACE);
    if (rc != LIBUSB_SUCCESS) {
        close_handle_only(u);
        return map_libusb_err(rc);
    }
    u->claimed = true;

    if (info) {
        memset(info, 0, sizeof(*info));
        info->vid = desc.idVendor;
        info->pid = desc.idProduct;
        info->bcd_device = desc.bcdDevice;
        info->bus = bus;
        info->address = addr;
        read_usb_string(h, desc.iManufacturer, info->manufacturer, sizeof(info->manufacturer));
        read_usb_string(h, desc.iProduct, info->product, sizeof(info->product));
        read_usb_string(h, desc.iSerialNumber, info->serial, sizeof(info->serial));
    }

    if (u->debug) {
        fprintf(stderr, "[fpc-usb] opened %04x:%04x (bcd=%04x) bus=%u addr=%u\n",
                desc.idVendor, desc.idProduct, desc.bcdDevice, bus, addr);
    }

    return FPC_OK;
}

static FpcStatus usb_open(FpcTransport *t, FpcDeviceInfo *info)
{
    return usb_open_once(t->impl, info);
}

static FpcStatus usb_reopen(FpcTransport *t, uint32_t timeout_ms, FpcDeviceInfo *info)
{
    FpcUsbImpl *u = t->impl;
    close_handle_only(u);

    uint64_t deadline = now_ms() + timeout_ms;
    FpcStatus last = FPC_ERR_NO_DEVICE;
    do {
        sleep_ms(100);
        last = usb_open_once(u, info);
        if (last == FPC_OK) {
            return FPC_OK;
        }
        if (last == FPC_ERR_PERMISSION) {
            return last;
        }
    } while (now_ms() < deadline);

    return last;
}

static void usb_close(FpcTransport *t)
{
    FpcUsbImpl *u = t->impl;
    close_handle_only(u);
    if (u->ctx) {
        libusb_exit(u->ctx);
        u->ctx = NULL;
    }
}

static FpcStatus usb_ctrl_out(FpcTransport *t,
                              uint8_t request,
                              uint16_t value,
                              uint16_t index,
                              const uint8_t *data,
                              uint16_t len,
                              uint32_t timeout_ms)
{
    FpcUsbImpl *u = t->impl;
    if (!u->handle) {
        return FPC_ERR_NO_DEVICE;
    }

    if (u->debug) {
        fprintf(stderr, "[fpc-usb] ctrl OUT req=0x%02x val=0x%04x idx=0x%04x len=%u\n",
                request, value, index, len);
    }

    unsigned char *ptr = len > 0 ? (unsigned char *)data : NULL;
    int rc = libusb_control_transfer(u->handle,
                                     FPC_CTRL_REQ_OUT,
                                     request,
                                     value,
                                     index,
                                     ptr,
                                     len,
                                     timeout_ms);
    if (rc < 0) {
        if (u->debug) {
            fprintf(stderr, "[fpc-usb] ctrl OUT req=0x%02x err=%s\n",
                    request, libusb_strerror(rc));
        }
        return map_libusb_err(rc);
    }
    if ((uint16_t)rc != len) {
        return FPC_ERR_IO;
    }
    return FPC_OK;
}

static FpcStatus usb_ctrl_in(FpcTransport *t,
                             uint8_t request,
                             uint16_t value,
                             uint16_t index,
                             uint8_t *buf,
                             uint16_t req_len,
                             size_t *actual_len,
                             uint32_t timeout_ms)
{
    FpcUsbImpl *u = t->impl;
    if (!u->handle) {
        return FPC_ERR_NO_DEVICE;
    }
    if (actual_len) {
        *actual_len = 0;
    }

    int rc = libusb_control_transfer(u->handle,
                                     FPC_CTRL_REQ_IN,
                                     request,
                                     value,
                                     index,
                                     buf,
                                     req_len,
                                     timeout_ms);
    if (rc < 0) {
        if (u->debug) {
            fprintf(stderr, "[fpc-usb] ctrl IN req=0x%02x err=%s\n",
                    request, libusb_strerror(rc));
        }
        return map_libusb_err(rc);
    }
    if (u->debug) {
        fprintf(stderr, "[fpc-usb] ctrl IN req=0x%02x got=%d/%u bytes\n",
                request, rc, req_len);
    }
    if (actual_len) {
        *actual_len = (size_t)rc;
    }
    return FPC_OK;
}

static FpcStatus usb_bulk_start(FpcTransport *t)
{
    FpcUsbImpl *u = t->impl;
    if (!u->handle) {
        return FPC_ERR_NO_DEVICE;
    }
    if (u->reader_active) {
        return submit_bulk_if_needed(u);
    }
    u->reader_active = true;
    u->reader_err = FPC_OK;
    return submit_bulk_if_needed(u);
}

static FpcStatus usb_bulk_read(FpcTransport *t,
                               uint8_t *buf,
                               size_t cap,
                               size_t *actual_len,
                               uint32_t timeout_ms)
{
    FpcUsbImpl *u = t->impl;
    if (!buf || cap == 0 || !actual_len) {
        return FPC_ERR_INVALID_ARG;
    }
    *actual_len = 0;

    if (u->ring_len > 0) {
        *actual_len = ring_pop(u, buf, cap);
        if (u->paused_for_space) {
            (void)submit_bulk_if_needed(u);
        }
        return FPC_OK;
    }

    if (u->reader_err != FPC_OK) {
        FpcStatus e = u->reader_err;
        u->reader_err = FPC_OK;
        return e;
    }

    if (!u->reader_active) {
        FpcStatus st = usb_bulk_start(t);
        if (st != FPC_OK) {
            return st;
        }
    }

    uint64_t deadline = now_ms() + timeout_ms;
    for (;;) {
        uint64_t cur = now_ms();
        if (cur >= deadline) {
            if (u->ring_len > 0) {
                *actual_len = ring_pop(u, buf, cap);
                if (u->paused_for_space) {
                    (void)submit_bulk_if_needed(u);
                }
                return FPC_OK;
            }
            return FPC_ERR_TIMEOUT;
        }
        uint64_t rem = deadline - cur;
        if (rem > 100ULL) {
            rem = 100ULL;
        }
        struct timeval tv = {
            .tv_sec = (time_t)(rem / 1000ULL),
            .tv_usec = (suseconds_t)((rem % 1000ULL) * 1000ULL)
        };
        int rc = libusb_handle_events_timeout_completed(u->ctx, &tv, NULL);
        if (rc != LIBUSB_SUCCESS && rc != LIBUSB_ERROR_INTERRUPTED) {
            return map_libusb_err(rc);
        }

        if (u->ring_len > 0) {
            *actual_len = ring_pop(u, buf, cap);
            if (u->paused_for_space) {
                (void)submit_bulk_if_needed(u);
            }
            return FPC_OK;
        }
        if (u->reader_err != FPC_OK) {
            FpcStatus e = u->reader_err;
            u->reader_err = FPC_OK;
            return e;
        }
    }
}

static void usb_destroy(FpcTransport *t)
{
    if (!t) {
        return;
    }
    if (t->impl) {
        usb_close(t);
        free(t->impl);
    }
    free(t);
}

static const FpcTransportOps USB_OPS = {
    .open = usb_open,
    .reopen = usb_reopen,
    .close = usb_close,
    .ctrl_out = usb_ctrl_out,
    .ctrl_in = usb_ctrl_in,
    .bulk_start = usb_bulk_start,
    .bulk_read = usb_bulk_read,
    .bulk_stop = usb_bulk_stop,
    .destroy = usb_destroy,
};

FpcTransport *fpc_usb_transport_new(uint16_t vid, uint16_t pid, bool debug)
{
    FpcTransport *t = calloc(1, sizeof(*t));
    FpcUsbImpl *u = calloc(1, sizeof(*u));
    if (!t || !u) {
        free(t);
        free(u);
        return NULL;
    }
    u->match_vid = vid;
    u->match_pid = pid;
    u->debug = debug;
    t->ops = &USB_OPS;
    t->impl = u;
    return t;
}

uint16_t fpc_usb_find_pid(uint16_t vid, uint16_t pid)
{
    libusb_context *ctx = NULL;
    if (libusb_init(&ctx) != LIBUSB_SUCCESS) {
        return 0;
    }

    libusb_device **list = NULL;
    ssize_t cnt = libusb_get_device_list(ctx, &list);
    uint16_t found_pid = 0;
    uint16_t want_vid = vid ? vid : FPC_USB_VID;

    if (cnt >= 0) {
        for (ssize_t i = 0; i < cnt; i++) {
            struct libusb_device_descriptor d;
            if (libusb_get_device_descriptor(list[i], &d) == LIBUSB_SUCCESS &&
                d.idVendor == want_vid &&
                (pid != 0 ? (d.idProduct == pid)
                          : (d.idProduct == FPC_USB_PID_9200 ||
                             d.idProduct == FPC_USB_PID_9201))) {
                found_pid = d.idProduct;
                break;
            }
        }
        libusb_free_device_list(list, 1);
    }

    libusb_exit(ctx);
    return found_pid;
}

bool fpc_usb_device_present(uint16_t vid, uint16_t pid)
{
    return fpc_usb_find_pid(vid, pid) != 0;
}
