#ifndef FPC_FPRINTD_H
#define FPC_FPRINTD_H

#include "fpc_driver.h"
#include "fpc_match.h"

#include <gio/gio.h>
#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define FPC_FPRINTD_BUS_NAME     "net.reactivated.Fprint"
#define FPC_FPRINTD_MANAGER_PATH "/net/reactivated/Fprint/Manager"
#define FPC_FPRINTD_DEVICE_PATH  "/net/reactivated/Fprint/Device/0"
#define FPC_FPRINTD_DEFAULT_DIR  "/var/lib/fpc-fprintd"
#define FPC_FPRINTD_ENROLL_STAGES 5U

typedef void (*FpcAuthCallback)(bool allowed, void *user_data);

/*
 * Injectable hooks so the full D-Bus daemon can be unit-tested against a mock
 * sensor over an isolated GTestDBus without root or bypassing production auth.
 */
typedef struct {
    FpcTransport *(*create_transport)(bool debug, void *ctx);
    bool (*device_present)(void *ctx);
    void (*check_auth)(GDBusConnection *conn,
                       const char *sender,
                       const char *action_id,
                       FpcAuthCallback cb,
                       void *cb_data,
                       void *ctx);
    void *ctx;
} FpcFprintdHooks;

typedef struct {
    const char *store_dir;      /* NULL -> FPC_FPRINTD_DEFAULT_DIR */
    uint32_t threshold;         /* 0 -> FPC_MATCH_DEFAULT_THRESH */
    uint32_t finger_timeout_ms; /* 0 -> 0 (wait until cancelled/stopped) */
    uint32_t enroll_stages;     /* 0 -> FPC_FPRINTD_ENROLL_STAGES (5) */
    bool debug;
    FpcFprintdHooks hooks;      /* zeroed -> real USB + real Polkit */
} FpcFprintdConfig;

typedef struct FpcFprintd FpcFprintd;

/*
 * Create daemon state and register Manager + Device objects on @conn.
 * Ownership of net.reactivated.Fprint bus name is handled by the caller
 * (or g_bus_own_name_on_connection).
 */
FpcFprintd *fpc_fprintd_new(GDBusConnection *conn,
                            const FpcFprintdConfig *cfg,
                            GError **error);

/* Cancel any active capture, join worker thread, unregister D-Bus objects. */
void fpc_fprintd_free(FpcFprintd *d);

/* Returns true if @name is one of the 10 standard fprintd finger names. */
bool fpc_fprintd_valid_finger(const char *name, bool allow_any);

#ifdef __cplusplus
}
#endif

#endif /* FPC_FPRINTD_H */
