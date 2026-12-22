#include "fpc_fprintd.h"
#include "fpc_usb.h"

#include <ctype.h>
#include <errno.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#define FPRINTD_IFACE_MANAGER "net.reactivated.Fprint.Manager"
#define FPRINTD_IFACE_DEVICE  "net.reactivated.Fprint.Device"
#define FPRINTD_ERR_PREFIX    "net.reactivated.Fprint.Error."

#define POLKIT_ACTION_VERIFY      "net.reactivated.fprint.device.verify"
#define POLKIT_ACTION_ENROLL      "net.reactivated.fprint.device.enroll"
#define POLKIT_ACTION_SETUSERNAME "net.reactivated.fprint.device.setusername"

#define MAX_VERIFY_RETRIES 5U
#define MAX_ENROLL_RETRIES 10U

static const char *const VALID_FINGERS[] = {
    "left-thumb",
    "left-index-finger",
    "left-middle-finger",
    "left-ring-finger",
    "left-little-finger",
    "right-thumb",
    "right-index-finger",
    "right-middle-finger",
    "right-ring-finger",
    "right-little-finger",
};
#define NUM_VALID_FINGERS (sizeof(VALID_FINGERS) / sizeof(VALID_FINGERS[0]))

static const char MANAGER_XML[] =
    "<node>"
    "  <interface name='net.reactivated.Fprint.Manager'>"
    "    <method name='GetDevices'>"
    "      <arg type='ao' name='devices' direction='out'/>"
    "    </method>"
    "    <method name='GetDefaultDevice'>"
    "      <arg type='o' name='device' direction='out'/>"
    "    </method>"
    "  </interface>"
    "</node>";

static const char DEVICE_XML[] =
    "<node>"
    "  <interface name='net.reactivated.Fprint.Device'>"
    "    <method name='ListEnrolledFingers'>"
    "      <arg type='s' name='username' direction='in'/>"
    "      <arg type='as' name='enrolled_fingers' direction='out'/>"
    "    </method>"
    "    <method name='DeleteEnrolledFingers'>"
    "      <arg type='s' name='username' direction='in'/>"
    "    </method>"
    "    <method name='DeleteEnrolledFingers2'/>"
    "    <method name='DeleteEnrolledFinger'>"
    "      <arg type='s' name='finger_name' direction='in'/>"
    "    </method>"
    "    <method name='Claim'>"
    "      <arg type='s' name='username' direction='in'/>"
    "    </method>"
    "    <method name='Release'/>"
    "    <method name='VerifyStart'>"
    "      <arg type='s' name='finger_name' direction='in'/>"
    "    </method>"
    "    <method name='VerifyStop'/>"
    "    <method name='EnrollStart'>"
    "      <arg type='s' name='finger_name' direction='in'/>"
    "    </method>"
    "    <method name='EnrollStop'/>"
    "    <signal name='VerifyFingerSelected'>"
    "      <arg type='s' name='finger_name'/>"
    "    </signal>"
    "    <signal name='VerifyStatus'>"
    "      <arg type='s' name='result'/>"
    "      <arg type='b' name='done'/>"
    "    </signal>"
    "    <signal name='EnrollStatus'>"
    "      <arg type='s' name='result'/>"
    "      <arg type='b' name='done'/>"
    "    </signal>"
    "    <property name='name' type='s' access='read'/>"
    "    <property name='num-enroll-stages' type='i' access='read'/>"
    "    <property name='scan-type' type='s' access='read'/>"
    "    <property name='finger-present' type='b' access='read'/>"
    "    <property name='finger-needed' type='b' access='read'/>"
    "  </interface>"
    "</node>";

typedef enum {
    ACTION_NONE = 0,
    ACTION_VERIFY,
    ACTION_ENROLL,
} DeviceAction;

struct FpcFprintd {
    GDBusConnection *conn;
    GDBusNodeInfo *manager_info;
    GDBusNodeInfo *device_info;
    guint manager_reg_id;
    guint device_reg_id;

    char store_dir[512];
    uint32_t threshold;
    uint32_t finger_timeout_ms;
    uint32_t enroll_stages;
    bool debug;
    FpcFprintdHooks hooks;

    /* Claim state (main thread only) */
    char *claimed_sender;
    char *claimed_user;
    guint watch_id;

    /* Device properties (main thread only) */
    bool finger_present;
    bool finger_needed;

    /* Active async operation (main thread owns lifecycle) */
    DeviceAction action;
    uint64_t op_gen;
    volatile int cancel_flag;
    GThread *worker;
    char active_finger[FPC_MATCH_NAME_MAX];
    char active_user[128];

    /* Main context used when posting worker callbacks back to D-Bus thread */
    GMainContext *main_ctx;
    int ref_count;
};

static FpcFprintd *fprintd_ref(FpcFprintd *d)
{
    g_atomic_int_inc(&d->ref_count);
    return d;
}

static void fprintd_unref(FpcFprintd *d)
{
    if (!d) {
        return;
    }
    if (g_atomic_int_dec_and_test(&d->ref_count)) {
        g_clear_pointer(&d->manager_info, g_dbus_node_info_unref);
        g_clear_pointer(&d->device_info, g_dbus_node_info_unref);
        g_clear_pointer(&d->main_ctx, g_main_context_unref);
        g_free(d->claimed_sender);
        g_free(d->claimed_user);
        g_free(d);
    }
}

bool fpc_fprintd_valid_finger(const char *name, bool allow_any)
{
    if (!name || name[0] == '\0') {
        return false;
    }
    if (allow_any && strcmp(name, "any") == 0) {
        return true;
    }
    for (size_t i = 0; i < NUM_VALID_FINGERS; i++) {
        if (strcmp(name, VALID_FINGERS[i]) == 0) {
            return true;
        }
    }
    return false;
}

static bool valid_username(const char *user)
{
    if (!user || user[0] == '\0' || strlen(user) >= 120) {
        return false;
    }
    if (strcmp(user, ".") == 0 || strcmp(user, "..") == 0) {
        return false;
    }
    for (const char *p = user; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (!(isalnum(c) || c == '_' || c == '-' || c == '.')) {
            return false;
        }
    }
    return true;
}

static bool user_dir_path(const FpcFprintd *d, const char *user, char *out, size_t cap)
{
    if (!valid_username(user)) {
        return false;
    }
    int n = snprintf(out, cap, "%s/%s", d->store_dir, user);
    return n > 0 && (size_t)n < cap;
}

static bool default_device_present(void)
{
    return fpc_usb_device_present(0, 0);
}

static bool is_device_present(const FpcFprintd *d)
{
    if (d->hooks.device_present) {
        return d->hooks.device_present(d->hooks.ctx);
    }
    return default_device_present();
}

static void return_fprint_err(GDBusMethodInvocation *inv,
                              const char *err_name,
                              const char *msg)
{
    char full[128];
    snprintf(full, sizeof(full), "%s%s", FPRINTD_ERR_PREFIX, err_name);
    g_dbus_method_invocation_return_dbus_error(inv, full, msg);
}

static bool get_caller_uid(GDBusConnection *conn, const char *sender, uint32_t *out_uid)
{
    GError *err = NULL;
    GVariant *res = g_dbus_connection_call_sync(conn,
                                                "org.freedesktop.DBus",
                                                "/org/freedesktop/DBus",
                                                "org.freedesktop.DBus",
                                                "GetConnectionUnixUser",
                                                g_variant_new("(s)", sender),
                                                G_VARIANT_TYPE("(u)"),
                                                G_DBUS_CALL_FLAGS_NONE,
                                                2000,
                                                NULL,
                                                &err);
    if (!res) {
        g_clear_error(&err);
        return false;
    }
    g_variant_get(res, "(u)", out_uid);
    g_variant_unref(res);
    return true;
}

static bool uid_to_username(uint32_t uid, char *out, size_t cap)
{
    struct passwd pwd;
    struct passwd *res = NULL;
    char buf[4096];
    if (getpwuid_r((uid_t)uid, &pwd, buf, sizeof(buf), &res) != 0 || !res || !res->pw_name) {
        return false;
    }
    int n = snprintf(out, cap, "%s", res->pw_name);
    return n > 0 && (size_t)n < cap;
}

typedef struct {
    FpcAuthCallback cb;
    void *cb_data;
} PolkitCallCtx;

static void on_polkit_done(GObject *source, GAsyncResult *res, gpointer user_data)
{
    PolkitCallCtx *pc = user_data;
    GError *err = NULL;
    bool allowed = false;

    GVariant *reply = g_dbus_connection_call_finish(G_DBUS_CONNECTION(source), res, &err);
    if (reply) {
        gboolean is_auth = FALSE;
        gboolean is_challenge = FALSE;
        GVariant *details = NULL;
        g_variant_get(reply, "((bb@a{ss}))", &is_auth, &is_challenge, &details);
        allowed = (is_auth == TRUE);
        if (details) {
            g_variant_unref(details);
        }
        g_variant_unref(reply);
    } else {
        g_clear_error(&err);
        allowed = false;
    }

    FpcAuthCallback cb = pc->cb;
    void *cb_data = pc->cb_data;
    g_free(pc);
    cb(allowed, cb_data);
}

static void default_check_auth(GDBusConnection *conn,
                               const char *sender,
                               const char *action_id,
                               FpcAuthCallback cb,
                               void *cb_data)
{
    uint32_t uid = (uint32_t)-1;
    if (get_caller_uid(conn, sender, &uid) && uid == 0) {
        cb(true, cb_data);
        return;
    }

    PolkitCallCtx *pc = g_new0(PolkitCallCtx, 1);
    pc->cb = cb;
    pc->cb_data = cb_data;

    GVariantBuilder subj_dict;
    g_variant_builder_init(&subj_dict, G_VARIANT_TYPE("a{sv}"));
    g_variant_builder_add(&subj_dict, "{sv}", "name", g_variant_new_string(sender));

    GVariantBuilder details;
    g_variant_builder_init(&details, G_VARIANT_TYPE("a{ss}"));

    GVariant *params = g_variant_new("((sa{sv})sa{ss}us)",
                                     "system-bus-name",
                                     &subj_dict,
                                     action_id,
                                     &details,
                                     1U, /* AllowUserInteraction */
                                     "");

    g_dbus_connection_call(conn,
                           "org.freedesktop.PolicyKit1",
                           "/org/freedesktop/PolicyKit1/Authority",
                           "org.freedesktop.PolicyKit1.Authority",
                           "CheckAuthorization",
                           params,
                           G_VARIANT_TYPE("((bba{ss}))"),
                           G_DBUS_CALL_FLAGS_NONE,
                           -1,
                           NULL,
                           on_polkit_done,
                           pc);
}

static void check_auth(FpcFprintd *d,
                       const char *sender,
                       const char *action_id,
                       FpcAuthCallback cb,
                       void *cb_data)
{
    if (d->hooks.check_auth) {
        d->hooks.check_auth(d->conn, sender, action_id, cb, cb_data, d->hooks.ctx);
    } else {
        default_check_auth(d->conn, sender, action_id, cb, cb_data);
    }
}

static void emit_props_changed(FpcFprintd *d,
                               bool include_stages,
                               bool include_present,
                               bool include_needed)
{
    if (!d->conn) {
        return;
    }
    GVariantBuilder changed;
    g_variant_builder_init(&changed, G_VARIANT_TYPE("a{sv}"));
    if (include_stages) {
        int32_t stages = d->claimed_sender ? (int32_t)d->enroll_stages : -1;
        g_variant_builder_add(&changed, "{sv}", "num-enroll-stages",
                              g_variant_new_int32(stages));
    }
    if (include_present) {
        g_variant_builder_add(&changed, "{sv}", "finger-present",
                              g_variant_new_boolean(d->finger_present));
    }
    if (include_needed) {
        g_variant_builder_add(&changed, "{sv}", "finger-needed",
                              g_variant_new_boolean(d->finger_needed));
    }
    GVariantBuilder invalidated;
    g_variant_builder_init(&invalidated, G_VARIANT_TYPE("as"));

    g_dbus_connection_emit_signal(d->conn,
                                  NULL,
                                  FPC_FPRINTD_DEVICE_PATH,
                                  "org.freedesktop.DBus.Properties",
                                  "PropertiesChanged",
                                  g_variant_new("(sa{sv}as)",
                                                FPRINTD_IFACE_DEVICE,
                                                &changed,
                                                &invalidated),
                                  NULL);
}

static void set_finger_props(FpcFprintd *d, bool set_present, bool present,
                             bool set_needed, bool needed)
{
    bool ch_p = false, ch_n = false;
    if (set_present && d->finger_present != present) {
        d->finger_present = present;
        ch_p = true;
    }
    if (set_needed && d->finger_needed != needed) {
        d->finger_needed = needed;
        ch_n = true;
    }
    if (ch_p || ch_n) {
        emit_props_changed(d, false, ch_p, ch_n);
    }
}

static void emit_verify_finger_selected(FpcFprintd *d, const char *finger)
{
    g_dbus_connection_emit_signal(d->conn,
                                  d->claimed_sender,
                                  FPC_FPRINTD_DEVICE_PATH,
                                  FPRINTD_IFACE_DEVICE,
                                  "VerifyFingerSelected",
                                  g_variant_new("(s)", finger),
                                  NULL);
}

static void emit_verify_status(FpcFprintd *d, const char *result, bool done)
{
    g_dbus_connection_emit_signal(d->conn,
                                  d->claimed_sender,
                                  FPC_FPRINTD_DEVICE_PATH,
                                  FPRINTD_IFACE_DEVICE,
                                  "VerifyStatus",
                                  g_variant_new("(sb)", result, done),
                                  NULL);
}

static void emit_enroll_status(FpcFprintd *d, const char *result, bool done)
{
    g_dbus_connection_emit_signal(d->conn,
                                  d->claimed_sender,
                                  FPC_FPRINTD_DEVICE_PATH,
                                  FPRINTD_IFACE_DEVICE,
                                  "EnrollStatus",
                                  g_variant_new("(sb)", result, done),
                                  NULL);
}

static size_t list_user_fingers(const FpcFprintd *d,
                                const char *user,
                                char names[][FPC_MATCH_NAME_MAX],
                                size_t max_names)
{
    char udir[640];
    if (!user_dir_path(d, user, udir, sizeof(udir))) {
        return 0;
    }
    char raw[32][FPC_MATCH_NAME_MAX];
    size_t raw_cnt = 0;
    if (fpc_template_list(udir, raw, 32, &raw_cnt) != FPC_OK) {
        return 0;
    }
    size_t out_cnt = 0;
    for (size_t i = 0; i < raw_cnt && i < 32; i++) {
        if (!fpc_fprintd_valid_finger(raw[i], false)) {
            continue;
        }
        if (names && out_cnt < max_names) {
            memcpy(names[out_cnt], raw[i], FPC_MATCH_NAME_MAX);
            names[out_cnt][FPC_MATCH_NAME_MAX - 1] = '\0';
        }
        out_cnt++;
    }
    return out_cnt;
}

static bool finger_exists(const FpcFprintd *d, const char *user, const char *finger)
{
    char names[16][FPC_MATCH_NAME_MAX];
    size_t n = list_user_fingers(d, user, names, 16);
    for (size_t i = 0; i < n && i < 16; i++) {
        if (strcmp(names[i], finger) == 0) {
            return true;
        }
    }
    return false;
}

/* ---- Background worker thread communication ---- */

typedef enum {
    EV_PROPS = 0,
    EV_VERIFY_STATUS,
    EV_ENROLL_STATUS,
} WorkerEventKind;

typedef struct {
    FpcFprintd *d;
    uint64_t op_gen;
    WorkerEventKind kind;
    bool present;
    bool needed;
    bool set_present;
    bool set_needed;
    char status[64];
    bool done;
} WorkerEvent;

static gboolean deliver_worker_event(gpointer user_data)
{
    WorkerEvent *ev = user_data;
    FpcFprintd *d = ev->d;

    if (ev->op_gen == d->op_gen && d->action != ACTION_NONE) {
        switch (ev->kind) {
        case EV_PROPS:
            set_finger_props(d, ev->set_present, ev->present,
                             ev->set_needed, ev->needed);
            break;
        case EV_VERIFY_STATUS:
            if (ev->done) {
                set_finger_props(d, true, false, true, false);
            }
            emit_verify_status(d, ev->status, ev->done);
            break;
        case EV_ENROLL_STATUS:
            if (ev->done) {
                set_finger_props(d, true, false, true, false);
            }
            emit_enroll_status(d, ev->status, ev->done);
            break;
        }
    }

    fprintd_unref(d);
    g_free(ev);
    return G_SOURCE_REMOVE;
}

static void post_event(FpcFprintd *d, uint64_t op_gen, WorkerEvent *ev)
{
    ev->d = fprintd_ref(d);
    ev->op_gen = op_gen;
    g_main_context_invoke(d->main_ctx, deliver_worker_event, ev);
}

static void post_props(FpcFprintd *d, uint64_t op_gen,
                       bool set_present, bool present,
                       bool set_needed, bool needed)
{
    WorkerEvent *ev = g_new0(WorkerEvent, 1);
    ev->kind = EV_PROPS;
    ev->set_present = set_present;
    ev->present = present;
    ev->set_needed = set_needed;
    ev->needed = needed;
    post_event(d, op_gen, ev);
}

static void post_status(FpcFprintd *d, uint64_t op_gen, bool is_enroll,
                        const char *status, bool done)
{
    WorkerEvent *ev = g_new0(WorkerEvent, 1);
    ev->kind = is_enroll ? EV_ENROLL_STATUS : EV_VERIFY_STATUS;
    snprintf(ev->status, sizeof(ev->status), "%s", status);
    ev->done = done;
    post_event(d, op_gen, ev);
}

typedef struct {
    FpcFprintd *d;
    uint64_t op_gen;
} FingerCbCtx;

static void worker_finger_cb(bool present, void *ctx)
{
    FingerCbCtx *fc = ctx;
    post_props(fc->d, fc->op_gen, true, present, false, false);
}

typedef struct {
    FpcFprintd *d;
    uint64_t op_gen;
    bool is_enroll;
    char user[128];
    char finger[FPC_MATCH_NAME_MAX];
    char store_dir[512];
    uint32_t threshold;
    uint32_t timeout_ms;
    uint32_t enroll_stages;
    bool debug;
} WorkerArgs;

static FpcDevice *open_sensor_for_worker(FpcFprintd *d, bool debug, FpcStatus *out_st)
{
    FpcConfig cfg = { .debug = debug };
    FpcDevice *dev = NULL;
    FpcStatus st;

    if (d->hooks.create_transport) {
        FpcTransport *t = d->hooks.create_transport(debug, d->hooks.ctx);
        if (!t) {
            *out_st = FPC_ERR_NO_DEVICE;
            return NULL;
        }
        st = fpc_open_with_transport(&cfg, t, &dev);
    } else {
        st = fpc_open(&cfg, &dev);
    }
    *out_st = st;
    return st == FPC_OK ? dev : NULL;
}

static gpointer verify_worker_fn(gpointer data)
{
    WorkerArgs *a = data;
    FpcFprintd *d = a->d;
    char udir[640];
    snprintf(udir, sizeof(udir), "%s/%s", a->store_dir, a->user);

    /* Load requested template(s) before arming sensor */
    char fingers[16][FPC_MATCH_NAME_MAX];
    size_t fcnt = 0;
    if (strcmp(a->finger, "any") == 0) {
        fcnt = list_user_fingers(d, a->user, fingers, 16);
    } else {
        snprintf(fingers[0], FPC_MATCH_NAME_MAX, "%s", a->finger);
        fcnt = 1;
    }

    FpcTemplate *tmpls = g_new0(FpcTemplate, fcnt > 0 ? fcnt : 1);
    size_t loaded_cnt = 0;
    for (size_t i = 0; i < fcnt && i < 16; i++) {
        if (fpc_template_load(udir, fingers[i], &tmpls[loaded_cnt]) == FPC_OK) {
            loaded_cnt++;
        }
    }
    if (loaded_cnt == 0) {
        g_free(tmpls);
        post_status(d, a->op_gen, false, "verify-unknown-error", true);
        fprintd_unref(d);
        g_free(a);
        return NULL;
    }

    FpcStatus st = FPC_OK;
    FpcDevice *dev = open_sensor_for_worker(d, a->debug, &st);
    if (!dev) {
        if (a->debug) {
            fprintf(stderr, "[fpc-fprintd] open failed: %s\n", fpc_status_str(st));
        }
        g_free(tmpls);
        post_status(d, a->op_gen, false,
                    st == FPC_ERR_NO_DEVICE ? "verify-disconnected" : "verify-unknown-error",
                    true);
        fprintd_unref(d);
        g_free(a);
        return NULL;
    }

    FingerCbCtx fctx = { .d = d, .op_gen = a->op_gen };
    uint32_t retries = 0;

    while (!d->cancel_flag) {
        FpcImage img;
        post_props(d, a->op_gen, true, false, true, true);
        st = fpc_capture(dev, false, a->timeout_ms, &d->cancel_flag,
                         worker_finger_cb, &fctx, &img);
        if (st == FPC_ERR_CANCELLED || d->cancel_flag) {
            break;
        }
        if (st == FPC_ERR_NO_DEVICE) {
            post_status(d, a->op_gen, false, "verify-disconnected", true);
            break;
        }
        if (st != FPC_OK) {
            if (a->debug) {
                fprintf(stderr, "[fpc-fprintd] verify capture err: %s\n", fpc_status_str(st));
            }
            if (++retries >= MAX_VERIFY_RETRIES) {
                post_status(d, a->op_gen, false, "verify-unknown-error", true);
                break;
            }
            post_status(d, a->op_gen, false, "verify-retry-scan", false);
            continue;
        }

        FpcFeatureSet fs;
        FpcQuality q;
        if (fpc_match_extract(&img, &fs, &q) != FPC_OK) {
            if (++retries >= MAX_VERIFY_RETRIES) {
                post_status(d, a->op_gen, false, "verify-no-match", true);
                break;
            }
            post_status(d, a->op_gen, false, "verify-retry-scan", false);
            continue;
        }

        bool matched = false;
        uint32_t best_inliers = 0;
        for (size_t i = 0; i < loaded_cnt; i++) {
            FpcMatchResult mr;
            bool m = false;
            (void)fpc_match_template(&fs, &tmpls[i], a->threshold, &mr, &m);
            if (mr.consistent_inliers > best_inliers) {
                best_inliers = mr.consistent_inliers;
            }
            if (m) {
                matched = true;
            }
        }
        if (a->debug) {
            fprintf(stderr, "[fpc-fprintd] verify user=%s finger=%s %s (inliers=%u thresh=%u)\n",
                    a->user, a->finger, matched ? "MATCH" : "NO_MATCH",
                    best_inliers, a->threshold);
        }
        post_status(d, a->op_gen, false, matched ? "verify-match" : "verify-no-match", true);
        break;
    }

    fpc_close(dev);
    g_free(tmpls);
    fprintd_unref(d);
    g_free(a);
    return NULL;
}

static gpointer enroll_worker_fn(gpointer data)
{
    WorkerArgs *a = data;
    FpcFprintd *d = a->d;
    char udir[640];
    snprintf(udir, sizeof(udir), "%s/%s", a->store_dir, a->user);

    FpcTemplate tmpl;
    if (fpc_template_init(&tmpl, a->finger) != FPC_OK) {
        post_status(d, a->op_gen, true, "enroll-failed", true);
        fprintd_unref(d);
        g_free(a);
        return NULL;
    }

    FpcStatus st = FPC_OK;
    FpcDevice *dev = open_sensor_for_worker(d, a->debug, &st);
    if (!dev) {
        if (a->debug) {
            fprintf(stderr, "[fpc-fprintd] open failed: %s\n", fpc_status_str(st));
        }
        post_status(d, a->op_gen, true,
                    st == FPC_ERR_NO_DEVICE ? "enroll-disconnected" : "enroll-unknown-error",
                    true);
        fprintd_unref(d);
        g_free(a);
        return NULL;
    }

    FingerCbCtx fctx = { .d = d, .op_gen = a->op_gen };
    uint32_t stage = 0;
    uint32_t retries = 0;

    while (!d->cancel_flag && stage < a->enroll_stages) {
        FpcImage img;
        post_props(d, a->op_gen, true, false, true, true);
        st = fpc_capture(dev, true, a->timeout_ms, &d->cancel_flag,
                         worker_finger_cb, &fctx, &img);
        if (st == FPC_ERR_CANCELLED || d->cancel_flag) {
            break;
        }
        if (st == FPC_ERR_NO_DEVICE) {
            post_status(d, a->op_gen, true, "enroll-disconnected", true);
            break;
        }
        if (st != FPC_OK) {
            if (++retries >= MAX_ENROLL_RETRIES) {
                post_status(d, a->op_gen, true, "enroll-unknown-error", true);
                break;
            }
            post_status(d, a->op_gen, true, "enroll-retry-scan", false);
            continue;
        }

        FpcFeatureSet fs;
        FpcQuality q;
        if (fpc_match_extract(&img, &fs, &q) != FPC_OK) {
            if (++retries >= MAX_ENROLL_RETRIES) {
                post_status(d, a->op_gen, true, "enroll-failed", true);
                break;
            }
            post_status(d, a->op_gen, true, "enroll-retry-scan", false);
            continue;
        }

        (void)fpc_template_add_sample(&tmpl, &fs);
        stage++;
        if (a->debug) {
            fprintf(stderr, "[fpc-fprintd] enroll %s/%s stage %u/%u (kp=%u)\n",
                    a->user, a->finger, stage, a->enroll_stages, q.keypoints);
        }

        if (stage < a->enroll_stages) {
            post_status(d, a->op_gen, true, "enroll-stage-passed", false);
        } else {
            (void)fpc_end_enroll(dev);
            FpcStatus sst = fpc_template_save(&tmpl, udir);
            if (sst != FPC_OK) {
                if (a->debug) {
                    fprintf(stderr, "[fpc-fprintd] template save failed: %s\n",
                            fpc_status_str(sst));
                }
                post_status(d, a->op_gen, true, "enroll-failed", true);
            } else {
                post_status(d, a->op_gen, true, "enroll-completed", true);
            }
        }
    }

    fpc_close(dev);
    fprintd_unref(d);
    g_free(a);
    return NULL;
}

static void stop_worker(FpcFprintd *d)
{
    d->op_gen++;
    d->cancel_flag = 1;
    if (d->worker) {
        g_thread_join(d->worker);
        d->worker = NULL;
    }
    d->cancel_flag = 0;
    d->action = ACTION_NONE;
    d->active_finger[0] = '\0';
    d->active_user[0] = '\0';
    set_finger_props(d, true, false, true, false);
}

static void release_claim(FpcFprintd *d)
{
    stop_worker(d);
    if (d->watch_id) {
        g_bus_unwatch_name(d->watch_id);
        d->watch_id = 0;
    }
    g_clear_pointer(&d->claimed_sender, g_free);
    g_clear_pointer(&d->claimed_user, g_free);
    emit_props_changed(d, true, false, false);
}

static void on_claimer_vanished(GDBusConnection *conn, const gchar *name, gpointer user_data)
{
    (void)conn;
    FpcFprintd *d = user_data;
    if (d->claimed_sender && strcmp(d->claimed_sender, name) == 0) {
        if (d->debug) {
            fprintf(stderr, "[fpc-fprintd] claimer %s vanished; releasing\n", name);
        }
        release_claim(d);
    }
}

static bool resolve_target_user(FpcFprintd *d,
                                const char *sender,
                                const char *requested,
                                char *out_user,
                                size_t cap,
                                bool *needs_setuser)
{
    *needs_setuser = false;
    uint32_t uid = (uint32_t)-1;
    char caller_user[128] = "";
    bool have_caller = get_caller_uid(d->conn, sender, &uid) &&
                       uid_to_username(uid, caller_user, sizeof(caller_user));

    if (!requested || requested[0] == '\0') {
        if (!have_caller) {
            return false;
        }
        snprintf(out_user, cap, "%s", caller_user);
        return valid_username(out_user);
    }

    if (!valid_username(requested)) {
        return false;
    }
    if (have_caller && strcmp(requested, caller_user) == 0) {
        snprintf(out_user, cap, "%s", requested);
        return true;
    }
    *needs_setuser = true;
    snprintf(out_user, cap, "%s", requested);
    return true;
}

/* ---- Deferred auth completion helpers ---- */

typedef struct {
    FpcFprintd *d;
    GDBusMethodInvocation *inv;
    char user[128];
    char finger[FPC_MATCH_NAME_MAX];
    char sender[128];
} AuthReq;

static void finish_list_enrolled(bool allowed, void *ud)
{
    AuthReq *r = ud;
    if (!allowed) {
        return_fprint_err(r->inv, "PermissionDenied", "Not authorized for target user");
        goto out;
    }

    char names[16][FPC_MATCH_NAME_MAX];
    size_t cnt = list_user_fingers(r->d, r->user, names, 16);
    if (cnt == 0) {
        return_fprint_err(r->inv, "NoEnrolledPrints", "No enrolled fingerprints for user");
        goto out;
    }

    GVariantBuilder b;
    g_variant_builder_init(&b, G_VARIANT_TYPE("as"));
    for (size_t i = 0; i < cnt && i < 16; i++) {
        g_variant_builder_add(&b, "s", names[i]);
    }
    g_dbus_method_invocation_return_value(r->inv, g_variant_new("(as)", &b));

out:
    fprintd_unref(r->d);
    g_object_unref(r->inv);
    g_free(r);
}

static void finish_delete_all(bool allowed, void *ud)
{
    AuthReq *r = ud;
    if (!allowed) {
        return_fprint_err(r->inv, "PermissionDenied", "Not authorized to delete prints");
        goto out;
    }
    char udir[640];
    if (!user_dir_path(r->d, r->user, udir, sizeof(udir))) {
        return_fprint_err(r->inv, "PrintsNotDeleted", "Invalid username");
        goto out;
    }
    char names[16][FPC_MATCH_NAME_MAX];
    size_t cnt = list_user_fingers(r->d, r->user, names, 16);
    for (size_t i = 0; i < cnt && i < 16; i++) {
        FpcStatus st = fpc_template_delete(udir, names[i]);
        if (st != FPC_OK && st != FPC_ERR_NOT_FOUND) {
            return_fprint_err(r->inv, "PrintsNotDeleted", fpc_status_str(st));
            goto out;
        }
    }
    g_dbus_method_invocation_return_value(r->inv, NULL);

out:
    fprintd_unref(r->d);
    g_object_unref(r->inv);
    g_free(r);
}

static void finish_delete_one(bool allowed, void *ud)
{
    AuthReq *r = ud;
    if (!allowed) {
        return_fprint_err(r->inv, "PermissionDenied", "Not authorized to delete print");
        goto out;
    }
    if (!r->d->claimed_sender || strcmp(r->d->claimed_sender, r->sender) != 0) {
        return_fprint_err(r->inv, "ClaimDevice", "Device is not claimed by caller");
        goto out;
    }
    char udir[640];
    if (!user_dir_path(r->d, r->d->claimed_user, udir, sizeof(udir))) {
        return_fprint_err(r->inv, "PrintsNotDeleted", "Invalid claimed user");
        goto out;
    }
    FpcStatus st = fpc_template_delete(udir, r->finger);
    if (st == FPC_ERR_NOT_FOUND) {
        return_fprint_err(r->inv, "NoEnrolledPrints", "Requested finger is not enrolled");
        goto out;
    }
    if (st != FPC_OK) {
        return_fprint_err(r->inv, "PrintsNotDeleted", fpc_status_str(st));
        goto out;
    }
    g_dbus_method_invocation_return_value(r->inv, NULL);

out:
    fprintd_unref(r->d);
    g_object_unref(r->inv);
    g_free(r);
}

static void finish_claim(bool allowed, void *ud)
{
    AuthReq *r = ud;
    FpcFprintd *d = r->d;
    if (!allowed) {
        return_fprint_err(r->inv, "PermissionDenied", "Not authorized to claim for target user");
        goto out;
    }
    if (d->claimed_sender) {
        return_fprint_err(r->inv, "AlreadyInUse", "Device is already claimed");
        goto out;
    }
    if (!is_device_present(d)) {
        return_fprint_err(r->inv, "Internal", "Fingerprint device is not connected");
        goto out;
    }
    d->claimed_sender = g_strdup(r->sender);
    d->claimed_user = g_strdup(r->user);
    d->watch_id = g_bus_watch_name_on_connection(d->conn,
                                                 d->claimed_sender,
                                                 G_BUS_NAME_WATCHER_FLAGS_NONE,
                                                 NULL,
                                                 on_claimer_vanished,
                                                 d,
                                                 NULL);
    emit_props_changed(d, true, false, false);
    g_dbus_method_invocation_return_value(r->inv, NULL);

out:
    fprintd_unref(d);
    g_object_unref(r->inv);
    g_free(r);
}

static void finish_verify_start(bool allowed, void *ud)
{
    AuthReq *r = ud;
    FpcFprintd *d = r->d;
    if (!allowed) {
        return_fprint_err(r->inv, "PermissionDenied", "Not authorized to verify fingerprints");
        goto out;
    }
    if (!d->claimed_sender || strcmp(d->claimed_sender, r->sender) != 0) {
        return_fprint_err(r->inv, "ClaimDevice", "Device is not claimed by caller");
        goto out;
    }
    if (d->action != ACTION_NONE) {
        return_fprint_err(r->inv, "AlreadyInUse", "An operation is already in progress");
        goto out;
    }

    char names[16][FPC_MATCH_NAME_MAX];
    size_t cnt = list_user_fingers(d, d->claimed_user, names, 16);
    if (cnt == 0) {
        return_fprint_err(r->inv, "NoEnrolledPrints", "No enrolled fingerprints for user");
        goto out;
    }
    const char *selected = r->finger;
    if (strcmp(r->finger, "any") != 0 && !finger_exists(d, d->claimed_user, r->finger)) {
        return_fprint_err(r->inv, "NoEnrolledPrints", "Selected finger is not enrolled");
        goto out;
    }

    d->action = ACTION_VERIFY;
    d->cancel_flag = 0;
    d->op_gen++;
    snprintf(d->active_user, sizeof(d->active_user), "%s", d->claimed_user);
    snprintf(d->active_finger, sizeof(d->active_finger), "%s", selected);

    WorkerArgs *wa = g_new0(WorkerArgs, 1);
    wa->d = fprintd_ref(d);
    wa->op_gen = d->op_gen;
    wa->is_enroll = false;
    snprintf(wa->user, sizeof(wa->user), "%s", d->claimed_user);
    snprintf(wa->finger, sizeof(wa->finger), "%s", selected);
    snprintf(wa->store_dir, sizeof(wa->store_dir), "%s", d->store_dir);
    wa->threshold = d->threshold;
    wa->timeout_ms = d->finger_timeout_ms;
    wa->enroll_stages = d->enroll_stages;
    wa->debug = d->debug;

    g_dbus_method_invocation_return_value(r->inv, NULL);
    emit_verify_finger_selected(d, selected);
    d->worker = g_thread_new("fpc-verify", verify_worker_fn, wa);

out:
    fprintd_unref(d);
    g_object_unref(r->inv);
    g_free(r);
}

static void finish_enroll_start(bool allowed, void *ud)
{
    AuthReq *r = ud;
    FpcFprintd *d = r->d;
    if (!allowed) {
        return_fprint_err(r->inv, "PermissionDenied", "Not authorized to enroll fingerprints");
        goto out;
    }
    if (!d->claimed_sender || strcmp(d->claimed_sender, r->sender) != 0) {
        return_fprint_err(r->inv, "ClaimDevice", "Device is not claimed by caller");
        goto out;
    }
    if (d->action != ACTION_NONE) {
        return_fprint_err(r->inv, "AlreadyInUse", "An operation is already in progress");
        goto out;
    }
    if (finger_exists(d, d->claimed_user, r->finger)) {
        return_fprint_err(r->inv, "FingerAlreadyEnrolled", "Finger is already enrolled");
        goto out;
    }

    d->action = ACTION_ENROLL;
    d->cancel_flag = 0;
    d->op_gen++;
    snprintf(d->active_user, sizeof(d->active_user), "%s", d->claimed_user);
    snprintf(d->active_finger, sizeof(d->active_finger), "%s", r->finger);

    WorkerArgs *wa = g_new0(WorkerArgs, 1);
    wa->d = fprintd_ref(d);
    wa->op_gen = d->op_gen;
    wa->is_enroll = true;
    snprintf(wa->user, sizeof(wa->user), "%s", d->claimed_user);
    snprintf(wa->finger, sizeof(wa->finger), "%s", r->finger);
    snprintf(wa->store_dir, sizeof(wa->store_dir), "%s", d->store_dir);
    wa->threshold = d->threshold;
    wa->timeout_ms = d->finger_timeout_ms;
    wa->enroll_stages = d->enroll_stages;
    wa->debug = d->debug;

    g_dbus_method_invocation_return_value(r->inv, NULL);
    d->worker = g_thread_new("fpc-enroll", enroll_worker_fn, wa);

out:
    fprintd_unref(d);
    g_object_unref(r->inv);
    g_free(r);
}

static AuthReq *make_auth_req(FpcFprintd *d, GDBusMethodInvocation *inv,
                              const char *sender, const char *user, const char *finger)
{
    AuthReq *r = g_new0(AuthReq, 1);
    r->d = fprintd_ref(d);
    r->inv = g_object_ref(inv);
    if (sender) snprintf(r->sender, sizeof(r->sender), "%s", sender);
    if (user) snprintf(r->user, sizeof(r->user), "%s", user);
    if (finger) snprintf(r->finger, sizeof(r->finger), "%s", finger);
    return r;
}

/* ---- D-Bus vtables ---- */

static void on_manager_call(GDBusConnection *conn,
                            const gchar *sender,
                            const gchar *object_path,
                            const gchar *interface_name,
                            const gchar *method_name,
                            GVariant *parameters,
                            GDBusMethodInvocation *inv,
                            gpointer user_data)
{
    (void)conn;
    (void)sender;
    (void)object_path;
    (void)interface_name;
    (void)parameters;
    FpcFprintd *d = user_data;
    bool present = is_device_present(d);

    if (strcmp(method_name, "GetDevices") == 0) {
        GVariantBuilder b;
        g_variant_builder_init(&b, G_VARIANT_TYPE("ao"));
        if (present) {
            g_variant_builder_add(&b, "o", FPC_FPRINTD_DEVICE_PATH);
        }
        g_dbus_method_invocation_return_value(inv, g_variant_new("(ao)", &b));
        return;
    }

    if (strcmp(method_name, "GetDefaultDevice") == 0) {
        if (!present) {
            return_fprint_err(inv, "NoSuchDevice", "No FPC fingerprint reader found");
            return;
        }
        g_dbus_method_invocation_return_value(inv,
                                              g_variant_new("(o)", FPC_FPRINTD_DEVICE_PATH));
        return;
    }

    g_dbus_method_invocation_return_dbus_error(inv,
                                               "org.freedesktop.DBus.Error.UnknownMethod",
                                               "Unknown method");
}

static void on_device_call(GDBusConnection *conn,
                           const gchar *sender,
                           const gchar *object_path,
                           const gchar *interface_name,
                           const gchar *method_name,
                           GVariant *parameters,
                           GDBusMethodInvocation *inv,
                           gpointer user_data)
{
    (void)conn;
    (void)object_path;
    (void)interface_name;
    FpcFprintd *d = user_data;

    if (strcmp(method_name, "ListEnrolledFingers") == 0) {
        const char *req_user = NULL;
        g_variant_get(parameters, "(&s)", &req_user);
        char target[128];
        bool needs_setuser = false;
        if (!resolve_target_user(d, sender, req_user, target, sizeof(target), &needs_setuser)) {
            return_fprint_err(inv, "PermissionDenied", "Invalid or unknown username");
            return;
        }
        AuthReq *r = make_auth_req(d, inv, sender, target, NULL);
        if (needs_setuser) {
            check_auth(d, sender, POLKIT_ACTION_SETUSERNAME, finish_list_enrolled, r);
        } else {
            finish_list_enrolled(true, r);
        }
        return;
    }

    if (strcmp(method_name, "DeleteEnrolledFingers") == 0) {
        const char *req_user = NULL;
        g_variant_get(parameters, "(&s)", &req_user);
        char target[128];
        bool needs_setuser = false;
        if (!resolve_target_user(d, sender, req_user, target, sizeof(target), &needs_setuser)) {
            return_fprint_err(inv, "PermissionDenied", "Invalid or unknown username");
            return;
        }
        AuthReq *r = make_auth_req(d, inv, sender, target, NULL);
        check_auth(d, sender,
                   needs_setuser ? POLKIT_ACTION_SETUSERNAME : POLKIT_ACTION_ENROLL,
                   finish_delete_all, r);
        return;
    }

    if (strcmp(method_name, "DeleteEnrolledFingers2") == 0) {
        if (!d->claimed_sender || strcmp(d->claimed_sender, sender) != 0) {
            return_fprint_err(inv, "ClaimDevice", "Device is not claimed by caller");
            return;
        }
        AuthReq *r = make_auth_req(d, inv, sender, d->claimed_user, NULL);
        check_auth(d, sender, POLKIT_ACTION_ENROLL, finish_delete_all, r);
        return;
    }

    if (strcmp(method_name, "DeleteEnrolledFinger") == 0) {
        const char *finger = NULL;
        g_variant_get(parameters, "(&s)", &finger);
        if (!d->claimed_sender || strcmp(d->claimed_sender, sender) != 0) {
            return_fprint_err(inv, "ClaimDevice", "Device is not claimed by caller");
            return;
        }
        if (!fpc_fprintd_valid_finger(finger, false)) {
            return_fprint_err(inv, "InvalidFingername", "Invalid finger name");
            return;
        }
        AuthReq *r = make_auth_req(d, inv, sender, d->claimed_user, finger);
        check_auth(d, sender, POLKIT_ACTION_ENROLL, finish_delete_one, r);
        return;
    }

    if (strcmp(method_name, "Claim") == 0) {
        const char *req_user = NULL;
        g_variant_get(parameters, "(&s)", &req_user);
        char target[128];
        bool needs_setuser = false;
        if (!resolve_target_user(d, sender, req_user, target, sizeof(target), &needs_setuser)) {
            return_fprint_err(inv, "PermissionDenied", "Invalid or unknown username");
            return;
        }
        AuthReq *r = make_auth_req(d, inv, sender, target, NULL);
        if (needs_setuser) {
            check_auth(d, sender, POLKIT_ACTION_SETUSERNAME, finish_claim, r);
        } else {
            finish_claim(true, r);
        }
        return;
    }

    if (strcmp(method_name, "Release") == 0) {
        if (!d->claimed_sender || strcmp(d->claimed_sender, sender) != 0) {
            return_fprint_err(inv, "ClaimDevice", "Device is not claimed by caller");
            return;
        }
        release_claim(d);
        g_dbus_method_invocation_return_value(inv, NULL);
        return;
    }

    if (strcmp(method_name, "VerifyStart") == 0) {
        const char *finger = NULL;
        g_variant_get(parameters, "(&s)", &finger);
        if (!d->claimed_sender || strcmp(d->claimed_sender, sender) != 0) {
            return_fprint_err(inv, "ClaimDevice", "Device is not claimed by caller");
            return;
        }
        if (!fpc_fprintd_valid_finger(finger, true)) {
            return_fprint_err(inv, "InvalidFingername", "Invalid finger name");
            return;
        }
        AuthReq *r = make_auth_req(d, inv, sender, d->claimed_user, finger);
        check_auth(d, sender, POLKIT_ACTION_VERIFY, finish_verify_start, r);
        return;
    }

    if (strcmp(method_name, "VerifyStop") == 0) {
        if (!d->claimed_sender || strcmp(d->claimed_sender, sender) != 0) {
            return_fprint_err(inv, "ClaimDevice", "Device is not claimed by caller");
            return;
        }
        if (d->action != ACTION_VERIFY) {
            return_fprint_err(inv, "NoActionInProgress", "No verification in progress");
            return;
        }
        stop_worker(d);
        g_dbus_method_invocation_return_value(inv, NULL);
        return;
    }

    if (strcmp(method_name, "EnrollStart") == 0) {
        const char *finger = NULL;
        g_variant_get(parameters, "(&s)", &finger);
        if (!d->claimed_sender || strcmp(d->claimed_sender, sender) != 0) {
            return_fprint_err(inv, "ClaimDevice", "Device is not claimed by caller");
            return;
        }
        if (!fpc_fprintd_valid_finger(finger, false)) {
            return_fprint_err(inv, "InvalidFingername", "Invalid finger name");
            return;
        }
        AuthReq *r = make_auth_req(d, inv, sender, d->claimed_user, finger);
        check_auth(d, sender, POLKIT_ACTION_ENROLL, finish_enroll_start, r);
        return;
    }

    if (strcmp(method_name, "EnrollStop") == 0) {
        if (!d->claimed_sender || strcmp(d->claimed_sender, sender) != 0) {
            return_fprint_err(inv, "ClaimDevice", "Device is not claimed by caller");
            return;
        }
        if (d->action != ACTION_ENROLL) {
            return_fprint_err(inv, "NoActionInProgress", "No enrollment in progress");
            return;
        }
        stop_worker(d);
        g_dbus_method_invocation_return_value(inv, NULL);
        return;
    }

    g_dbus_method_invocation_return_dbus_error(inv,
                                               "org.freedesktop.DBus.Error.UnknownMethod",
                                               "Unknown method");
}

static GVariant *on_device_get_prop(GDBusConnection *conn,
                                    const gchar *sender,
                                    const gchar *object_path,
                                    const gchar *interface_name,
                                    const gchar *property_name,
                                    GError **error,
                                    gpointer user_data)
{
    (void)conn;
    (void)sender;
    (void)object_path;
    (void)interface_name;
    FpcFprintd *d = user_data;

    if (strcmp(property_name, "name") == 0) {
        uint16_t pid = d->hooks.device_present ? FPC_USB_PID_9200 : fpc_usb_find_pid(0, 0);
        char label[64];
        if (pid != 0) {
            snprintf(label, sizeof(label), "FPC Sensor Controller (%04x:%04x)",
                     (unsigned)FPC_USB_VID, (unsigned)pid);
        } else {
            snprintf(label, sizeof(label), "FPC Sensor Controller (10a5:9200/9201)");
        }
        return g_variant_new_string(label);
    }
    if (strcmp(property_name, "num-enroll-stages") == 0) {
        return g_variant_new_int32(d->claimed_sender ? (int32_t)d->enroll_stages : -1);
    }
    if (strcmp(property_name, "scan-type") == 0) {
        return g_variant_new_string("press");
    }
    if (strcmp(property_name, "finger-present") == 0) {
        return g_variant_new_boolean(d->finger_present);
    }
    if (strcmp(property_name, "finger-needed") == 0) {
        return g_variant_new_boolean(d->finger_needed);
    }

    g_set_error(error, G_DBUS_ERROR, G_DBUS_ERROR_UNKNOWN_PROPERTY,
                "Unknown property '%s'", property_name);
    return NULL;
}

static const GDBusInterfaceVTable MANAGER_VTABLE = {
    .method_call = on_manager_call,
    .get_property = NULL,
    .set_property = NULL,
};

static const GDBusInterfaceVTable DEVICE_VTABLE = {
    .method_call = on_device_call,
    .get_property = on_device_get_prop,
    .set_property = NULL,
};

FpcFprintd *fpc_fprintd_new(GDBusConnection *conn,
                            const FpcFprintdConfig *cfg,
                            GError **error)
{
    if (!conn) {
        g_set_error_literal(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT,
                            "NULL D-Bus connection");
        return NULL;
    }

    FpcFprintd *d = g_new0(FpcFprintd, 1);
    d->ref_count = 1;
    d->conn = g_object_ref(conn);
    d->main_ctx = g_main_context_ref_thread_default();

    const char *sdir = (cfg && cfg->store_dir) ? cfg->store_dir : FPC_FPRINTD_DEFAULT_DIR;
    snprintf(d->store_dir, sizeof(d->store_dir), "%s", sdir);
    d->threshold = (cfg && cfg->threshold > 0) ? cfg->threshold : FPC_MATCH_DEFAULT_THRESH;
    d->finger_timeout_ms = cfg ? cfg->finger_timeout_ms : 0;
    d->enroll_stages = (cfg && cfg->enroll_stages > 0) ? cfg->enroll_stages : FPC_FPRINTD_ENROLL_STAGES;
    d->debug = cfg ? cfg->debug : false;
    if (cfg) {
        d->hooks = cfg->hooks;
    }

    d->manager_info = g_dbus_node_info_new_for_xml(MANAGER_XML, error);
    if (!d->manager_info) {
        fpc_fprintd_free(d);
        return NULL;
    }
    d->device_info = g_dbus_node_info_new_for_xml(DEVICE_XML, error);
    if (!d->device_info) {
        fpc_fprintd_free(d);
        return NULL;
    }

    d->manager_reg_id = g_dbus_connection_register_object(d->conn,
                                                          FPC_FPRINTD_MANAGER_PATH,
                                                          d->manager_info->interfaces[0],
                                                          &MANAGER_VTABLE,
                                                          d,
                                                          NULL,
                                                          error);
    if (d->manager_reg_id == 0) {
        fpc_fprintd_free(d);
        return NULL;
    }

    d->device_reg_id = g_dbus_connection_register_object(d->conn,
                                                         FPC_FPRINTD_DEVICE_PATH,
                                                         d->device_info->interfaces[0],
                                                         &DEVICE_VTABLE,
                                                         d,
                                                         NULL,
                                                         error);
    if (d->device_reg_id == 0) {
        fpc_fprintd_free(d);
        return NULL;
    }

    return d;
}

void fpc_fprintd_free(FpcFprintd *d)
{
    if (!d) {
        return;
    }
    release_claim(d);
    if (d->conn) {
        if (d->manager_reg_id) {
            g_dbus_connection_unregister_object(d->conn, d->manager_reg_id);
            d->manager_reg_id = 0;
        }
        if (d->device_reg_id) {
            g_dbus_connection_unregister_object(d->conn, d->device_reg_id);
            d->device_reg_id = 0;
        }
        g_clear_object(&d->conn);
    }
    fprintd_unref(d);
}
