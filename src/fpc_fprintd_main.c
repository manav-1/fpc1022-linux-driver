#include "fpc_fprintd.h"

#include <glib-unix.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    GMainLoop *loop;
    FpcFprintdConfig cfg;
    FpcFprintd *daemon;
    bool exit_error;
} AppState;

static gboolean on_term_signal(gpointer user_data)
{
    AppState *st = user_data;
    g_main_loop_quit(st->loop);
    return G_SOURCE_REMOVE;
}

static void on_bus_acquired(GDBusConnection *conn, const gchar *name, gpointer user_data)
{
    (void)name;
    AppState *st = user_data;
    GError *err = NULL;
    st->daemon = fpc_fprintd_new(conn, &st->cfg, &err);
    if (!st->daemon) {
        fprintf(stderr, "fpc-fprintd: failed to register D-Bus objects: %s\n",
                err ? err->message : "unknown error");
        g_clear_error(&err);
        st->exit_error = true;
        g_main_loop_quit(st->loop);
    }
}

static void on_name_acquired(GDBusConnection *conn, const gchar *name, gpointer user_data)
{
    (void)conn;
    AppState *st = user_data;
    if (st->cfg.debug) {
        fprintf(stderr, "[fpc-fprintd] acquired %s (store=%s thresh=%u)\n",
                name,
                st->cfg.store_dir ? st->cfg.store_dir : FPC_FPRINTD_DEFAULT_DIR,
                st->cfg.threshold ? st->cfg.threshold : FPC_MATCH_DEFAULT_THRESH);
    }
}

static void on_name_lost(GDBusConnection *conn, const gchar *name, gpointer user_data)
{
    AppState *st = user_data;
    fprintf(stderr, "fpc-fprintd: %s D-Bus name '%s'\n",
            conn ? "lost" : "could not connect to bus for", name);
    st->exit_error = true;
    g_main_loop_quit(st->loop);
}

static int parse_u32(const char *s, uint32_t *out)
{
    if (!s || s[0] == '\0' || s[0] == '-') {
        return -1;
    }
    char *end = NULL;
    unsigned long v = strtoul(s, &end, 10);
    if (!end || *end != '\0' || v > UINT32_MAX) {
        return -1;
    }
    *out = (uint32_t)v;
    return 0;
}

static void print_usage(const char *prog)
{
    fprintf(stderr,
            "Usage: %s [options]\n"
            "\n"
            "net.reactivated.Fprint-compatible D-Bus daemon for FPC1022/Disum (10a5:9200/9201).\n"
            "\n"
            "Options:\n"
            "  --debug                Enable verbose driver and D-Bus logs\n"
            "  --store <dir>          Template store directory (default: %s)\n"
            "  --threshold <n>        Match threshold (default: %u)\n"
            "  --timeout <ms>         Finger wait timeout (default: 0 = unlimited)\n"
            "  --stages <1-8>         Enrollment presses per finger (default: %u)\n"
            "  --session              Connect to session bus instead of system bus\n"
            "  --help                 Show this help\n",
            prog,
            FPC_FPRINTD_DEFAULT_DIR,
            FPC_MATCH_DEFAULT_THRESH,
            FPC_FPRINTD_ENROLL_STAGES);
}

int main(int argc, char **argv)
{
    AppState st;
    memset(&st, 0, sizeof(st));
    bool use_session = false;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--debug") == 0) {
            st.cfg.debug = true;
        } else if (strcmp(argv[i], "--session") == 0) {
            use_session = true;
        } else if (strcmp(argv[i], "--help") == 0) {
            print_usage(argv[0]);
            return 0;
        } else if (strcmp(argv[i], "--store") == 0 && i + 1 < argc) {
            st.cfg.store_dir = argv[++i];
        } else if (strcmp(argv[i], "--threshold") == 0 && i + 1 < argc) {
            if (parse_u32(argv[++i], &st.cfg.threshold) != 0 || st.cfg.threshold == 0) {
                fprintf(stderr, "Invalid --threshold value\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--timeout") == 0 && i + 1 < argc) {
            if (parse_u32(argv[++i], &st.cfg.finger_timeout_ms) != 0) {
                fprintf(stderr, "Invalid --timeout value\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--stages") == 0 && i + 1 < argc) {
            if (parse_u32(argv[++i], &st.cfg.enroll_stages) != 0 ||
                st.cfg.enroll_stages < 1 || st.cfg.enroll_stages > FPC_MATCH_MAX_SAMPLES) {
                fprintf(stderr, "Invalid --stages value (expected 1..%u)\n",
                        FPC_MATCH_MAX_SAMPLES);
                return 2;
            }
        } else {
            fprintf(stderr, "Unknown or incomplete option: %s\n", argv[i]);
            print_usage(argv[0]);
            return 2;
        }
    }

    st.loop = g_main_loop_new(NULL, FALSE);
    guint sigint_id = g_unix_signal_add(SIGINT, on_term_signal, &st);
    guint sigterm_id = g_unix_signal_add(SIGTERM, on_term_signal, &st);

    guint owner_id = g_bus_own_name(use_session ? G_BUS_TYPE_SESSION : G_BUS_TYPE_SYSTEM,
                                    FPC_FPRINTD_BUS_NAME,
                                    G_BUS_NAME_OWNER_FLAGS_NONE,
                                    on_bus_acquired,
                                    on_name_acquired,
                                    on_name_lost,
                                    &st,
                                    NULL);

    g_main_loop_run(st.loop);

    g_bus_unown_name(owner_id);
    g_source_remove(sigint_id);
    g_source_remove(sigterm_id);
    fpc_fprintd_free(st.daemon);
    g_main_loop_unref(st.loop);
    return st.exit_error ? 1 : 0;
}
