#include "fpc_driver.h"
#include "fpc_match.h"

#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile int g_cancel = 0;

static void handle_sigint(int sig)
{
    (void)sig;
    g_cancel = 1;
}

static void on_finger(bool present, void *ctx)
{
    (void)ctx;
    if (present) {
        fprintf(stderr, "Finger detected — capturing...\n");
    } else {
        fprintf(stderr, "Lift finger.\n");
    }
}

static void print_usage(const char *prog)
{
    fprintf(stderr,
            "Usage: %s [options] <command> [args]\n"
            "\n"
            "Commands:\n"
            "  info                      Open sensor, run TLS-PSK handshake, print info\n"
            "  capture <out.pgm>         Capture one 112x88 grayscale scan to PGM\n"
            "  enroll <name>             Capture samples and store fingerprint template\n"
            "  verify <name>             Verify one press against enrolled template\n"
            "  identify                  Identify one press across all enrolled templates\n"
            "  list                      List enrolled templates\n"
            "  delete <name>             Delete an enrolled template\n"
            "\n"
            "Options:\n"
            "  --debug                   Verbose USB / protocol / TLS trace\n"
            "  --timeout <ms>            Finger-wait timeout (default: 30000; 0=wait forever)\n"
            "  --scale <1-8>             PGM nearest-neighbor scale for capture (default: 1)\n"
            "  --samples <1-8>           Number of presses for enroll (default: 5)\n"
            "  --threshold <n>           Match threshold for verify/identify (default: %u)\n"
            "  --store <dir>             Template storage directory override\n"
            "  --kpi                     Also fetch 28-byte KPI diagnostics after capture\n",
            prog, FPC_MATCH_DEFAULT_THRESH);
}

static void print_info(const FpcDeviceInfo *info)
{
    printf("USB Device:   %04x:%04x (bcdDevice %04x, bus %u addr %u)\n",
           info->vid, info->pid, info->bcd_device, info->bus, info->address);
    printf("Manufacturer: %s\n", info->manufacturer[0] ? info->manufacturer : "(none)");
    printf("Product:      %s\n", info->product[0] ? info->product : "(none)");
    printf("Serial:       %s\n", info->serial[0] ? info->serial : "(none)");
    if (info->raw_state_len >= 4) {
        printf("Firmware:     %u.%u.%u.%u (%zu state bytes)\n",
               info->fw_version[0], info->fw_version[1],
               info->fw_version[2], info->fw_version[3],
               info->raw_state_len);
    }
    printf("TLS Channel:  %s / %s\n", info->tls_version, info->tls_cipher);
}

static int parse_u32_arg(const char *s, uint32_t *out)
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

int main(int argc, char **argv)
{
    bool debug = false;
    bool fetch_kpi = false;
    uint32_t timeout_ms = 30000U;
    uint32_t scale = 1U;
    uint32_t samples = 5U;
    uint32_t threshold = FPC_MATCH_DEFAULT_THRESH;
    const char *store_override = NULL;

    int argi = 1;
    while (argi < argc && strncmp(argv[argi], "--", 2) == 0) {
        const char *opt = argv[argi++];
        if (strcmp(opt, "--debug") == 0) {
            debug = true;
        } else if (strcmp(opt, "--kpi") == 0) {
            fetch_kpi = true;
        } else if (strcmp(opt, "--help") == 0) {
            print_usage(argv[0]);
            return 0;
        } else if (strcmp(opt, "--timeout") == 0 && argi < argc) {
            if (parse_u32_arg(argv[argi++], &timeout_ms) != 0) {
                fprintf(stderr, "Invalid --timeout value\n");
                return 2;
            }
        } else if (strcmp(opt, "--scale") == 0 && argi < argc) {
            if (parse_u32_arg(argv[argi++], &scale) != 0 || scale < 1 || scale > 8) {
                fprintf(stderr, "Invalid --scale value (expected 1..8)\n");
                return 2;
            }
        } else if (strcmp(opt, "--samples") == 0 && argi < argc) {
            if (parse_u32_arg(argv[argi++], &samples) != 0 ||
                samples < 1 || samples > FPC_MATCH_MAX_SAMPLES) {
                fprintf(stderr, "Invalid --samples value (expected 1..%u)\n",
                        FPC_MATCH_MAX_SAMPLES);
                return 2;
            }
        } else if (strcmp(opt, "--threshold") == 0 && argi < argc) {
            if (parse_u32_arg(argv[argi++], &threshold) != 0 || threshold == 0) {
                fprintf(stderr, "Invalid --threshold value\n");
                return 2;
            }
        } else if (strcmp(opt, "--store") == 0 && argi < argc) {
            store_override = argv[argi++];
        } else {
            fprintf(stderr, "Unknown or incomplete option: %s\n", opt);
            print_usage(argv[0]);
            return 2;
        }
    }

    if (argi >= argc) {
        print_usage(argv[0]);
        return 2;
    }

    const char *cmd = argv[argi++];
    char store_dir[512];
    if (store_override) {
        snprintf(store_dir, sizeof(store_dir), "%s", store_override);
    } else if (fpc_default_store_dir(store_dir, sizeof(store_dir)) != FPC_OK) {
        snprintf(store_dir, sizeof(store_dir), "./templates");
    }

    /* Commands that do not require hardware access */
    if (strcmp(cmd, "list") == 0) {
        char names[64][FPC_MATCH_NAME_MAX];
        size_t count = 0;
        FpcStatus st = fpc_template_list(store_dir, names, 64, &count);
        if (st != FPC_OK) {
            fprintf(stderr, "list failed: %s\n", fpc_status_str(st));
            return 1;
        }
        if (count == 0) {
            printf("No templates enrolled in %s\n", store_dir);
        } else {
            for (size_t i = 0; i < count && i < 64; i++) {
                printf("%s\n", names[i]);
            }
        }
        return 0;
    }

    if (strcmp(cmd, "delete") == 0) {
        if (argi >= argc) {
            fprintf(stderr, "delete requires a template name\n");
            return 2;
        }
        FpcStatus st = fpc_template_delete(store_dir, argv[argi]);
        if (st != FPC_OK) {
            fprintf(stderr, "delete failed: %s\n", fpc_status_str(st));
            return 1;
        }
        printf("Deleted template '%s'\n", argv[argi]);
        return 0;
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = handle_sigint;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    FpcConfig cfg = {
        .debug = debug,
        .fetch_kpi = fetch_kpi,
    };

    FpcDevice *dev = NULL;
    FpcStatus st = fpc_open(&cfg, &dev);
    if (st != FPC_OK) {
        fprintf(stderr, "Failed to open FPC sensor: %s\n", fpc_status_str(st));
        return 1;
    }

    int exit_code = 0;

    if (strcmp(cmd, "info") == 0) {
        print_info(fpc_get_info(dev));
    } else if (strcmp(cmd, "capture") == 0) {
        if (argi >= argc) {
            fprintf(stderr, "capture requires an output PGM path\n");
            exit_code = 2;
            goto cleanup;
        }
        const char *out_path = argv[argi];
        FpcImage img;
        fprintf(stderr, "Place your finger on the sensor...\n");
        st = fpc_capture(dev, false, timeout_ms, &g_cancel, on_finger, NULL, &img);
        if (st != FPC_OK) {
            fprintf(stderr, "capture failed: %s\n", fpc_status_str(st));
            exit_code = 1;
            goto cleanup;
        }
        FpcFeatureSet fs;
        FpcQuality q;
        (void)fpc_match_extract(&img, &fs, &q);
        st = fpc_image_save_pgm(&img, out_path, (int)scale);
        if (st != FPC_OK) {
            fprintf(stderr, "failed to save %s: %s\n", out_path, fpc_status_str(st));
            exit_code = 1;
            goto cleanup;
        }
        printf("Saved %ux%u image (scale %ux) to %s\n",
               img.width, img.height, scale, out_path);
        printf("Quality: mean=%.1f stddev=%.1f grad=%.1f range=[%u,%u] keypoints=%u\n",
               q.mean, q.stddev, q.grad_energy, q.min_val, q.max_val, q.keypoints);
        if (img.kpi_len > 0) {
            printf("KPI (%zu bytes):", img.kpi_len);
            for (size_t i = 0; i < img.kpi_len; i++) {
                printf(" %02x", img.kpi[i]);
            }
            printf("\n");
        }
    } else if (strcmp(cmd, "enroll") == 0) {
        if (argi >= argc) {
            fprintf(stderr, "enroll requires a template name\n");
            exit_code = 2;
            goto cleanup;
        }
        const char *name = argv[argi];
        FpcTemplate tmpl;
        st = fpc_template_init(&tmpl, name);
        if (st != FPC_OK) {
            fprintf(stderr, "invalid template name '%s'\n", name);
            exit_code = 2;
            goto cleanup;
        }
        for (uint32_t i = 0; i < samples; ) {
            FpcImage img;
            fprintf(stderr, "[%u/%u] Place your finger on the sensor...\n", i + 1, samples);
            st = fpc_capture(dev, true, timeout_ms, &g_cancel, on_finger, NULL, &img);
            if (st != FPC_OK) {
                fprintf(stderr, "capture failed: %s\n", fpc_status_str(st));
                exit_code = 1;
                goto cleanup;
            }
            FpcFeatureSet fs;
            FpcQuality q;
            st = fpc_match_extract(&img, &fs, &q);
            if (st != FPC_OK) {
                fprintf(stderr, "Poor scan quality (stddev=%.1f grad=%.1f kp=%u); please try again.\n",
                        q.stddev, q.grad_energy, q.keypoints);
                continue;
            }
            (void)fpc_template_add_sample(&tmpl, &fs);
            printf("Sample %u/%u accepted (keypoints=%u stddev=%.1f)\n",
                   i + 1, samples, q.keypoints, q.stddev);
            i++;
        }
        (void)fpc_end_enroll(dev);
        st = fpc_template_save(&tmpl, store_dir);
        if (st != FPC_OK) {
            fprintf(stderr, "failed to save template: %s\n", fpc_status_str(st));
            exit_code = 1;
            goto cleanup;
        }
        printf("Enrolled '%s' (%u samples) in %s\n", name, tmpl.sample_count, store_dir);
    } else if (strcmp(cmd, "verify") == 0) {
        if (argi >= argc) {
            fprintf(stderr, "verify requires a template name\n");
            exit_code = 2;
            goto cleanup;
        }
        const char *name = argv[argi];
        FpcTemplate tmpl;
        st = fpc_template_load(store_dir, name, &tmpl);
        if (st != FPC_OK) {
            fprintf(stderr, "failed to load template '%s': %s\n", name, fpc_status_str(st));
            exit_code = 1;
            goto cleanup;
        }
        FpcImage img;
        fprintf(stderr, "Place your finger on the sensor to verify '%s'...\n", name);
        st = fpc_capture(dev, false, timeout_ms, &g_cancel, on_finger, NULL, &img);
        if (st != FPC_OK) {
            fprintf(stderr, "capture failed: %s\n", fpc_status_str(st));
            exit_code = 1;
            goto cleanup;
        }
        FpcFeatureSet fs;
        FpcQuality q;
        st = fpc_match_extract(&img, &fs, &q);
        if (st != FPC_OK) {
            fprintf(stderr, "Poor scan quality (stddev=%.1f kp=%u)\n", q.stddev, q.keypoints);
            exit_code = 1;
            goto cleanup;
        }
        FpcMatchResult res;
        bool matched = false;
        (void)fpc_match_template(&fs, &tmpl, threshold, &res, &matched);
        printf("%s (inliers=%u, ratio_matches=%u, threshold=%u, best_sample=%d)\n",
               matched ? "MATCH" : "NO MATCH",
               res.consistent_inliers, res.ratio_matches, threshold, res.best_sample_index);
        exit_code = matched ? 0 : 1;
    } else if (strcmp(cmd, "identify") == 0) {
        char names[64][FPC_MATCH_NAME_MAX];
        size_t count = 0;
        st = fpc_template_list(store_dir, names, 64, &count);
        if (st != FPC_OK || count == 0) {
            fprintf(stderr, "No templates available in %s\n", store_dir);
            exit_code = 1;
            goto cleanup;
        }
        FpcImage img;
        fprintf(stderr, "Place your finger on the sensor to identify...\n");
        st = fpc_capture(dev, false, timeout_ms, &g_cancel, on_finger, NULL, &img);
        if (st != FPC_OK) {
            fprintf(stderr, "capture failed: %s\n", fpc_status_str(st));
            exit_code = 1;
            goto cleanup;
        }
        FpcFeatureSet fs;
        FpcQuality q;
        st = fpc_match_extract(&img, &fs, &q);
        if (st != FPC_OK) {
            fprintf(stderr, "Poor scan quality (stddev=%.1f kp=%u)\n", q.stddev, q.keypoints);
            exit_code = 1;
            goto cleanup;
        }
        char best_name[FPC_MATCH_NAME_MAX] = "";
        FpcMatchResult best_res = { 0, 0, -1 };
        for (size_t i = 0; i < count && i < 64; i++) {
            FpcTemplate tmpl;
            if (fpc_template_load(store_dir, names[i], &tmpl) != FPC_OK) {
                continue;
            }
            FpcMatchResult cur;
            bool m = false;
            (void)fpc_match_template(&fs, &tmpl, threshold, &cur, &m);
            if (cur.consistent_inliers > best_res.consistent_inliers) {
                best_res = cur;
                snprintf(best_name, sizeof(best_name), "%s", names[i]);
            }
        }
        bool matched = (best_res.consistent_inliers >= threshold && best_name[0] != '\0');
        printf("%s%s (inliers=%u, ratio_matches=%u, threshold=%u)\n",
               matched ? "MATCH: " : "NO MATCH",
               matched ? best_name : "",
               best_res.consistent_inliers, best_res.ratio_matches, threshold);
        exit_code = matched ? 0 : 1;
    } else {
        fprintf(stderr, "Unknown command: %s\n", cmd);
        print_usage(argv[0]);
        exit_code = 2;
    }

cleanup:
    fpc_close(dev);
    return exit_code;
}
