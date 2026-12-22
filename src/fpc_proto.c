#include "fpc_proto.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

const char *fpc_status_str(FpcStatus status)
{
    switch (status) {
    case FPC_OK:
        return "ok";
    case FPC_ERR_INVALID_ARG:
        return "invalid argument";
    case FPC_ERR_NO_DEVICE:
        return "device not found or disconnected";
    case FPC_ERR_PERMISSION:
        return "permission denied (check udev rules or run with sudo)";
    case FPC_ERR_BUSY:
        return "device busy";
    case FPC_ERR_TIMEOUT:
        return "timed out";
    case FPC_ERR_CANCELLED:
        return "cancelled";
    case FPC_ERR_IO:
        return "USB I/O error";
    case FPC_ERR_PROTO:
        return "protocol error";
    case FPC_ERR_CRYPTO:
        return "key envelope verification or decryption failed";
    case FPC_ERR_TLS:
        return "TLS handshake or record error";
    case FPC_ERR_NOMEM:
        return "out of memory";
    case FPC_ERR_NOT_FOUND:
        return "not found";
    case FPC_ERR_BAD_QUALITY:
        return "image quality too low";
    case FPC_ERR_NO_MATCH:
        return "fingerprint did not match";
    default:
        return "unknown error";
    }
}

const char *fpc_event_name(uint32_t code)
{
    switch (code) {
    case FPC_EVT_HELLO:
        return "EVT_HELLO";
    case FPC_EVT_INIT_RESULT:
        return "EVT_INIT_RESULT";
    case FPC_EVT_ARM_RESULT:
        return "EVT_ARM_RESULT";
    case FPC_EVT_DEAD_PIXEL_REPORT:
        return "EVT_DEAD_PIXEL_REPORT";
    case FPC_EVT_TLS:
        return "EVT_TLS";
    case FPC_EVT_FINGER_DOWN:
        return "EVT_FINGER_DOWN";
    case FPC_EVT_FINGER_UP:
        return "EVT_FINGER_UP";
    case FPC_EVT_IMAGE:
        return "EVT_IMAGE";
    case FPC_EVT_USB_LOGS:
        return "EVT_USB_LOGS";
    case FPC_EVT_TLS_KEY:
        return "EVT_TLS_KEY";
    case FPC_EVT_REFRESH_SENSOR:
        return "EVT_REFRESH_SENSOR";
    default:
        return "EVT_UNKNOWN";
    }
}

uint32_t fpc_read_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) |
           ((uint32_t)p[3]);
}

uint32_t fpc_read_le32(const uint8_t *p)
{
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

void fpc_write_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)((v >> 24) & 0xFFU);
    p[1] = (uint8_t)((v >> 16) & 0xFFU);
    p[2] = (uint8_t)((v >> 8) & 0xFFU);
    p[3] = (uint8_t)(v & 0xFFU);
}

void fpc_write_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

void fpc_build_op_payload(uint8_t op, uint8_t out[FPC_OP_PAYLOAD_LEN])
{
    out[0] = op;
    out[1] = 0x2FU;
    out[2] = 0x11U;
    out[3] = 0x17U;
}

FpcStatus fpc_parser_init(FpcFrameParser *parser,
                          FpcStreamKind kind,
                          FpcFrameCallback cb,
                          void *user_data)
{
    if (!parser || !cb) {
        return FPC_ERR_INVALID_ARG;
    }

    memset(parser, 0, sizeof(*parser));
    parser->kind = kind;
    parser->cb = cb;
    parser->user_data = user_data;
    parser->cap = 4096U;
    parser->buf = malloc(parser->cap);
    if (!parser->buf) {
        parser->cap = 0;
        return FPC_ERR_NOMEM;
    }
    return FPC_OK;
}

void fpc_parser_reset(FpcFrameParser *parser)
{
    if (!parser) {
        return;
    }
    parser->len = 0;
    parser->failed = false;
    parser->error[0] = '\0';
}

void fpc_parser_free(FpcFrameParser *parser)
{
    if (!parser) {
        return;
    }
    free(parser->buf);
    memset(parser, 0, sizeof(*parser));
}

static FpcStatus parser_reserve(FpcFrameParser *parser, size_t needed)
{
    if (needed <= parser->cap) {
        return FPC_OK;
    }
    if (needed > FPC_FRAME_MAX_LEN * 2U) {
        return FPC_ERR_PROTO;
    }
    size_t new_cap = parser->cap ? parser->cap : 4096U;
    while (new_cap < needed) {
        if (new_cap > FPC_FRAME_MAX_LEN * 2U) {
            new_cap = needed;
            break;
        }
        new_cap *= 2U;
    }
    uint8_t *nb = realloc(parser->buf, new_cap);
    if (!nb) {
        return FPC_ERR_NOMEM;
    }
    parser->buf = nb;
    parser->cap = new_cap;
    return FPC_OK;
}

FpcStatus fpc_parser_feed(FpcFrameParser *parser, const uint8_t *data, size_t len)
{
    if (!parser || !parser->cb) {
        return FPC_ERR_INVALID_ARG;
    }
    if (parser->failed) {
        return FPC_ERR_PROTO;
    }
    if (len == 0) {
        /* ZLP or empty completion: valid no-op, preserve partial frame */
        return FPC_OK;
    }
    if (!data) {
        return FPC_ERR_INVALID_ARG;
    }
    if (len > (size_t)FPC_FRAME_MAX_LEN * 2U || parser->len > (size_t)FPC_FRAME_MAX_LEN * 2U - len) {
        parser->failed = true;
        snprintf(parser->error, sizeof(parser->error), "stream buffer limit exceeded");
        return FPC_ERR_PROTO;
    }

    FpcStatus st = parser_reserve(parser, parser->len + len);
    if (st != FPC_OK) {
        parser->failed = true;
        snprintf(parser->error, sizeof(parser->error), "buffer allocation failed");
        return st;
    }

    memcpy(parser->buf + parser->len, data, len);
    parser->len += len;

    size_t consumed = 0;
    while (parser->len - consumed >= FPC_FRAME_LEN_PROBE_BYTES) {
        const uint8_t *fp = parser->buf + consumed;
        uint32_t total_len = fpc_read_be32(fp + 4);

        if (total_len < FPC_FRAME_HDR_LEN || total_len > FPC_FRAME_MAX_LEN) {
            parser->failed = true;
            snprintf(parser->error, sizeof(parser->error),
                     "invalid %s frame length %u",
                     parser->kind == FPC_STREAM_L2_EVENT ? "L2" : "L3",
                     total_len);
            if (consumed > 0) {
                memmove(parser->buf, parser->buf + consumed, parser->len - consumed);
                parser->len -= consumed;
            }
            return FPC_ERR_PROTO;
        }

        if (parser->len - consumed < total_len) {
            break;
        }

        FpcFrame frame;
        frame.code = fpc_read_be32(fp);
        frame.total_len = total_len;
        frame.value = fpc_read_be32(fp + 8);
        frame.payload = fp + FPC_FRAME_HDR_LEN;
        frame.payload_len = total_len - FPC_FRAME_HDR_LEN;

        bool cont = parser->cb(&frame, parser->user_data);
        consumed += total_len;

        if (!cont) {
            parser->failed = true;
            snprintf(parser->error, sizeof(parser->error), "frame rejected by callback");
            if (consumed > 0) {
                memmove(parser->buf, parser->buf + consumed, parser->len - consumed);
                parser->len -= consumed;
            }
            return FPC_ERR_PROTO;
        }
    }

    if (consumed > 0) {
        size_t rem = parser->len - consumed;
        if (rem > 0) {
            memmove(parser->buf, parser->buf + consumed, rem);
        }
        parser->len = rem;
    }

    return FPC_OK;
}

FpcStatus fpc_frame_extract_image(const FpcFrame *frame, FpcImage *out)
{
    if (!frame || !out) {
        return FPC_ERR_INVALID_ARG;
    }
    if (frame->code != FPC_EVT_IMAGE) {
        return FPC_ERR_PROTO;
    }
    if (frame->total_len != FPC_IMG_TOTAL_LEN ||
        frame->payload_len != FPC_IMG_TOTAL_LEN - FPC_FRAME_HDR_LEN) {
        return FPC_ERR_PROTO;
    }

    memset(out, 0, sizeof(*out));
    out->width = FPC_IMG_WIDTH;
    out->height = FPC_IMG_HEIGHT;
    /* First 12 bytes of payload are the inner image metadata header */
    memcpy(out->meta, frame->payload, 12);
    /* Followed directly by 112x88 8-bit grayscale pixels, row-major */
    memcpy(out->pixels, frame->payload + 12, FPC_IMG_PIXELS);
    return FPC_OK;
}

FpcStatus fpc_image_save_pgm(const FpcImage *img, const char *path, int scale)
{
    if (!img || !path || img->width == 0 || img->height == 0) {
        return FPC_ERR_INVALID_ARG;
    }
    if (scale < 1) {
        scale = 1;
    }
    if (scale > 8) {
        return FPC_ERR_INVALID_ARG;
    }

    uint32_t out_w = img->width * (uint32_t)scale;
    uint32_t out_h = img->height * (uint32_t)scale;

    FILE *fp = fopen(path, "wb");
    if (!fp) {
        return errno == EACCES ? FPC_ERR_PERMISSION : FPC_ERR_IO;
    }

    if (fprintf(fp, "P5\n%u %u\n255\n", out_w, out_h) < 0) {
        fclose(fp);
        return FPC_ERR_IO;
    }

    if (scale == 1) {
        if (fwrite(img->pixels, 1, (size_t)img->width * img->height, fp) !=
            (size_t)img->width * img->height) {
            fclose(fp);
            return FPC_ERR_IO;
        }
    } else {
        uint8_t *row = malloc(out_w);
        if (!row) {
            fclose(fp);
            return FPC_ERR_NOMEM;
        }
        for (uint32_t y = 0; y < img->height; y++) {
            for (uint32_t x = 0; x < img->width; x++) {
                uint8_t px = img->pixels[y * img->width + x];
                for (int sx = 0; sx < scale; sx++) {
                    row[x * (uint32_t)scale + (uint32_t)sx] = px;
                }
            }
            for (int sy = 0; sy < scale; sy++) {
                if (fwrite(row, 1, out_w, fp) != out_w) {
                    free(row);
                    fclose(fp);
                    return FPC_ERR_IO;
                }
            }
        }
        free(row);
    }

    if (fclose(fp) != 0) {
        return FPC_ERR_IO;
    }
    return FPC_OK;
}
