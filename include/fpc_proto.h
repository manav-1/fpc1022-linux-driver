#ifndef FPC_PROTO_H
#define FPC_PROTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Supported USB identifiers (Fingerprint Cards AB - FPC1022 / Disum MoH) */
#define FPC_USB_VID           0x10A5U
#define FPC_USB_PID_9200      0x9200U
#define FPC_USB_PID_9201      0x9201U
#define FPC_USB_EP_IN         0x82U
#define FPC_USB_INTERFACE     0
#define FPC_USB_BULK_PKT_SIZE 64U

/* USB vendor control transfer bmRequestType values */
#define FPC_CTRL_REQ_OUT      0x40U
#define FPC_CTRL_REQ_IN       0xC0U

/* Vendor control command IDs (bRequest) */
#define FPC_CMD_INIT             0x01U
#define FPC_CMD_ARM              0x02U
#define FPC_CMD_ABORT            0x03U
#define FPC_CMD_TLS_INIT         0x05U
#define FPC_CMD_TLS_DATA         0x06U
#define FPC_CMD_INDICATE_S_STATE 0x08U
#define FPC_CMD_GET_IMG          0x09U
#define FPC_CMD_GET_DEAD_PIXELS  0x0AU
#define FPC_CMD_GET_TLS_KEY      0x0BU
#define FPC_CMD_GET_KPI          0x0CU
#define FPC_CMD_FINGERPRINT_OFF  0x12U
#define FPC_CMD_END_ENROL        0x13U
#define FPC_CMD_REFRESH_SENSOR   0x20U
#define FPC_CMD_GET_FW_VERSION   0x30U
#define FPC_CMD_GET_HW_UNIQUE_ID 0x31U
#define FPC_CMD_FLUSH_KEYS       0x32U
#define FPC_CMD_GET_STATE        0x50U

/* S-state values for CMD_INDICATE_S_STATE */
#define FPC_S_STATE_S0           0x0010U
#define FPC_S_STATE_SX           0x0011U

/* CMD_ARM wValue modes */
#define FPC_ARM_MODE_VERIFY      0x0001U
#define FPC_ARM_MODE_ENROLL      0x0002U

/* 4-byte command payloads for CMD_INIT / CMD_ARM */
#define FPC_OP_INIT              0x10U
#define FPC_OP_ARM_START         0x11U
#define FPC_OP_ARM_STOP          0x12U
#define FPC_OP_PAYLOAD_LEN       4U

/* Requested capacities for control IN transfers */
#define FPC_GET_STATE_REQ_LEN    72U
#define FPC_GET_TLS_KEY_REQ_LEN  1000U
#define FPC_GET_KPI_REQ_LEN      28U

/* Bulk IN / L3 event codes */
#define FPC_EVT_HELLO             0x01U
#define FPC_EVT_INIT_RESULT       0x02U
#define FPC_EVT_ARM_RESULT        0x03U
#define FPC_EVT_DEAD_PIXEL_REPORT 0x04U
#define FPC_EVT_TLS               0x05U
#define FPC_EVT_FINGER_DOWN       0x06U
#define FPC_EVT_FINGER_UP         0x07U
#define FPC_EVT_IMAGE             0x08U
#define FPC_EVT_USB_LOGS          0x09U
#define FPC_EVT_TLS_KEY           0x0AU
#define FPC_EVT_REFRESH_SENSOR    0x20U

/* Known EVT_ARM_RESULT third-field indicator value */
#define FPC_ARM_RESULT_WARN_CODE  0x64U

/* L2 outer event & L3 application message framing (big-endian u32 x 3) */
#define FPC_FRAME_HDR_LEN         12U
#define FPC_FRAME_LEN_PROBE_BYTES 8U
#define FPC_FRAME_MAX_LEN         65536U

/* Sensor image specification (FPC1022: 112x88, 8-bit grayscale row-major) */
#define FPC_IMG_WIDTH             112U
#define FPC_IMG_HEIGHT            88U
#define FPC_IMG_PIXELS            (FPC_IMG_WIDTH * FPC_IMG_HEIGHT)
#define FPC_IMG_HDR_LEN           24U /* 12B L3 header + 12B inner metadata header */
#define FPC_IMG_TOTAL_LEN         (FPC_IMG_HDR_LEN + FPC_IMG_PIXELS) /* 9880 */

/* TLS key envelope magic (little-endian u32) */
#define FPC_TLS_KEY_MAGIC         0x0DEC0DEDU
#define FPC_TLS_KEY_HDR_LEN       28U
#define FPC_TLS_PSK_MAX_LEN       32U
#define FPC_AES_BLOCK_SIZE        16U
#define FPC_SHA256_LEN            32U

/* Driver error codes */
typedef enum {
    FPC_OK = 0,
    FPC_ERR_INVALID_ARG = -1,
    FPC_ERR_NO_DEVICE = -2,
    FPC_ERR_PERMISSION = -3,
    FPC_ERR_BUSY = -4,
    FPC_ERR_TIMEOUT = -5,
    FPC_ERR_CANCELLED = -6,
    FPC_ERR_IO = -7,
    FPC_ERR_PROTO = -8,
    FPC_ERR_CRYPTO = -9,
    FPC_ERR_TLS = -10,
    FPC_ERR_NOMEM = -11,
    FPC_ERR_NOT_FOUND = -12,
    FPC_ERR_BAD_QUALITY = -13,
    FPC_ERR_NO_MATCH = -14
} FpcStatus;

const char *fpc_status_str(FpcStatus status);
const char *fpc_event_name(uint32_t code);

/* Little-endian / big-endian decode helpers */
uint32_t fpc_read_be32(const uint8_t *p);
uint32_t fpc_read_le32(const uint8_t *p);
void fpc_write_be32(uint8_t *p, uint32_t v);
void fpc_write_le32(uint8_t *p, uint32_t v);

/* Build the 4-byte payload for CMD_INIT / CMD_ARM ({op, 0x2f, 0x11, 0x17}) */
void fpc_build_op_payload(uint8_t op, uint8_t out[FPC_OP_PAYLOAD_LEN]);

/* Parsed L2 or L3 frame view (valid only during callback invocation) */
typedef struct {
    uint32_t code;
    uint32_t total_len;
    uint32_t value;
    const uint8_t *payload; /* points past the 12-byte header */
    size_t payload_len;
} FpcFrame;

typedef enum {
    FPC_STREAM_L2_EVENT = 0,
    FPC_STREAM_L3_APP = 1
} FpcStreamKind;

/* Callback returns true to continue parsing, false to stop and record error */
typedef bool (*FpcFrameCallback)(const FpcFrame *frame, void *user_data);

/* Streaming accumulator with early 8-byte length validation */
typedef struct {
    FpcStreamKind kind;
    uint8_t *buf;
    size_t len;
    size_t cap;
    bool failed;
    char error[128];
    FpcFrameCallback cb;
    void *user_data;
} FpcFrameParser;

FpcStatus fpc_parser_init(FpcFrameParser *parser,
                          FpcStreamKind kind,
                          FpcFrameCallback cb,
                          void *user_data);
void fpc_parser_reset(FpcFrameParser *parser);
void fpc_parser_free(FpcFrameParser *parser);
FpcStatus fpc_parser_feed(FpcFrameParser *parser, const uint8_t *data, size_t len);

/* Decoded raw image container (112x88, 8-bit grayscale, row-major) */
typedef struct {
    uint32_t width;
    uint32_t height;
    uint8_t pixels[FPC_IMG_PIXELS];
    uint8_t meta[12];      /* 12-byte inner header preserved from EVT_IMAGE */
    uint8_t kpi[FPC_GET_KPI_REQ_LEN];
    size_t kpi_len;
} FpcImage;

/* Validate an L3 EVT_IMAGE frame and extract its 112x88 pixel plane */
FpcStatus fpc_frame_extract_image(const FpcFrame *frame, FpcImage *out);

/* Save raw (or nearest-neighbor scaled) 8-bit grayscale image as PGM (P5) */
FpcStatus fpc_image_save_pgm(const FpcImage *img, const char *path, int scale);

/* Device metadata and firmware state */
typedef struct {
    uint16_t vid;
    uint16_t pid;
    uint16_t bcd_device;
    uint8_t bus;
    uint8_t address;
    char manufacturer[64];
    char product[64];
    char serial[64];
    uint8_t fw_version[4];
    uint8_t raw_state[FPC_GET_STATE_REQ_LEN];
    size_t raw_state_len;
    char tls_version[32];
    char tls_cipher[64];
} FpcDeviceInfo;

#ifdef __cplusplus
}
#endif

#endif /* FPC_PROTO_H */
