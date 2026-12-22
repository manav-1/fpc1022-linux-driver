#include "fpc_match.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

#define UPSCALE_FACTOR     2U
#define WORK_W             (FPC_IMG_WIDTH * UPSCALE_FACTOR)   /* 224 */
#define WORK_H             (FPC_IMG_HEIGHT * UPSCALE_FACTOR)  /* 176 */
#define WORK_PIXELS        (WORK_W * WORK_H)
#define KP_BORDER          14U
#define ORIENT_BINS        36
#define DESC_GRID          4
#define DESC_OBINS         8
#define DESC_CELL_PX       4.0f
#define LOWE_RATIO_SQ      (0.78f * 0.78f)
#define GEOM_MIN_DIST      12.0f
#define GEOM_DIST_TOL      0.16f
#define GEOM_DIST_ABS_TOL  4.0f
#define GEOM_ANGLE_TOL_RAD 0.35f

#define TMPL_MAGIC         0x31545046U /* "FPT1" */
#define TMPL_VERSION       1U

static float clampf(float v, float lo, float hi)
{
    if (v < lo) return lo;
    if (v > hi) return hi;
    return v;
}

static float wrap_angle(float a)
{
    while (a > (float)M_PI)  a -= 2.0f * (float)M_PI;
    while (a < -(float)M_PI) a += 2.0f * (float)M_PI;
    return a;
}

/* Bilinear 2x upscale of 112x88 -> 224x176 into float [0, 1] */
static void upscale_2x_bilinear(const uint8_t *src, float *dst)
{
    for (uint32_t y = 0; y < WORK_H; y++) {
        float sy = ((float)y + 0.5f) * 0.5f - 0.5f;
        sy = clampf(sy, 0.0f, (float)(FPC_IMG_HEIGHT - 1));
        uint32_t y0 = (uint32_t)floorf(sy);
        uint32_t y1 = y0 + 1 < FPC_IMG_HEIGHT ? y0 + 1 : y0;
        float fy = sy - (float)y0;

        for (uint32_t x = 0; x < WORK_W; x++) {
            float sx = ((float)x + 0.5f) * 0.5f - 0.5f;
            sx = clampf(sx, 0.0f, (float)(FPC_IMG_WIDTH - 1));
            uint32_t x0 = (uint32_t)floorf(sx);
            uint32_t x1 = x0 + 1 < FPC_IMG_WIDTH ? x0 + 1 : x0;
            float fx = sx - (float)x0;

            float p00 = (float)src[y0 * FPC_IMG_WIDTH + x0];
            float p10 = (float)src[y0 * FPC_IMG_WIDTH + x1];
            float p01 = (float)src[y1 * FPC_IMG_WIDTH + x0];
            float p11 = (float)src[y1 * FPC_IMG_WIDTH + x1];

            float top = p00 + fx * (p10 - p00);
            float bot = p01 + fx * (p11 - p01);
            dst[y * WORK_W + x] = (top + fy * (bot - top)) / 255.0f;
        }
    }
}

/* Separable 3x3 Gaussian blur [1 2 1] / 4 */
static void gaussian_blur_3x3(const float *src, float *dst, float *tmp)
{
    for (uint32_t y = 0; y < WORK_H; y++) {
        for (uint32_t x = 0; x < WORK_W; x++) {
            uint32_t xm = x > 0 ? x - 1 : 0;
            uint32_t xp = x + 1 < WORK_W ? x + 1 : WORK_W - 1;
            tmp[y * WORK_W + x] =
                0.25f * src[y * WORK_W + xm] +
                0.50f * src[y * WORK_W + x] +
                0.25f * src[y * WORK_W + xp];
        }
    }
    for (uint32_t y = 0; y < WORK_H; y++) {
        uint32_t ym = y > 0 ? y - 1 : 0;
        uint32_t yp = y + 1 < WORK_H ? y + 1 : WORK_H - 1;
        for (uint32_t x = 0; x < WORK_W; x++) {
            dst[y * WORK_W + x] =
                0.25f * tmp[ym * WORK_W + x] +
                0.50f * tmp[y * WORK_W + x] +
                0.25f * tmp[yp * WORK_W + x];
        }
    }
}

/* Zero-mean / unit-variance local normalization (17x17 box via integral image) */
static void local_normalize(const float *src, float *dst)
{
    const uint32_t iw = WORK_W + 1;
    const uint32_t ih = WORK_H + 1;
    double *sum1 = calloc((size_t)iw * ih, sizeof(double));
    double *sum2 = calloc((size_t)iw * ih, sizeof(double));
    if (!sum1 || !sum2) {
        free(sum1);
        free(sum2);
        memcpy(dst, src, WORK_PIXELS * sizeof(float));
        return;
    }

    for (uint32_t y = 0; y < WORK_H; y++) {
        double r1 = 0.0, r2 = 0.0;
        for (uint32_t x = 0; x < WORK_W; x++) {
            double v = src[y * WORK_W + x];
            r1 += v;
            r2 += v * v;
            sum1[(y + 1) * iw + (x + 1)] = sum1[y * iw + (x + 1)] + r1;
            sum2[(y + 1) * iw + (x + 1)] = sum2[y * iw + (x + 1)] + r2;
        }
    }

    const int rad = 8;
    for (uint32_t y = 0; y < WORK_H; y++) {
        uint32_t y0 = (int)y > rad ? y - (uint32_t)rad : 0;
        uint32_t y1 = y + (uint32_t)rad + 1 < WORK_H ? y + (uint32_t)rad + 1 : WORK_H;
        for (uint32_t x = 0; x < WORK_W; x++) {
            uint32_t x0 = (int)x > rad ? x - (uint32_t)rad : 0;
            uint32_t x1 = x + (uint32_t)rad + 1 < WORK_W ? x + (uint32_t)rad + 1 : WORK_W;
            double area = (double)((y1 - y0) * (x1 - x0));
            double s1 = sum1[y1 * iw + x1] - sum1[y0 * iw + x1] -
                        sum1[y1 * iw + x0] + sum1[y0 * iw + x0];
            double s2 = sum2[y1 * iw + x1] - sum2[y0 * iw + x1] -
                        sum2[y1 * iw + x0] + sum2[y0 * iw + x0];
            double mean = s1 / area;
            double var = (s2 / area) - mean * mean;
            if (var < 1e-4) var = 1e-4;
            dst[y * WORK_W + x] = (float)((src[y * WORK_W + x] - mean) / sqrt(var));
        }
    }

    free(sum1);
    free(sum2);
}

static int cmp_kp_desc(const void *a, const void *b)
{
    const FpcKeypoint *ka = a;
    const FpcKeypoint *kb = b;
    if (kb->response > ka->response) return 1;
    if (kb->response < ka->response) return -1;
    return 0;
}

static float compute_dominant_angle(const float *mag, const float *ang,
                                    uint32_t cx, uint32_t cy)
{
    float hist[ORIENT_BINS];
    memset(hist, 0, sizeof(hist));
    const int rad = 7;
    const float inv_2sig2 = 1.0f / (2.0f * 3.5f * 3.5f);

    for (int dy = -rad; dy <= rad; dy++) {
        int y = (int)cy + dy;
        if (y < 1 || y >= (int)WORK_H - 1) continue;
        for (int dx = -rad; dx <= rad; dx++) {
            int x = (int)cx + dx;
            if (x < 1 || x >= (int)WORK_W - 1) continue;
            float w = expf(-(float)(dx * dx + dy * dy) * inv_2sig2);
            size_t idx = (size_t)y * WORK_W + (size_t)x;
            float m = mag[idx] * w;
            float norm_a = (ang[idx] + (float)M_PI) / (2.0f * (float)M_PI);
            int bin = (int)floorf(norm_a * ORIENT_BINS) % ORIENT_BINS;
            if (bin < 0) bin += ORIENT_BINS;
            hist[bin] += m;
        }
    }

    /* Circular 3-tap smoothing */
    float sm[ORIENT_BINS];
    for (int i = 0; i < ORIENT_BINS; i++) {
        sm[i] = 0.25f * hist[(i + ORIENT_BINS - 1) % ORIENT_BINS] +
                0.50f * hist[i] +
                0.25f * hist[(i + 1) % ORIENT_BINS];
    }

    int best = 0;
    for (int i = 1; i < ORIENT_BINS; i++) {
        if (sm[i] > sm[best]) {
            best = i;
        }
    }
    /* Parabolic sub-bin refinement */
    float prev = sm[(best + ORIENT_BINS - 1) % ORIENT_BINS];
    float curr = sm[best];
    float next = sm[(best + 1) % ORIENT_BINS];
    float denom = prev - 2.0f * curr + next;
    float shift = (fabsf(denom) > 1e-6f) ? 0.5f * (prev - next) / denom : 0.0f;
    float peak = (float)best + 0.5f + clampf(shift, -0.5f, 0.5f);
    return wrap_angle((peak / (float)ORIENT_BINS) * 2.0f * (float)M_PI - (float)M_PI);
}

static void compute_sift_desc(const float *mag, const float *ang, FpcKeypoint *kp)
{
    memset(kp->desc, 0, sizeof(kp->desc));
    float cos_t = cosf(-kp->angle);
    float sin_t = sinf(-kp->angle);
    float half_patch = 0.5f * DESC_GRID * DESC_CELL_PX;
    int rad = (int)ceilf(half_patch * 1.4142136f) + 1;
    float sigma = 0.5f * DESC_GRID * DESC_CELL_PX;
    float inv_2sig2 = 1.0f / (2.0f * sigma * sigma);

    for (int dy = -rad; dy <= rad; dy++) {
        int y = (int)kp->y + dy;
        if (y < 1 || y >= (int)WORK_H - 1) continue;
        for (int dx = -rad; dx <= rad; dx++) {
            int x = (int)kp->x + dx;
            if (x < 1 || x >= (int)WORK_W - 1) continue;

            float rx = (float)dx * cos_t - (float)dy * sin_t;
            float ry = (float)dx * sin_t + (float)dy * cos_t;

            float gx = rx / DESC_CELL_PX + (float)DESC_GRID * 0.5f - 0.5f;
            float gy = ry / DESC_CELL_PX + (float)DESC_GRID * 0.5f - 0.5f;
            if (gx <= -1.0f || gx >= (float)DESC_GRID ||
                gy <= -1.0f || gy >= (float)DESC_GRID) {
                continue;
            }

            size_t idx = (size_t)y * WORK_W + (size_t)x;
            float rel_a = wrap_angle(ang[idx] - kp->angle);
            float ob = ((rel_a + (float)M_PI) / (2.0f * (float)M_PI)) * (float)DESC_OBINS;
            float w = mag[idx] * expf(-(rx * rx + ry * ry) * inv_2sig2);

            int x0 = (int)floorf(gx);
            int y0 = (int)floorf(gy);
            int o0 = (int)floorf(ob);
            float fx = gx - (float)x0;
            float fy = gy - (float)y0;
            float fo = ob - (float)o0;

            for (int iy = 0; iy <= 1; iy++) {
                int cy = y0 + iy;
                if (cy < 0 || cy >= DESC_GRID) continue;
                float wy = (iy == 0) ? (1.0f - fy) : fy;
                for (int ix = 0; ix <= 1; ix++) {
                    int cx = x0 + ix;
                    if (cx < 0 || cx >= DESC_GRID) continue;
                    float wx = (ix == 0) ? (1.0f - fx) : fx;
                    for (int io = 0; io <= 1; io++) {
                        int co = ((o0 + io) % DESC_OBINS + DESC_OBINS) % DESC_OBINS;
                        float wo = (io == 0) ? (1.0f - fo) : fo;
                        kp->desc[(cy * DESC_GRID + cx) * DESC_OBINS + co] += w * wy * wx * wo;
                    }
                }
            }
        }
    }

    /* L2 normalize, clamp to 0.2, and re-normalize (Lowe SIFT normalization) */
    float norm2 = 0.0f;
    for (uint32_t i = 0; i < FPC_MATCH_DESC_DIM; i++) {
        norm2 += kp->desc[i] * kp->desc[i];
    }
    float inv_norm = (norm2 > 1e-12f) ? (1.0f / sqrtf(norm2)) : 0.0f;
    norm2 = 0.0f;
    for (uint32_t i = 0; i < FPC_MATCH_DESC_DIM; i++) {
        float v = kp->desc[i] * inv_norm;
        if (v > 0.2f) v = 0.2f;
        kp->desc[i] = v;
        norm2 += v * v;
    }
    inv_norm = (norm2 > 1e-12f) ? (1.0f / sqrtf(norm2)) : 0.0f;
    for (uint32_t i = 0; i < FPC_MATCH_DESC_DIM; i++) {
        kp->desc[i] *= inv_norm;
    }
}

FpcStatus fpc_match_extract(const FpcImage *img,
                            FpcFeatureSet *out_features,
                            FpcQuality *out_quality)
{
    if (!img || !out_features) {
        return FPC_ERR_INVALID_ARG;
    }
    if (img->width != FPC_IMG_WIDTH || img->height != FPC_IMG_HEIGHT) {
        return FPC_ERR_INVALID_ARG;
    }

    memset(out_features, 0, sizeof(*out_features));
    out_features->width = img->width;
    out_features->height = img->height;

    /* Raw image quality statistics */
    double sum = 0.0, sum2 = 0.0;
    uint8_t min_v = 255, max_v = 0;
    for (size_t i = 0; i < FPC_IMG_PIXELS; i++) {
        uint8_t p = img->pixels[i];
        if (p < min_v) min_v = p;
        if (p > max_v) max_v = p;
        sum += p;
        sum2 += (double)p * (double)p;
    }
    double mean = sum / (double)FPC_IMG_PIXELS;
    double var = (sum2 / (double)FPC_IMG_PIXELS) - mean * mean;
    if (var < 0.0) var = 0.0;
    double stddev = sqrt(var);

    double ge = 0.0;
    size_t ge_cnt = 0;
    for (uint32_t y = 1; y + 1 < FPC_IMG_HEIGHT; y++) {
        for (uint32_t x = 1; x + 1 < FPC_IMG_WIDTH; x++) {
            int gx = (int)img->pixels[y * FPC_IMG_WIDTH + x + 1] -
                     (int)img->pixels[y * FPC_IMG_WIDTH + x - 1];
            int gy = (int)img->pixels[(y + 1) * FPC_IMG_WIDTH + x] -
                     (int)img->pixels[(y - 1) * FPC_IMG_WIDTH + x];
            ge += sqrt((double)(gx * gx + gy * gy));
            ge_cnt++;
        }
    }
    float grad_energy = ge_cnt > 0 ? (float)(ge / (double)ge_cnt) : 0.0f;

    out_features->mean = (float)mean;
    out_features->stddev = (float)stddev;
    out_features->grad_energy = grad_energy;

    if (out_quality) {
        memset(out_quality, 0, sizeof(*out_quality));
        out_quality->mean = (float)mean;
        out_quality->stddev = (float)stddev;
        out_quality->grad_energy = grad_energy;
        out_quality->min_val = min_v;
        out_quality->max_val = max_v;
    }

    /* Fast reject blank / uniform frames */
    if (stddev < 8.0 || (max_v - min_v) < 25 || grad_energy < 6.0f) {
        return FPC_ERR_BAD_QUALITY;
    }

    float *up = malloc(WORK_PIXELS * sizeof(float));
    float *blur = malloc(WORK_PIXELS * sizeof(float));
    float *tmp = malloc(WORK_PIXELS * sizeof(float));
    float *norm = malloc(WORK_PIXELS * sizeof(float));
    float *mag = calloc(WORK_PIXELS, sizeof(float));
    float *ang = calloc(WORK_PIXELS, sizeof(float));
    float *ixx = calloc(WORK_PIXELS, sizeof(float));
    float *iyy = calloc(WORK_PIXELS, sizeof(float));
    float *ixy = calloc(WORK_PIXELS, sizeof(float));
    float *sxx = calloc(WORK_PIXELS, sizeof(float));
    float *syy = calloc(WORK_PIXELS, sizeof(float));
    float *sxy = calloc(WORK_PIXELS, sizeof(float));
    float *resp = calloc(WORK_PIXELS, sizeof(float));
    FpcKeypoint *cands = NULL;

    FpcStatus ret = FPC_ERR_NOMEM;
    if (!up || !blur || !tmp || !norm || !mag || !ang ||
        !ixx || !iyy || !ixy || !sxx || !syy || !sxy || !resp) {
        goto cleanup;
    }

    upscale_2x_bilinear(img->pixels, up);
    gaussian_blur_3x3(up, blur, tmp);
    local_normalize(blur, norm);

    /* Image gradients + structure tensor terms */
    for (uint32_t y = 1; y + 1 < WORK_H; y++) {
        for (uint32_t x = 1; x + 1 < WORK_W; x++) {
            size_t idx = (size_t)y * WORK_W + x;
            float gx = 0.5f * (norm[idx + 1] - norm[idx - 1]);
            float gy = 0.5f * (norm[idx + WORK_W] - norm[idx - WORK_W]);
            mag[idx] = sqrtf(gx * gx + gy * gy);
            ang[idx] = atan2f(gy, gx);
            ixx[idx] = gx * gx;
            iyy[idx] = gy * gy;
            ixy[idx] = gx * gy;
        }
    }

    gaussian_blur_3x3(ixx, sxx, tmp);
    gaussian_blur_3x3(iyy, syy, tmp);
    gaussian_blur_3x3(ixy, sxy, tmp);

    /* Shi-Tomasi minimum eigenvalue cornerness */
    float max_resp = 0.0f;
    for (uint32_t y = KP_BORDER; y + KP_BORDER < WORK_H; y++) {
        for (uint32_t x = KP_BORDER; x + KP_BORDER < WORK_W; x++) {
            size_t idx = (size_t)y * WORK_W + x;
            float a = sxx[idx];
            float b = syy[idx];
            float c = sxy[idx];
            float trace = 0.5f * (a + b);
            float disc = sqrtf(fmaxf(0.0f, 0.25f * (a - b) * (a - b) + c * c));
            float lam_min = trace - disc;
            resp[idx] = lam_min;
            if (lam_min > max_resp) {
                max_resp = lam_min;
            }
        }
    }

    float thresh = max_resp * 0.08f;
    if (thresh < 1e-4f) {
        ret = FPC_ERR_BAD_QUALITY;
        goto cleanup;
    }

    size_t max_cands = 1024U;
    cands = malloc(max_cands * sizeof(*cands));
    if (!cands) {
        goto cleanup;
    }
    size_t cand_cnt = 0;

    /* 5x5 non-maximum suppression */
    for (uint32_t y = KP_BORDER; y + KP_BORDER < WORK_H; y++) {
        for (uint32_t x = KP_BORDER; x + KP_BORDER < WORK_W; x++) {
            float r = resp[(size_t)y * WORK_W + x];
            if (r < thresh) continue;
            bool is_max = true;
            for (int dy = -2; dy <= 2 && is_max; dy++) {
                for (int dx = -2; dx <= 2; dx++) {
                    if (dy == 0 && dx == 0) continue;
                    if (resp[(size_t)((int)y + dy) * WORK_W + (size_t)((int)x + dx)] >= r) {
                        is_max = false;
                        break;
                    }
                }
            }
            if (is_max && cand_cnt < max_cands) {
                cands[cand_cnt].x = (float)x;
                cands[cand_cnt].y = (float)y;
                cands[cand_cnt].response = r;
                cands[cand_cnt].angle = 0.0f;
                cand_cnt++;
            }
        }
    }

    qsort(cands, cand_cnt, sizeof(*cands), cmp_kp_desc);

    uint32_t keep = cand_cnt < FPC_MATCH_MAX_KEYPOINTS ? (uint32_t)cand_cnt : FPC_MATCH_MAX_KEYPOINTS;
    for (uint32_t i = 0; i < keep; i++) {
        FpcKeypoint *kp = &out_features->kps[i];
        *kp = cands[i];
        kp->angle = compute_dominant_angle(mag, ang, (uint32_t)kp->x, (uint32_t)kp->y);
        compute_sift_desc(mag, ang, kp);
    }
    out_features->count = keep;

    if (out_quality) {
        out_quality->keypoints = keep;
        out_quality->acceptable = (keep >= 12U);
    }

    ret = (keep >= 12U) ? FPC_OK : FPC_ERR_BAD_QUALITY;

cleanup:
    free(up);
    free(blur);
    free(tmp);
    free(norm);
    free(mag);
    free(ang);
    free(ixx);
    free(iyy);
    free(ixy);
    free(sxx);
    free(syy);
    free(sxy);
    free(resp);
    free(cands);
    return ret;
}

static float desc_dist_sq(const float a[FPC_MATCH_DESC_DIM],
                          const float b[FPC_MATCH_DESC_DIM])
{
    float s = 0.0f;
    for (uint32_t i = 0; i < FPC_MATCH_DESC_DIM; i++) {
        float d = a[i] - b[i];
        s += d * d;
    }
    return s;
}

typedef struct {
    uint32_t qi;
    uint32_t ri;
} RawMatch;

FpcStatus fpc_match_pair(const FpcFeatureSet *query,
                         const FpcFeatureSet *ref,
                         FpcMatchResult *out_result)
{
    if (!query || !ref || !out_result) {
        return FPC_ERR_INVALID_ARG;
    }
    memset(out_result, 0, sizeof(*out_result));
    out_result->best_sample_index = -1;

    if (query->count < 2 || ref->count < 2) {
        return FPC_OK;
    }

    RawMatch matches[FPC_MATCH_MAX_KEYPOINTS];
    uint32_t mcnt = 0;

    for (uint32_t qi = 0; qi < query->count; qi++) {
        float d1 = 1e30f, d2 = 1e30f;
        uint32_t best_ri = 0;
        for (uint32_t ri = 0; ri < ref->count; ri++) {
            float d = desc_dist_sq(query->kps[qi].desc, ref->kps[ri].desc);
            if (d < d1) {
                d2 = d1;
                d1 = d;
                best_ri = ri;
            } else if (d < d2) {
                d2 = d;
            }
        }
        if (d2 > 1e-12f && d1 < LOWE_RATIO_SQ * d2) {
            matches[mcnt].qi = qi;
            matches[mcnt].ri = best_ri;
            mcnt++;
        }
    }

    out_result->ratio_matches = mcnt;
    if (mcnt < 2) {
        return FPC_OK;
    }

    /* Pairwise rigid geometric consistency: distance + relative rotation agreement */
    uint32_t best_degree = 0;
    for (uint32_t i = 0; i < mcnt; i++) {
        const FpcKeypoint *q1 = &query->kps[matches[i].qi];
        const FpcKeypoint *r1 = &ref->kps[matches[i].ri];
        float d_ori = wrap_angle(q1->angle - r1->angle);
        uint32_t degree = 1;

        for (uint32_t j = 0; j < mcnt; j++) {
            if (i == j) continue;
            const FpcKeypoint *q2 = &query->kps[matches[j].qi];
            const FpcKeypoint *r2 = &ref->kps[matches[j].ri];

            float qdx = q2->x - q1->x;
            float qdy = q2->y - q1->y;
            float rdx = r2->x - r1->x;
            float rdy = r2->y - r1->y;
            float qd = sqrtf(qdx * qdx + qdy * qdy);
            float rd = sqrtf(rdx * rdx + rdy * rdy);
            if (qd < GEOM_MIN_DIST || rd < GEOM_MIN_DIST) {
                continue;
            }

            float dtol = qd * GEOM_DIST_TOL;
            if (dtol < GEOM_DIST_ABS_TOL) dtol = GEOM_DIST_ABS_TOL;
            if (fabsf(qd - rd) > dtol) {
                continue;
            }

            float qvec_a = atan2f(qdy, qdx);
            float rvec_a = atan2f(rdy, rdx);
            float d_vec = wrap_angle(qvec_a - rvec_a);
            float err_a = fabsf(wrap_angle(d_vec - d_ori));
            if (err_a <= GEOM_ANGLE_TOL_RAD) {
                degree++;
            }
        }
        if (degree > best_degree) {
            best_degree = degree;
        }
    }

    out_result->consistent_inliers = best_degree;
    return FPC_OK;
}

FpcStatus fpc_match_template(const FpcFeatureSet *query,
                             const FpcTemplate *tmpl,
                             uint32_t threshold,
                             FpcMatchResult *out_result,
                             bool *out_matched)
{
    if (!query || !tmpl || !out_result || !out_matched) {
        return FPC_ERR_INVALID_ARG;
    }
    memset(out_result, 0, sizeof(*out_result));
    out_result->best_sample_index = -1;
    *out_matched = false;

    for (uint32_t i = 0; i < tmpl->sample_count && i < FPC_MATCH_MAX_SAMPLES; i++) {
        FpcMatchResult cur;
        FpcStatus st = fpc_match_pair(query, &tmpl->samples[i], &cur);
        if (st != FPC_OK) {
            return st;
        }
        if (cur.consistent_inliers > out_result->consistent_inliers ||
            (cur.consistent_inliers == out_result->consistent_inliers &&
             cur.ratio_matches > out_result->ratio_matches)) {
            *out_result = cur;
            out_result->best_sample_index = (int)i;
        }
    }

    *out_matched = (out_result->consistent_inliers >= threshold);
    return FPC_OK;
}

static bool valid_name(const char *name)
{
    if (!name || name[0] == '\0') {
        return false;
    }
    size_t len = strlen(name);
    if (len >= FPC_MATCH_NAME_MAX) {
        return false;
    }
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)name[i];
        if (!(isalnum(c) || c == '_' || c == '-' || c == '.')) {
            return false;
        }
    }
    if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) {
        return false;
    }
    return true;
}

FpcStatus fpc_template_init(FpcTemplate *tmpl, const char *name)
{
    if (!tmpl || !valid_name(name)) {
        return FPC_ERR_INVALID_ARG;
    }
    memset(tmpl, 0, sizeof(*tmpl));
    snprintf(tmpl->name, sizeof(tmpl->name), "%s", name);
    return FPC_OK;
}

FpcStatus fpc_template_add_sample(FpcTemplate *tmpl, const FpcFeatureSet *fs)
{
    if (!tmpl || !fs) {
        return FPC_ERR_INVALID_ARG;
    }
    if (tmpl->sample_count >= FPC_MATCH_MAX_SAMPLES) {
        return FPC_ERR_INVALID_ARG;
    }
    tmpl->samples[tmpl->sample_count++] = *fs;
    return FPC_OK;
}

FpcStatus fpc_default_store_dir(char *out, size_t out_cap)
{
    if (!out || out_cap < 16) {
        return FPC_ERR_INVALID_ARG;
    }
    const char *xdg = getenv("XDG_DATA_HOME");
    if (xdg && xdg[0] != '\0') {
        int n = snprintf(out, out_cap, "%s/fpc-driver/templates", xdg);
        return (n > 0 && (size_t)n < out_cap) ? FPC_OK : FPC_ERR_INVALID_ARG;
    }
    const char *home = getenv("HOME");
    if (home && home[0] != '\0') {
        int n = snprintf(out, out_cap, "%s/.local/share/fpc-driver/templates", home);
        return (n > 0 && (size_t)n < out_cap) ? FPC_OK : FPC_ERR_INVALID_ARG;
    }
    return FPC_ERR_NOT_FOUND;
}

static FpcStatus mkdir_p(const char *path)
{
    char tmp[512];
    int n = snprintf(tmp, sizeof(tmp), "%s", path);
    if (n <= 0 || (size_t)n >= sizeof(tmp)) {
        return FPC_ERR_INVALID_ARG;
    }
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, 0700) != 0 && errno != EEXIST) {
                return errno == EACCES ? FPC_ERR_PERMISSION : FPC_ERR_IO;
            }
            *p = '/';
        }
    }
    if (mkdir(tmp, 0700) != 0 && errno != EEXIST) {
        return errno == EACCES ? FPC_ERR_PERMISSION : FPC_ERR_IO;
    }
    return FPC_OK;
}

static bool build_tmpl_path(const char *store_dir, const char *name, char *out, size_t cap)
{
    if (!store_dir || !valid_name(name)) {
        return false;
    }
    int n = snprintf(out, cap, "%s/%s.fpt", store_dir, name);
    return n > 0 && (size_t)n < cap;
}

typedef struct {
    uint32_t magic;
    uint32_t version;
    uint32_t sample_count;
    uint32_t desc_dim;
} TmplFileHdr;

FpcStatus fpc_template_save(const FpcTemplate *tmpl, const char *store_dir)
{
    if (!tmpl || !valid_name(tmpl->name) || !store_dir ||
        tmpl->sample_count == 0 || tmpl->sample_count > FPC_MATCH_MAX_SAMPLES) {
        return FPC_ERR_INVALID_ARG;
    }

    FpcStatus st = mkdir_p(store_dir);
    if (st != FPC_OK) {
        return st;
    }

    char path[512];
    if (!build_tmpl_path(store_dir, tmpl->name, path, sizeof(path))) {
        return FPC_ERR_INVALID_ARG;
    }

    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) {
        return errno == EACCES ? FPC_ERR_PERMISSION : FPC_ERR_IO;
    }
    FILE *fp = fdopen(fd, "wb");
    if (!fp) {
        close(fd);
        return FPC_ERR_IO;
    }

    TmplFileHdr hdr = {
        .magic = TMPL_MAGIC,
        .version = TMPL_VERSION,
        .sample_count = tmpl->sample_count,
        .desc_dim = FPC_MATCH_DESC_DIM,
    };

    bool ok = (fwrite(&hdr, sizeof(hdr), 1, fp) == 1) &&
              (fwrite(tmpl->name, sizeof(tmpl->name), 1, fp) == 1);
    for (uint32_t i = 0; ok && i < tmpl->sample_count; i++) {
        const FpcFeatureSet *fs = &tmpl->samples[i];
        ok = (fwrite(&fs->width, sizeof(fs->width), 1, fp) == 1) &&
             (fwrite(&fs->height, sizeof(fs->height), 1, fp) == 1) &&
             (fwrite(&fs->mean, sizeof(fs->mean), 1, fp) == 1) &&
             (fwrite(&fs->stddev, sizeof(fs->stddev), 1, fp) == 1) &&
             (fwrite(&fs->grad_energy, sizeof(fs->grad_energy), 1, fp) == 1) &&
             (fwrite(&fs->count, sizeof(fs->count), 1, fp) == 1);
        if (ok && fs->count > 0) {
            ok = (fs->count <= FPC_MATCH_MAX_KEYPOINTS) &&
                 (fwrite(fs->kps, sizeof(FpcKeypoint), fs->count, fp) == fs->count);
        }
    }

    if (fclose(fp) != 0) {
        ok = false;
    }
    return ok ? FPC_OK : FPC_ERR_IO;
}

FpcStatus fpc_template_load(const char *store_dir,
                            const char *name,
                            FpcTemplate *out_tmpl)
{
    if (!store_dir || !valid_name(name) || !out_tmpl) {
        return FPC_ERR_INVALID_ARG;
    }

    char path[512];
    if (!build_tmpl_path(store_dir, name, path, sizeof(path))) {
        return FPC_ERR_INVALID_ARG;
    }

    FILE *fp = fopen(path, "rb");
    if (!fp) {
        if (errno == ENOENT) return FPC_ERR_NOT_FOUND;
        return errno == EACCES ? FPC_ERR_PERMISSION : FPC_ERR_IO;
    }

    memset(out_tmpl, 0, sizeof(*out_tmpl));
    TmplFileHdr hdr;
    bool ok = (fread(&hdr, sizeof(hdr), 1, fp) == 1) &&
              (hdr.magic == TMPL_MAGIC) &&
              (hdr.version == TMPL_VERSION) &&
              (hdr.desc_dim == FPC_MATCH_DESC_DIM) &&
              (hdr.sample_count > 0 && hdr.sample_count <= FPC_MATCH_MAX_SAMPLES) &&
              (fread(out_tmpl->name, sizeof(out_tmpl->name), 1, fp) == 1);

    if (ok) {
        out_tmpl->name[FPC_MATCH_NAME_MAX - 1] = '\0';
        out_tmpl->sample_count = hdr.sample_count;
    }

    for (uint32_t i = 0; ok && i < hdr.sample_count; i++) {
        FpcFeatureSet *fs = &out_tmpl->samples[i];
        ok = (fread(&fs->width, sizeof(fs->width), 1, fp) == 1) &&
             (fread(&fs->height, sizeof(fs->height), 1, fp) == 1) &&
             (fread(&fs->mean, sizeof(fs->mean), 1, fp) == 1) &&
             (fread(&fs->stddev, sizeof(fs->stddev), 1, fp) == 1) &&
             (fread(&fs->grad_energy, sizeof(fs->grad_energy), 1, fp) == 1) &&
             (fread(&fs->count, sizeof(fs->count), 1, fp) == 1) &&
             (fs->width == FPC_IMG_WIDTH && fs->height == FPC_IMG_HEIGHT) &&
             (fs->count <= FPC_MATCH_MAX_KEYPOINTS);
        if (ok && fs->count > 0) {
            ok = (fread(fs->kps, sizeof(FpcKeypoint), fs->count, fp) == fs->count);
        }
    }

    fclose(fp);
    if (!ok) {
        memset(out_tmpl, 0, sizeof(*out_tmpl));
        return FPC_ERR_PROTO;
    }
    return FPC_OK;
}

FpcStatus fpc_template_delete(const char *store_dir, const char *name)
{
    char path[512];
    if (!build_tmpl_path(store_dir, name, path, sizeof(path))) {
        return FPC_ERR_INVALID_ARG;
    }
    if (unlink(path) != 0) {
        if (errno == ENOENT) return FPC_ERR_NOT_FOUND;
        return errno == EACCES ? FPC_ERR_PERMISSION : FPC_ERR_IO;
    }
    return FPC_OK;
}

FpcStatus fpc_template_list(const char *store_dir,
                            char names[][FPC_MATCH_NAME_MAX],
                            size_t max_names,
                            size_t *out_count)
{
    if (!store_dir || !out_count) {
        return FPC_ERR_INVALID_ARG;
    }
    *out_count = 0;

    DIR *dir = opendir(store_dir);
    if (!dir) {
        if (errno == ENOENT) {
            return FPC_OK;
        }
        return errno == EACCES ? FPC_ERR_PERMISSION : FPC_ERR_IO;
    }

    size_t count = 0;
    struct dirent *ent;
    while ((ent = readdir(dir)) != NULL) {
        size_t len = strlen(ent->d_name);
        if (len <= 4 || strcmp(ent->d_name + len - 4, ".fpt") != 0) {
            continue;
        }
        size_t base_len = len - 4;
        if (base_len >= FPC_MATCH_NAME_MAX) {
            continue;
        }
        if (names && count < max_names) {
            memcpy(names[count], ent->d_name, base_len);
            names[count][base_len] = '\0';
        }
        count++;
    }

    closedir(dir);
    *out_count = count;
    return FPC_OK;
}
