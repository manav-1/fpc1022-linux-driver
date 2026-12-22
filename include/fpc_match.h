#ifndef FPC_MATCH_H
#define FPC_MATCH_H

#include "fpc_proto.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define FPC_MATCH_DESC_DIM         128U
#define FPC_MATCH_MAX_KEYPOINTS    128U
#define FPC_MATCH_MAX_SAMPLES      8U
#define FPC_MATCH_NAME_MAX         64U
#define FPC_MATCH_DEFAULT_THRESH   10U

typedef struct {
    float x;
    float y;
    float angle;     /* radians [-pi, pi] */
    float response;
    float desc[FPC_MATCH_DESC_DIM];
} FpcKeypoint;

typedef struct {
    uint32_t width;
    uint32_t height;
    float mean;
    float stddev;
    float grad_energy;
    uint32_t count;
    FpcKeypoint kps[FPC_MATCH_MAX_KEYPOINTS];
} FpcFeatureSet;

typedef struct {
    float mean;
    float stddev;
    float grad_energy;
    uint8_t min_val;
    uint8_t max_val;
    uint32_t keypoints;
    bool acceptable;
} FpcQuality;

typedef struct {
    uint32_t consistent_inliers;
    uint32_t ratio_matches;
    int best_sample_index;
} FpcMatchResult;

typedef struct {
    char name[FPC_MATCH_NAME_MAX];
    uint32_t sample_count;
    FpcFeatureSet samples[FPC_MATCH_MAX_SAMPLES];
} FpcTemplate;

/* Compute image statistics and extract rotation-invariant SIFT-lite features */
FpcStatus fpc_match_extract(const FpcImage *img,
                            FpcFeatureSet *out_features,
                            FpcQuality *out_quality);

/* Match a query feature set against a single reference feature set */
FpcStatus fpc_match_pair(const FpcFeatureSet *query,
                         const FpcFeatureSet *ref,
                         FpcMatchResult *out_result);

/* Match a query feature set against all samples in an enrolled template */
FpcStatus fpc_match_template(const FpcFeatureSet *query,
                             const FpcTemplate *tmpl,
                             uint32_t threshold,
                             FpcMatchResult *out_result,
                             bool *out_matched);

/* Template persistence (binary format with magic, version, bounds checks, 0600) */
FpcStatus fpc_template_init(FpcTemplate *tmpl, const char *name);
FpcStatus fpc_template_add_sample(FpcTemplate *tmpl, const FpcFeatureSet *fs);
FpcStatus fpc_template_save(const FpcTemplate *tmpl, const char *store_dir);
FpcStatus fpc_template_load(const char *store_dir,
                            const char *name,
                            FpcTemplate *out_tmpl);
FpcStatus fpc_template_delete(const char *store_dir, const char *name);
FpcStatus fpc_template_list(const char *store_dir,
                            char names[][FPC_MATCH_NAME_MAX],
                            size_t max_names,
                            size_t *out_count);
FpcStatus fpc_default_store_dir(char *out, size_t out_cap);

#ifdef __cplusplus
}
#endif

#endif /* FPC_MATCH_H */
