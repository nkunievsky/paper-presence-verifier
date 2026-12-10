/* Both benchmarks use the same postprocessing. The original input includes
 * private maps preceding the final convolutions. YUNET_OUTPUT_MAPS starts at
 * final class, objectness and box outputs and reports an existence bit. */
#include <stdint.h>
#include <math.h>
#ifndef YUNET_OUTPUT_MAPS
#include "yu-weights.h"
#endif

typedef struct {
    float box[4], score;
    int rect[4];
} Detection;
static Detection candidates[2100];
static unsigned short order[2100], retained[2100];

#ifndef YUNET_OUTPUT_MAPS
static float head(const float *x, int side, int r, int c, const float *w, float b) {
    float s = b;
    for (int dy = 0; dy < 3; ++dy)
        for (int dx = 0; dx < 3; ++dx) {
            int y = r + dy - 1, k = c + dx - 1;
            if ((unsigned)y < (unsigned)side && (unsigned)k < (unsigned)side)
                s += x[y * side + k] * w[dy * 3 + dx];
        }
    return s;
}
static float logistic(float x) { return 1.0f / (1.0f + expf(-x)); }
#endif
static int smaller(int a, int b) { return a < b ? a : b; }
static int larger(int a, int b) { return a > b ? a : b; }
static float overlap(const int *a, const int *b) {
    int w = smaller(a[0] + a[2], b[0] + b[2]) - larger(a[0], b[0]);
    int h = smaller(a[1] + a[3], b[1] + b[3]) - larger(a[1], b[1]);
    int i = larger(w, 0) * larger(h, 0), sum = a[2] * a[3] + b[2] * b[3];
    return sum ? 1.0f - (float)(1.0 - (double)i / (sum - i)) : 1.0f;
}
/* Returns -1 on unsupported/nonfinite values. The production count uses the
 * source-pixel size test after integer-box NMS. top_k=5000 exceeds 2100 anchors. */
int decide_yunet(const float *x, int width, int height, float *one_box) {
#ifndef YUNET_OUTPUT_MAPS
    const float *cw[] = {cls_8_w, cls_16_w, cls_32_w}, *cb[] = {cls_8_b, cls_16_b, cls_32_b};
    const float *ow[] = {obj_8_w, obj_16_w, obj_32_w}, *ob[] = {obj_8_b, obj_16_b, obj_32_b};
    const float *bw[] = {bbox_8_w, bbox_16_w, bbox_32_w},
                *bb[] = {bbox_8_b, bbox_16_b, bbox_32_b};
#endif
    if (width < 160 || width > 1280 || height < 120 || height > 960)
        return -1;
#ifndef YUNET_OUTPUT_MAPS
    for (int j = 0; j < 33600; j++)
        if (!isfinite(x[j]) || fabsf(x[j]) > 65536.f)
            return -1;
#endif
    int n = 0, base = 0;
    for (int l = 0; l < 3; l++) {
        int stride = 8 << l, s = 320 / stride;
        for (int r = 0; r < s; r++)
            for (int c = 0; c < s; c++) {
#ifdef YUNET_OUTPUT_MAPS
                // Native ONNX output order: cls for all levels, obj for all levels,
                // then box deltas interleaved by anchor. Scores are post-sigmoid.
                int anchor = base + r * s + c;
                float cls = x[anchor], obj = x[2100 + anchor];
                if (!(cls >= 0 && cls <= 1 && obj >= 0 && obj <= 1))
                    return -1;
                // sqrt(0.75 * 1) is below 0.9 even with binary32 rounding.
                if (cls <= 0.75f || obj <= 0.75f)
                    continue;
                float score = sqrtf(cls * obj);
#else
                float cl = head(x + base, s, r, c, cw[l], cb[l][0]);
                /* Even objectness=1 cannot reach .9 if either logit is <=1. */
                if (cl <= 1)
                    continue;
                float obj = head(x + 2100 + base, s, r, c, ow[l], ob[l][0]);
                if (obj <= 1)
                    continue;
                float score = sqrtf(logistic(cl) * logistic(obj));
#endif
                if (score < 0.9f)
                    continue;
#ifdef YUNET_OUTPUT_MAPS
                const float *z = x + 4200 + 4 * anchor;
#else
                float z[4];
                for (int k = 0; k < 4; k++)
                    z[k] =
                        head(x + 4200 + 4 * base + k * s * s, s, r, c, bw[l] + 9 * k, bb[l][k]);
#endif
                Detection *d = &candidates[n];
                d->score = score;
                d->box[2] = expf(z[2]) * stride;
                d->box[3] = expf(z[3]) * stride;
                d->box[0] = (c + z[0]) * stride - d->box[2] / 2;
                d->box[1] = (r + z[1]) * stride - d->box[3] / 2;
                for (int k = 0; k < 4; k++) {
                    /* Bounds keep OpenCV's signed int area arithmetic well-defined. */
                    if (!isfinite(d->box[k]) || fabsf(d->box[k]) > 32767)
                        return -1;
                    d->rect[k] = (int)d->box[k];
                }
                int j = n;
                while (j > 0 && candidates[order[j - 1]].score < score) {
                    order[j] = order[j - 1];
                    --j;
                }
                order[j] = (unsigned short)n++;
            }
        base += s * s;
    }
    int kept = 0, count = 0;
    double scale = 320.0 / larger(width, height);
    for (int j = 0; j < n; j++) {
        Detection *d = &candidates[order[j]];
        if (n > 1 && d->score <= 0.9f)
            continue; /* NMSBoxes has a strict score cutoff. */
        int k = 0;
        for (; k < kept; k++)
            if (overlap(d->rect, candidates[retained[k]].rect) > 0.3f)
                break;
        if (k < kept)
            continue;
        retained[kept++] = order[j];
        if ((double)d->box[2] / scale >= 64 && (double)d->box[3] / scale >= 64) {
            for (k = 0; k < 4; k++)
                one_box[k] = d->box[k];
#ifdef YUNET_OUTPUT_MAPS
            return 1; // Lower-ranked detections cannot suppress this retained box.
#else
            count++;
#endif
        }
    }
    return count;
}
