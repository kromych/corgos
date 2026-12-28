// Only complete VP8 frames reach this decoder. No filesystem or worker threads.
#include <stdlib.h>
#include <stdint.h>
#include <vpx/vp8dx.h>
#include <vpx/vpx_decoder.h>

void *rtc_vp8_new(void) {
    vpx_codec_ctx_t *ctx = calloc(1, sizeof(*ctx));
    vpx_codec_dec_cfg_t cfg = { .threads = 1 };
    if (!ctx) return NULL;
    if (vpx_codec_dec_init(ctx, vpx_codec_vp8_dx(), &cfg, 0)) {
        free(ctx);
        return NULL;
    }
    return ctx;
}

void rtc_vp8_free(void *p) {
    vpx_codec_destroy(p);
    free(p);
}

static uint32_t channel(int x) {
    x = (x + 128) >> 8;
    return x < 0 ? 0 : x > 255 ? 255 : x;
}

int rtc_decode(void *p, const uint8_t *data, unsigned len,
               uint32_t *pixels, unsigned width, unsigned height) {
    if (vpx_codec_decode(p, data, len, NULL, 0)) return -1;
    vpx_codec_iter_t iter = NULL;
    const vpx_image_t *img = vpx_codec_get_frame(p, &iter);
    if (!img) return 0; // invisible reference frame
    if (img->fmt != VPX_IMG_FMT_I420 || img->d_w != width || img->d_h != height) return -1;
    for (unsigned y = 0; y < height; ++y) {
        const uint8_t *luma = img->planes[0] + y * img->stride[0];
        const uint8_t *u = img->planes[1] + (y / 2) * img->stride[1];
        const uint8_t *v = img->planes[2] + (y / 2) * img->stride[2];
        for (unsigned x = 0; x < width; ++x) {
            int c = 298 * (luma[x] - 16), d = u[x / 2] - 128, e = v[x / 2] - 128;
            *pixels++ = channel(c + 409 * e) << 16 |
                        channel(c - 100 * d - 208 * e) << 8 | channel(c + 516 * d);
        }
    }
    return 1;
}
