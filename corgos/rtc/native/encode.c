// One live VP8 encoder with a reusable planar input. No lookahead, input
// resizing, alternate reference frames, partitions or background workers.
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <vpx/vp8cx.h>
#include <vpx/vpx_encoder.h>

typedef struct {
    vpx_codec_ctx_t codec;
    vpx_image_t *image;
    vpx_codec_pts_t pts;
} encoder;

void rtc_encoder_free(encoder *e) {
    vpx_codec_destroy(&e->codec);
    vpx_img_free(e->image);
    free(e);
}

encoder *rtc_encoder_new(unsigned width, unsigned height, unsigned fps, unsigned kbps) {
    vpx_codec_enc_cfg_t cfg;
    vpx_codec_iface_t *iface = vpx_codec_vp8_cx();
    if (vpx_codec_enc_config_default(iface, &cfg, 0)) return NULL;
    cfg.g_w = width;
    cfg.g_h = height;
    cfg.g_timebase.num = 1;
    cfg.g_timebase.den = fps;
    cfg.g_threads = 1;
    cfg.g_pass = VPX_RC_ONE_PASS;
    cfg.g_lag_in_frames = 0;
    cfg.g_error_resilient = VPX_ERROR_RESILIENT_DEFAULT;
    cfg.rc_end_usage = VPX_CBR;
    cfg.rc_target_bitrate = kbps;
    cfg.rc_resize_allowed = 0;
    cfg.rc_dropframe_thresh = 0;
    cfg.rc_buf_initial_sz = 300;
    cfg.rc_buf_optimal_sz = 300;
    cfg.rc_buf_sz = 600;
    cfg.kf_mode = VPX_KF_AUTO;
    cfg.kf_min_dist = 0;
    cfg.kf_max_dist = 2 * fps;

    encoder *e = calloc(1, sizeof(*e));
    if (!e) return NULL;
    e->image = vpx_img_alloc(NULL, VPX_IMG_FMT_I420, width, height, 32);
    if (!e->image) {
        free(e);
        return NULL;
    }
    if (vpx_codec_enc_init(&e->codec, iface, &cfg, 0)) {
        vpx_img_free(e->image);
        free(e);
        return NULL;
    }
    // A negative value selects a fixed speed, independent of OS timers.
    if (vpx_codec_control(&e->codec, VP8E_SET_CPUUSED, -8)) {
        rtc_encoder_free(e);
        return NULL;
    }
    return e;
}

// Limited-range BT.601, matching video.c. Average the chroma of a complete
// 2x2 block before rounding. libvpx can pad each plane independently.
static void rgb_to_i420(vpx_image_t *img, const uint32_t *pixels) {
    const unsigned w = img->d_w;
    for (unsigned y = 0; y < img->d_h; y += 2) {
        uint8_t *luma = img->planes[0] + y * img->stride[0];
        uint8_t *u = img->planes[1] + (y / 2) * img->stride[1];
        uint8_t *v = img->planes[2] + (y / 2) * img->stride[2];
        for (unsigned x = 0; x < w; x += 2) {
            int r = 0, g = 0, b = 0;
            for (unsigned dy = 0; dy < 2; ++dy) {
                const uint32_t *in = pixels + (y + dy) * w + x;
                uint8_t *out = luma + dy * img->stride[0] + x;
                for (unsigned dx = 0; dx < 2; ++dx) {
                    int red = (in[dx] >> 16) & 255;
                    int green = (in[dx] >> 8) & 255;
                    int blue = in[dx] & 255;
                    out[dx] = 16 + ((66 * red + 129 * green + 25 * blue + 128) >> 8);
                    r += red;
                    g += green;
                    b += blue;
                }
            }
            u[x / 2] = ((128 << 10) - 38 * r - 74 * g + 112 * b + 512) >> 10;
            v[x / 2] = ((128 << 10) + 112 * r - 94 * g - 18 * b + 512) >> 10;
        }
    }
}

int rtc_encode(encoder *e, const uint32_t *pixels, int force, uint8_t *out, size_t cap) {
    rgb_to_i420(e->image, pixels);
    int flags = force ? VPX_EFLAG_FORCE_KF : 0;
    if (vpx_codec_encode(&e->codec, e->image, e->pts++, 1, flags, VPX_DL_REALTIME))
        return -1;
    vpx_codec_iter_t iter = NULL;
    const vpx_codec_cx_pkt_t *pkt;
    int written = 0;
    while ((pkt = vpx_codec_get_cx_data(&e->codec, &iter))) {
        if (pkt->kind != VPX_CODEC_CX_FRAME_PKT) continue;
        unsigned f = pkt->data.frame.flags;
        size_t n = pkt->data.frame.sz;
        if (written || !n || n > cap || (force && !(f & VPX_FRAME_IS_KEY)) ||
            (f & (VPX_FRAME_IS_FRAGMENT | VPX_FRAME_IS_INVISIBLE))) return -1;
        memcpy(out, pkt->data.frame.buf, n);
        written = (int)n;
    }
    return written;
}
