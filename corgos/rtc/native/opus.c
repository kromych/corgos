/* 48 kHz stereo reception and mono voice encoding. Input buffers belong to Rust. */
#include <stddef.h>
#include <opus.h>

OpusDecoder *rtc_opus_new(void) {
    int err = OPUS_OK;
    return opus_decoder_create(48000, 2, &err);
}

void rtc_opus_free(OpusDecoder *decoder) {
    opus_decoder_destroy(decoder);
}

int rtc_opus_frames(const unsigned char *packet, int len) {
    return opus_packet_get_nb_samples(packet, len, 48000);
}

int rtc_opus_decode(OpusDecoder *decoder, const unsigned char *packet,
                    int len, opus_int16 *pcm, int frames) {
    return opus_decode(decoder, packet, len, pcm, frames, 0);
}

OpusEncoder *rtc_voice_new(void) {
    int err = OPUS_OK;
    OpusEncoder *e = opus_encoder_create(48000, 1, OPUS_APPLICATION_VOIP, &err);
    if (!e) return NULL;
    if (opus_encoder_ctl(e, OPUS_SET_BITRATE(24000)) != OPUS_OK ||
        opus_encoder_ctl(e, OPUS_SET_COMPLEXITY(5)) != OPUS_OK) {
        opus_encoder_destroy(e);
        return NULL;
    }
    return e;
}

void rtc_voice_free(OpusEncoder *e) {
    opus_encoder_destroy(e);
}

int rtc_voice_encode(OpusEncoder *e, const opus_int16 *pcm,
                     unsigned char *packet, int capacity) {
    return opus_encode(e, pcm, 960, packet, capacity);
}
