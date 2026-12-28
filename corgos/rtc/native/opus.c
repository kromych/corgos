/* A single 48 kHz stereo receiver. Input buffers belong to Rust. */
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
