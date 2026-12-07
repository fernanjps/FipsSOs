#ifndef FIPS_WAV_PCM_H
#define FIPS_WAV_PCM_H

#include <stddef.h>
#include <stdint.h>

#define FIPS_PCM_RATE 48000U

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint32_t sample_rate;
    uint16_t channels;
    uint16_t bits_per_sample;
    uint32_t data_offset;
    uint32_t data_size;
    uint32_t total_frames;
} fips_wav_info_t;

/* Parses a RIFF/WAVE PCM buffer (8-bit unsigned or 16-bit signed, mono/stereo).
 * Returns 0 on success, -1 on invalid or unsupported header. */
int fips_wav_parse(const uint8_t *buf, size_t len, fips_wav_info_t *out);

/* Resamples decoded WAV PCM frames linearly to 48000 Hz S16LE stereo.
 * `info` must describe `wav_buf` as returned by fips_wav_parse.
 * `pos_fp16` retains the original 48.16 source-frame cursor. */
size_t fips_wav_resample_s16_48k(const uint8_t *wav_buf, const fips_wav_info_t *info,
                                 uint64_t *pos_fp16, int16_t *out_stereo, size_t max_out_frames);

/* Bounded version for streaming with an exact rational phase.
 * `phase` is the source-frame cursor in units of 1/FIPS_PCM_RATE, initially zero.
 * Returns number of stereo output frames written into `out_stereo`. */
size_t fips_wav_resample_s16_48k_bounded(const uint8_t *wav_buf, size_t wav_len,
                                 const fips_wav_info_t *info,
                                 uint64_t *phase,
                                 int16_t *out_stereo,
                                 size_t max_out_frames);

/* Builds a deterministic ~0.55 s 22050 Hz 16-bit mono RIFF/WAV arpeggio in `out`.
 * Returns 0 on success, -1 if `cap` is too small. */
int fips_wav_build_demo(uint8_t *out, size_t cap, size_t *out_len);

#ifdef __cplusplus
}
#endif

#endif /* FIPS_WAV_PCM_H */
