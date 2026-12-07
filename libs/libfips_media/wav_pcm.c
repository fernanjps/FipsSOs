#include "wav_pcm.h"
#include <string.h>

static uint16_t rd_le16(const uint8_t *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static uint32_t rd_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void wr_le16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static void wr_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

int fips_wav_parse(const uint8_t *buf, size_t len, fips_wav_info_t *out) {
    if (!buf || !out || len < 44U) return -1;
    if (memcmp(buf, "RIFF", 4) != 0 || memcmp(buf + 8, "WAVE", 4) != 0) return -1;

    uint32_t riff_sz = rd_le32(buf + 4);
    size_t limit = (size_t)riff_sz + 8U;
    if (limit > len) limit = len;

    int have_fmt = 0;
    int have_data = 0;
    fips_wav_info_t info;
    memset(&info, 0, sizeof(info));

    size_t off = 12U;
    while (off + 8U <= limit) {
        const uint8_t *ch = buf + off;
        uint32_t ch_sz = rd_le32(ch + 4);
        size_t payload = off + 8U;
        if (ch_sz > limit - payload) break;

        if (memcmp(ch, "fmt ", 4) == 0 && ch_sz >= 16U) {
            uint16_t fmt_tag = rd_le16(buf + payload + 0);
            uint16_t channels = rd_le16(buf + payload + 2);
            uint32_t rate = rd_le32(buf + payload + 4);
            uint16_t bits = rd_le16(buf + payload + 14);
            if (fmt_tag != 1U) return -1;
            if (channels != 1U && channels != 2U) return -1;
            if (bits != 8U && bits != 16U) return -1;
            if (rate < 8000U || rate > 96000U) return -1;
            info.channels = channels;
            info.sample_rate = rate;
            info.bits_per_sample = bits;
            have_fmt = 1;
        } else if (memcmp(ch, "data", 4) == 0) {
            info.data_offset = (uint32_t)payload;
            info.data_size = ch_sz;
            have_data = 1;
        }
        size_t step = 8U + (size_t)ch_sz + ((ch_sz & 1U) ? 1U : 0U);
        if (step == 0U || step > limit - off) break;
        off += step;
    }

    if (!have_fmt || !have_data || info.data_size == 0U) return -1;
    uint32_t frame_bytes = (uint32_t)info.channels * ((uint32_t)info.bits_per_sample / 8U);
    if (frame_bytes == 0U) return -1;
    info.total_frames = info.data_size / frame_bytes;
    if (info.total_frames == 0U) return -1;
    *out = info;
    return 0;
}

static void read_wav_frame(const uint8_t *pcm, const fips_wav_info_t *info,
                           uint32_t frame_idx, int32_t *out_l, int32_t *out_r) {
    if (frame_idx >= info->total_frames) frame_idx = info->total_frames - 1U;
    uint32_t bps = (uint32_t)info->bits_per_sample / 8U;
    uint32_t frame_bytes = (uint32_t)info->channels * bps;
    const uint8_t *p = pcm + (size_t)frame_idx * frame_bytes;

    int32_t l = 0;
    int32_t r = 0;
    if (info->bits_per_sample == 8U) {
        l = ((int32_t)p[0] - 128) * 256;
        r = (info->channels == 2U) ? (((int32_t)p[1] - 128) * 256) : l;
    } else {
        l = (int16_t)rd_le16(p);
        r = (info->channels == 2U) ? (int16_t)rd_le16(p + 2) : l;
    }
    *out_l = l;
    *out_r = r;
}

size_t fips_wav_resample_s16_48k(const uint8_t *wav_buf,
                                 const fips_wav_info_t *info,
                                 uint64_t *pos_fp16,
                                 int16_t *out_stereo,
                                 size_t max_out_frames) {
    if (!wav_buf || !info || !pos_fp16 || !out_stereo || max_out_frames == 0U) return 0U;
    if (info->total_frames == 0U || info->sample_rate == 0U) return 0U;

    const uint8_t *pcm = wav_buf + info->data_offset;
    uint64_t step_fp16 = ((uint64_t)info->sample_rate << 16) / 48000ULL;
    if (step_fp16 == 0ULL) step_fp16 = 1ULL;

    uint64_t limit_fp16 = (uint64_t)info->total_frames << 16;
    size_t produced = 0U;
    while (produced < max_out_frames && *pos_fp16 < limit_fp16) {
        uint32_t idx0 = (uint32_t)(*pos_fp16 >> 16);
        uint32_t frac = (uint32_t)(*pos_fp16 & 0xFFFFU);
        uint32_t idx1 = (idx0 + 1U < info->total_frames) ? (idx0 + 1U) : idx0;

        int32_t l0 = 0, r0 = 0, l1 = 0, r1 = 0;
        read_wav_frame(pcm, info, idx0, &l0, &r0);
        read_wav_frame(pcm, info, idx1, &l1, &r1);

        int32_t l = l0 + (((l1 - l0) * (int32_t)frac) >> 16);
        int32_t r = r0 + (((r1 - r0) * (int32_t)frac) >> 16);
        if (l < -32768) l = -32768; else if (l > 32767) l = 32767;
        if (r < -32768) r = -32768; else if (r > 32767) r = 32767;

        out_stereo[produced * 2U + 0U] = (int16_t)l;
        out_stereo[produced * 2U + 1U] = (int16_t)r;
        *pos_fp16 += step_fp16;
        produced++;
    }
    return produced;
}

int fips_wav_build_demo(uint8_t *out, size_t cap, size_t *out_len) {
    /* 22050 Hz, 16-bit mono, 12000 frames (~0.544 s) -> 44 + 24000 = 24044 bytes */
    const uint32_t rate = 22050U;
    const uint32_t frames = 12000U;
    const uint32_t data_bytes = frames * 2U;
    const uint32_t total_bytes = 44U + data_bytes;
    if (!out || !out_len || cap < total_bytes) return -1;

    memcpy(out + 0, "RIFF", 4);
    wr_le32(out + 4, total_bytes - 8U);
    memcpy(out + 8, "WAVE", 4);
    memcpy(out + 12, "fmt ", 4);
    wr_le32(out + 16, 16U);
    wr_le16(out + 20, 1U);        /* PCM */
    wr_le16(out + 22, 1U);        /* Mono */
    wr_le32(out + 24, rate);
    wr_le32(out + 28, rate * 2U); /* Byte rate */
    wr_le16(out + 32, 2U);        /* Block align */
    wr_le16(out + 34, 16U);       /* Bits per sample */
    memcpy(out + 36, "data", 4);
    wr_le32(out + 40, data_bytes);

    /* 4-note C major arpeggio (C5=523, E5=659, G5=784, C6=1046 Hz) triangle wave */
    static const uint32_t freqs[4] = {523U, 659U, 784U, 1046U};
    uint32_t phase = 0U;
    for (uint32_t i = 0; i < frames; ++i) {
        uint32_t note = (i * 4U) / frames;
        uint32_t note_pos = i % (frames / 4U);
        uint32_t note_len = frames / 4U;
        uint32_t step = (freqs[note] << 16) / rate;
        phase = (phase + step) & 0xFFFFU;
        int32_t tri = (phase < 32768U)
            ? ((int32_t)phase - 16384)
            : (49152 - (int32_t)phase);
        int32_t env = 256;
        if (note_pos < 200U) env = (int32_t)(note_pos * 256U / 200U);
        else if (note_pos > note_len - 400U) env = (int32_t)((note_len - note_pos) * 256U / 400U);
        int32_t s = (tri * env) / 512;
        wr_le16(out + 44U + i * 2U, (uint16_t)(int16_t)s);
    }
    *out_len = total_bytes;
    return 0;
}
