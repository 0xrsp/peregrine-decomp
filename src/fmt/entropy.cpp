// Byte entropy (fmt/entropy.h).
#include "fmt/entropy.h"
#include <math.h>
#include <string.h>

f32 byte_entropy_bits(const u32* hist, u64 n) {
    if (!n) return 0.0f;
    f64 h = 0.0;
    for (u32 i = 0; i < 256; ++i) {
        if (!hist[i]) continue;
        const f64 p = (f64)hist[i] / (f64)n;
        h -= p * log2(p);
    }
    return (f32)h;
}

void byte_hist_add(u32* hist, const u8* p, u64 n) {
    // Four sub-histograms: runs of the same byte don't serialize on one counter.
    u32 h[4][256];
    memset(h, 0, sizeof(h));
    u64 i = 0;
    for (; i + 4 <= n; i += 4) {
        ++h[0][p[i]];
        ++h[1][p[i + 1]];
        ++h[2][p[i + 2]];
        ++h[3][p[i + 3]];
    }
    for (; i < n; ++i) ++h[0][p[i]];
    for (u32 b = 0; b < 256; ++b) hist[b] += h[0][b] + h[1][b] + h[2][b] + h[3][b];
}

f32 image_segment_entropy(const Image* img, u32 seg) {
    if (seg >= img->seg_count || !img->mem) return -1.0f;
    const Segment& s = img->segs[seg];
    if (s.rva >= img->mem_size) return -1.0f;
    u64 n = s.file_size < s.vsize ? s.file_size : s.vsize;
    if (n > img->mem_size - s.rva) n = img->mem_size - s.rva;
    if (!n) return -1.0f;
    u32 hist[256];
    memset(hist, 0, sizeof(hist));
    byte_hist_add(hist, img->mem + s.rva, n);
    return byte_entropy_bits(hist, n);
}
