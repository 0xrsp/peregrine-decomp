#pragma once
// Byte entropy (Shannon, bits per byte, 0..8) of image bytes: list_segments and the GUI (Summary sections, segment
// list, the listing overview strip).
#include "fmt/image.h"

// Entropy of a 256-entry byte histogram over `n` bytes (0 when n is 0).
f32 byte_entropy_bits(const u32* hist, u64 n);
// Adds `n` bytes to a 256-entry histogram.
void byte_hist_add(u32* hist, const u8* p, u64 n);
// Entropy of a segment's file-backed bytes (min(file_size, vsize), clipped to the image); < 0 when it has none.
f32 image_segment_entropy(const Image* img, u32 seg);
