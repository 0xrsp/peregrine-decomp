# mg-decomp: decompressors and crypto helpers (docs/MANAGED.md §2.9)

Agent notes, 2026-12-01 overnight run. To be folded into MANAGED.md §2.9 / §6 (Brotli question answered) and
DESIGN.md (§12 decisions, §14 numbers) by the integrator.

## What was built

| File | What |
|---|---|
| `src/core/bzip2.h/.cpp` | Own bzip2 decoder: standard multi-stream `.bz2` (`bzip2_decode`) and the NSIS variant (`bzip2_decode_nsis`); `bz_crc32` |
| `src/core/lzx.h/.cpp` | Own LZX decoder (CAB flavour, window 2^15..2^21) with a per-frame streaming API, MSZIP per-block decoder on top of `core/inflate.cpp`, and `cab_folder_decode` for a whole CAB folder (none / MSZIP / LZX) |
| `src/core/brotli.h/.cpp` | Own Brotli decoder (RFC 7932): `brotli_decode`, `brotli_dictionary` |
| `src/core/brotli_dict.inc` | Generated: RFC 7932 static dictionary (raw-deflated, 122 784 -> 58 883 bytes, inflated once on first use) + the 121 transforms |
| `src/core/bcrypt_util.h/.cpp` | Win32 BCrypt wrappers: MD5 / SHA-1 / SHA-256 / SHA-384 / SHA-512 (one-shot + incremental), HMAC, AES ECB / CBC / CFB8 / CFB128 / CTR, PKCS#7 unpad |
| `src/core/inflate.cpp`, `core/decompress.h` | +`inflate_raw_append` (4 lines): inflate into an existing `DecBuf` whose bytes are back-reference history (MSZIP) |
| `tools/gen_decomp_vectors.py` | Generates the committed vectors `tests/data/vec_mg_*`: bz2 (Python), NSIS (makensis 2.46 / 3.11), CAB (Windows `makecab.exe`), Brotli (google/brotli via Node: `tools/brotli_compress.js`) + crafted Brotli streams (`tools/brotli_craft.py`) checked against Node's decoder |
| `tools/gen_brotli_dict.py`, `tools/brotli_transforms.py` | Generate `brotli_dict.inc`; the transform table is checked against the RFC's own CRC-32 check value (648 bytes, 0x3d965f81) |
| `tests/test_decomp_bzip2.cpp`, `test_decomp_lzx.cpp`, `test_decomp_brotli.cpp`, `test_decomp_bcrypt.cpp` | Vectors, caps, truncation, per-frame API, mutation fuzz |

All decoders follow the `core/decompress.h` contract: `(src, n, cap, DecBuf* out)` returning `DecStatus`; never more
than `cap` bytes out (`DEC_LIMIT` + the first `cap` bytes), never past `n`, `DEC_BAD` on corrupt input. The
decompression budget (MANAGED.md §2.10) is the caller's `cap`: pass the remaining per-file budget, subtract
`out.size` afterwards (as `fmt/uefi.cpp` does). No budget struct was added: that belongs to the M13 container
work (other agent); every new decoder already takes the cap.

Regenerate everything (from the repo root; NSIS from the main checkout's `.toolchains`):
```
python -I tools/gen_brotli_dict.py <node.exe | bun.exe | System.IO.Compression.Native.dll | 122784-byte dict> src/core/brotli_dict.inc
python -I tools/gen_decomp_vectors.py tests/data [--only bzip2|nsis|cab|brotli] [--makensis2 P] [--makensis3 P] [--node P]
```
NSIS vectors embed timestamps, so regenerating them changes the bytes (the tests only check the payload).

## How to use

- **bzip2** (NSIS, old Inno): `bzip2_decode(src, n, cap, &out)` for standard streams (Inno `bzip2` chunks).
  NSIS: `bzip2_decode_nsis(src, n, cap, &out, &consumed)`. Solid NSIS = one stream right after the 28-byte
  firstheader; non-solid = `[u32 size | 0x80000000][stream]` per block (high bit clear = stored). Verified on
  makensis 2.46 and 3.11 output.
- **CAB** (MSI reader): collect the folder's CFDATA payloads as `LzxBlockRef {data, cbData, cbUncomp}` and call
  `cab_folder_decode(CFFOLDER.typeCompress, blocks, count, cap, &out)`. To stream instead (big folders, extract one
  file without holding the folder): `lzx_create(window_bits)` + `lzx_decode_frame()` per CFDATA in order
  (`lzx_reset` at each folder start), or `mszip_init` + `mszip_decode_block`. Blocks split across cabinets
  (cbUncomp = 0 continuation) must be concatenated by the CAB reader before decoding. Quantum (method 2) returns
  `DEC_BAD`: flag as unsupported before calling. `tests/test_decomp_lzx.cpp` has a minimal CAB walk (header,
  reserve fields, first folder, CFDATA, CFFILE) that shows the field offsets.
- **Brotli** (`pkg --compress Brotli`, `.br`): `brotli_decode(src, n, cap, &out, &consumed)`. One stream; trailing
  bytes are ignored and `consumed` says where the stream ended.
- **Digests**: `bcr_hash(BCR_SHA256, p, n, digest)`; incremental `bcr_hash_begin/update/end`; `bcr_hex` for display;
  `bcr_hmac`.
- **AES**: `bcr_aes_decrypt(mode, key, key_len, iv, src, n, dst)` (in place allowed). PyInstaller < 6 `--key`:
  - 4.0–5.x (checked in the PyInstaller 5.13.2 sources in `.toolchains/venvs/py3.10`, `pyimod01_archive.py` and
    `archive/pyz_crypto.py`): key = the `--key` string from `pyimod00_crypto_key.key`, truncated to 16 chars or
    **zero-filled on the left** (`str.zfill(16)`, i.e. `'0'` characters), AES-128; each encrypted PYZ entry =
    16-byte IV + `tinyaes` CTR (`CTR_xcrypt_buffer`: 128-bit big-endian counter starting at the IV) =
    `BCR_AES_CTR`. The test has this exact layout.
  - 3.x (pycrypto `AES.new(key, AES.MODE_CFB, iv)`, default `segment_size=8`) = `BCR_AES_CFB8`, same IV prefix.
    Not verified on a real 3.x build (no PyInstaller 3 / pycrypto in the toolchains, and `tinyaes` is not installed
    in the 5.13 venv either, so no real encrypted fixture was built).

## Decisions

- **Brotli (MANAGED.md open question 6): implemented**, own decoder (~700 lines + generated data). The static
  dictionary could not be generated "from the RFC text" without downloading the RFC file (the run had no permission
  to download files), so `tools/gen_brotli_dict.py` takes the dictionary from any local file that embeds it
  verbatim and checks its SHA-256 (`20e42eb1…5c70`); node.exe, bun.exe and .NET's System.IO.Compression.Native.dll
  all hold identical bytes, and a crafted stream that references every dictionary word decodes identically in
  google/brotli (Node) — so the data equals the RFC's Appendix A. The transforms were read from RFC Appendix B and
  verified with the RFC's CRC-32 check of the serialised table. Data, not code: nothing was copied from brotli's
  sources. The script also accepts a raw 122 784-byte file (e.g. one extracted from the RFC's hex dump later).
- **Dictionary storage**: raw deflate in the `.inc` (223 KB of source instead of ~600 KB for a plain byte array),
  inflated once with the existing `inflate_raw` under `InitOnceExecuteOnce` (thread-safe, 120 KB static buffer).
- **Brotli window**: the output buffer is the window (decoded linearly, never wrapped), so a 16 MiB window costs no
  extra memory; distances are still limited to `min(window, output so far)` as the RFC requires (larger = dictionary
  reference). The large-window extension (WBITS code 1 in the 3-bit field) is rejected.
- **Brotli prefix codes**: complex codes must be complete (Kraft sum exact), as the RFC requires; simple codes
  with duplicate or out-of-range symbols fail. Copies / dictionary words that would run past the meta-block end fail.
- **Separate headers** (`core/bzip2.h`, `core/lzx.h`, `core/brotli.h`, `core/bcrypt_util.h`) instead of growing
  `decompress.h`: fewer merge conflicts tonight; they include `decompress.h` and use its types. Only
  `inflate_raw_append` went into `decompress.h` because it is an inflate entry point.
- **bzip2 randomised blocks** (bzip2 ≤ 0.9.0, 1998) are rejected with `DEC_BAD`: supporting them needs the
  512-entry `rNums` table from the reference sources (not copied, license / no-copy rule). No modern encoder writes
  them.
- **bzip2 selectors**: more than 18002 are read and ignored (as bzip2 1.0.8 after CVE-2019-12900).
- **Huffman sets** (bzip2, LZX): over-subscribed code-length sets fail; incomplete ones are accepted (an unused code
  fails when it is decoded).
- **NSIS bzip2**: fixed 900 000-byte block limit, no CRC, no randomised bit, 1-byte block signature (0x31 / 0x17).
  Confirmed by decoding makensis 2.46 / 3.11 output.
- **LZX per frame**: each CFDATA block is decoded from its own bytes (the encoder realigns the bitstream to 16 bits
  at every 32 KiB frame end). A match may run past a frame end (the extra bytes start the next frame) but not past
  its LZX block end (`DEC_BAD`). The circular window is 2^window_bits; E8 translation is undone on the output copy
  of each frame (frames < 32768 only, the last 10 bytes of a frame untouched), as the format describes.
- **LZX uncompressed blocks**: 1..16 bits of padding before R0..R2; the pad byte after an odd-length block is
  skipped before the next block header, or at the frame end when it is the frame's last input byte.
- **LZX / MSZIP failure is sticky** until `lzx_reset` / `mszip_reset`: later frames depend on the broken state.
- **AES** CTR and CFB128 are built on BCrypt ECB (keystream blocks encrypted in 64 KiB batches): BCrypt has no CTR,
  and CFB128 in BCrypt rejects a partial last block. CFB8 uses BCrypt's CFB with `BCRYPT_MESSAGE_BLOCK_LENGTH` = 1.
  ECB / CBC are native and need whole blocks (no implicit padding: `bcr_pkcs7_unpad`).
- **BCrypt pseudo-handles** (`BCRYPT_SHA256_ALG_HANDLE`, ...; Windows 10+): no provider handles, no global state,
  thread-safe. `bcrypt.lib` comes in through `#pragma comment(lib)` in `bcrypt_util.cpp` (no CMake edit).
- **Extra algorithms** beyond the plan: SHA-384 / SHA-512 (APK signature scheme v2/v3 use SHA-512 chunked digests)
  and HMAC (cheap, same API).
- **Test vectors** live in `tests/data/vec_mg_*` (copied next to the fixtures by `tests/fixtures/raw.cmake`), all
  small (largest 38 KiB, 330 KiB in total); file contents are checked by SHA-256 so the C++ side needs no mirror of
  the Python generators.
- **No CLI command** was added: these are library functions; the container / installer readers (other agents) are
  their users and CLI-visible through `members` / `extract`. Verification was done with scratch tools against
  Windows `expand.exe` and Node instead (below).

## Measured (release build, this machine, single thread, 2026-12-01)

- Real CABs vs Windows `expand.exe` (scratch tool, byte-identical output for every file):
  `C:\Windows\System32\SecureBootUpdates\BucketConfidenceData.cab` (MSZIP, 6320 blocks, 35 files, 207 MB out):
  0.90 s (≈ 230 MB/s); `C:\Windows\servicing\FodMetadata\FoDMetadata_Client.cab` (LZX 2^15, 455 files, 3.9 MB):
  9 ms (≈ 430 MB/s).
- 4.58 MB of this repo's sources: bzip2 -9 (0.95 MB) 108 ms = 42 MB/s; Brotli q11 / lgwin 24 (0.93 MB) 19 ms =
  237 MB/s, q5 25 ms = 185 MB/s, q1 29 ms = 157 MB/s (Node 22's google/brotli: 14–15 ms on the same files).
- Long fuzz (scratch harness, 20 000 mutations per vector + 20 000 noise inputs per decoder, 300 000 inputs):
  0 crashes; worst single input 353 ms (corrupted NSIS bzip2 block expanding long runs up to the 8 MiB cap), all
  others < 20 ms. The in-tree quick fuzz runs ~2 500 inputs per decoder in < 1 s.
- Coverage of the committed vectors: LZX verbatim + aligned + uncompressed blocks, E8 translation (makecab writes
  translation size 12 000 000), windows 2^15 / 2^16 / 2^17 / 2^21, blocks spanning frames; Brotli qualities
  0 / 2 / 5 / 7 / 9 / 11, windows 2^10..2^24, all four context modes, block switching for all three categories,
  NPOSTFIX / NDIRECT, every dictionary word, all 121 transforms (Ferment on 1- / 2- / 3-byte UTF-8 lead bytes),
  uncompressed + metadata meta-blocks.

## Known gaps

- bzip2 randomised blocks (see above). No streaming bzip2 / Brotli API (whole input in memory; output bounded by
  `cap`); fine for installer / pkg payloads, revisit for multi-GB members.
- LZX: CAB flavour only (no LZX DELTA / WIM / CHM reset intervals). Quantum not implemented.
- CAB checksum (CFDATA.csum) is not computed or verified.
- PyInstaller 3.x CFB8 layout not checked against a real build; no real `--key` PyInstaller fixture (tinyaes missing).
- `brotli_dict.inc` regeneration needs a binary embedding the dictionary (or the dictionary extracted from the
  RFC's Appendix A hex dump), not the RFC text itself.
