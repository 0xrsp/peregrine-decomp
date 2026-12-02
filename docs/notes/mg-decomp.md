# mg-decomp: decompressors and crypto helpers (docs/MANAGED.md §2.9)

Agent notes, 2026-12-01 overnight run. To be folded into MANAGED.md §2.9 / DESIGN.md (§12 decisions, §14 numbers)
by the integrator.

## What was built

| File | What |
|---|---|
| `src/core/bzip2.h/.cpp` | Own bzip2 decoder: standard multi-stream `.bz2` (`bzip2_decode`) and the NSIS variant (`bzip2_decode_nsis`); `bz_crc32` |
| `src/core/lzx.h/.cpp` | Own LZX decoder (CAB flavour, window 2^15..2^21) with a per-frame streaming API, MSZIP per-block decoder on top of `core/inflate.cpp`, and `cab_folder_decode` for a whole CAB folder (none / MSZIP / LZX) |
| `src/core/bcrypt_util.h/.cpp` | Win32 BCrypt wrappers: MD5 / SHA-1 / SHA-256 / SHA-384 / SHA-512 (one-shot + incremental), HMAC, AES ECB / CBC / CFB8 / CFB128 / CTR, PKCS#7 unpad |
| `src/core/inflate.cpp`, `core/decompress.h` | +`inflate_raw_append` (4 lines): inflate into an existing `DecBuf` whose bytes are back-reference history (MSZIP) |
| `tools/gen_decomp_vectors.py` | Generates the committed vectors `tests/data/vec_mg_*` (bz2 via Python, NSIS via makensis 2.46 / 3.11, CABs via Windows `makecab.exe`) |
| `tests/test_decomp_bzip2.cpp`, `test_decomp_lzx.cpp`, `test_decomp_bcrypt.cpp` | Vectors, caps, truncation, per-frame API, mutation fuzz |

All decoders follow the `core/decompress.h` contract: `(src, n, cap, DecBuf* out)` returning `DecStatus`; never more
than `cap` bytes out (`DEC_LIMIT` + the first `cap` bytes), never past `n`, `DEC_BAD` on corrupt input. The
decompression budget (MANAGED.md §2.10) is the caller's `cap`: pass the remaining per-file budget, subtract
`out.size` afterwards (as `fmt/uefi.cpp` does).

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
  `DEC_BAD`: flag as unsupported before calling.
- **Digests**: `bcr_hash(BCR_SHA256, p, n, digest)`; incremental `bcr_hash_begin/update/end`; `bcr_hex` for display.
- **AES**: `bcr_aes_decrypt(mode, key, key_len, iv, src, n, dst)` (in place allowed). PyInstaller < 6 `--key`:
  - 4.0–5.x (checked in the PyInstaller 5.13.2 sources in `.toolchains/venvs/py3.10`, `pyimod01_archive.py`):
    key = the `--key` string from `pyimod00_crypto_key.key`, truncated to 16 chars or **zero-filled on the left**
    (`str.zfill(16)`, i.e. `'0'` characters), AES-128; each encrypted PYZ entry = 16-byte IV + `tinyaes`
    CTR (`CTR_xcrypt_buffer`: 128-bit big-endian counter starting at the IV) = `BCR_AES_CTR`.
  - 3.x (pycrypto `AES.new(key, AES.MODE_CFB, iv)`, default `segment_size=8`) = `BCR_AES_CFB8`, same IV prefix.
    Not verified on a real 3.x build (no PyInstaller 3 / pycrypto in the toolchains); from the 3.x source layout.

## Decisions

- **Separate headers** (`core/bzip2.h`, `core/lzx.h`, `core/bcrypt_util.h`) instead of growing `decompress.h`:
  fewer merge conflicts tonight; they include `decompress.h` and use its types. Only `inflate_raw_append` went into
  `decompress.h` because it is an inflate entry point.
- **bzip2 randomised blocks** (bzip2 ≤ 0.9.0, 1998) are rejected with `DEC_BAD`: supporting them needs the
  512-entry `rNums` table from the reference sources (not copied, license / no-copy rule). No modern encoder writes
  them.
- **bzip2 selectors**: more than 18002 are read and ignored (as bzip2 1.0.8 after CVE-2019-12900).
- **Huffman sets**: over-subscribed code-length sets fail; incomplete ones are accepted (an unused code fails when
  it is decoded). Same for bzip2 and LZX.
- **NSIS bzip2**: fixed 900 000-byte block limit, no CRC, no randomised bit, 1-byte block signature (0x31 / 0x17).
  Confirmed by decoding makensis 2.46 / 3.11 output.
- **LZX per frame**: each CFDATA block is decoded from its own bytes (the encoder realigns the bitstream to 16 bits
  at every 32 KiB frame end). A match may run past a frame end (the extra bytes start the next frame) but not past
  its LZX block end (`DEC_BAD`). The circular window is 2^window_bits; E8 translation is undone on the output copy
  of each frame (frames < 32768 only, the last 10 bytes of a frame untouched), as the format describes.
- **LZX uncompressed blocks**: 1..16 bits of padding before R0..R2; the pad byte after an odd-length block is
  skipped before the next block header, or at the frame end when it is the frame's last input byte.
- **LZX failure is sticky** until `lzx_reset` / `mszip_reset`: later frames depend on the broken state.
- **AES** CTR and CFB128 are built on BCrypt ECB (keystream blocks encrypted in 64 KiB batches): BCrypt has no CTR,
  and CFB128 in BCrypt rejects a partial last block. CFB8 uses BCrypt's CFB with `BCRYPT_MESSAGE_BLOCK_LENGTH` = 1.
  ECB / CBC are native and need whole blocks (no implicit padding: `bcr_pkcs7_unpad`).
- **BCrypt pseudo-handles** (`BCRYPT_SHA256_ALG_HANDLE`, ...; Windows 10+): no provider handles, no global state,
  thread-safe. `bcrypt.lib` comes in through `#pragma comment(lib)` in `bcrypt_util.cpp` (no CMake edit).
- **Extra algorithms** beyond the plan: SHA-384 / SHA-512 (APK signature scheme v2/v3 use SHA-512 chunked digests)
  and HMAC (cheap, same API).
- **Test vectors** live in `tests/data/vec_mg_*` (copied next to the fixtures by `tests/fixtures/raw.cmake`), all
  small (largest 38 KiB); file contents are checked by SHA-256 so the C++ side needs no mirror of the generators.

## Measured (release build, this machine, single thread)

- Real CABs vs Windows `expand.exe` (scratch tool, byte-identical output):
  `C:\Windows\System32\SecureBootUpdates\BucketConfidenceData.cab` (MSZIP, 6320 blocks, 207 MB out): 0.90 s
  (≈ 230 MB/s); `C:\Windows\servicing\FodMetadata\FoDMetadata_Client.cab` (LZX 2^15, 455 files, 3.9 MB): 9 ms
  (≈ 430 MB/s).
- Test vectors exercise: LZX verbatim + aligned + uncompressed blocks, E8 translation on (makecab writes
  translation size 12 000 000), windows 2^15 / 2^16 / 2^17 / 2^21, blocks spanning frames.

## Known gaps

- bzip2 randomised blocks (see above). No streaming bzip2 API (whole input in memory; output bounded by `cap`).
- LZX: CAB flavour only (no LZX DELTA / WIM / CHM reset intervals). Quantum not implemented.
- CAB checksum (CFDATA.csum) is not computed or verified.
- PyInstaller 3.x CFB8 layout not checked against a real build.
