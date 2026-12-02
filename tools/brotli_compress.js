// Brotli reference encoder for tools/gen_decomp_vectors.py (Node or Bun zlib, i.e. google/brotli):
//   node tools/brotli_compress.js IN OUT QUALITY LGWIN [MODE]       MODE: generic | text | font
// Also decodes: node tools/brotli_compress.js --decode IN OUT
const fs = require("fs");
const zlib = require("zlib");

const a = process.argv.slice(2);
if (a[0] === "--decode") {
    fs.writeFileSync(a[2], zlib.brotliDecompressSync(fs.readFileSync(a[1])));
} else {
    const modes = { generic: zlib.constants.BROTLI_MODE_GENERIC, text: zlib.constants.BROTLI_MODE_TEXT,
                    font: zlib.constants.BROTLI_MODE_FONT };
    const data = fs.readFileSync(a[0]);
    const out = zlib.brotliCompressSync(data, {
        params: {
            [zlib.constants.BROTLI_PARAM_QUALITY]: parseInt(a[2]),
            [zlib.constants.BROTLI_PARAM_LGWIN]: parseInt(a[3]),
            [zlib.constants.BROTLI_PARAM_MODE]: modes[a[4] || "generic"],
            [zlib.constants.BROTLI_PARAM_SIZE_HINT]: data.length,
        },
    });
    fs.writeFileSync(a[1], out);
}
