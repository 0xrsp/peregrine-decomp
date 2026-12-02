// Peregrine Node wrapper fixture entry (SEA / pkg / nexe / Bun / Deno / asar). Never run by the tests.
"use strict";
const path = require("path");
const fs = require("fs");
const util = require("./lib/util.js");

const MARKER = "PG_NODE_FIXTURE_MARKER_a52f";
const URL = "https://example.invalid/peregrine/fixture";

function main(argv) {
  let data = "";
  try {
    data = fs.readFileSync(path.join(__dirname, "assets", "data.txt"), "utf8");
  } catch (e) {
    data = "(no asset)";
  }
  console.log(JSON.stringify({ marker: MARKER, url: URL, sum: util.checksum(data), args: argv.slice(2) }));
  return 0;
}

process.exitCode = main(process.argv);
