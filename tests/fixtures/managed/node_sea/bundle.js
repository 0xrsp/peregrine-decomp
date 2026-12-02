"use strict";
var __commonJS = (cb, mod) => () => (mod || cb((mod = { exports: {} }).exports, mod), mod.exports);

// build/managed_fixtures_b/node_sea/app/lib/util.js
var require_util = __commonJS(function(exports2, module2) {
  function checksum(text) {
    let h = 2166136261 >>> 0;
    for (let i = 0;i < text.length; i++) {
      h ^= text.charCodeAt(i);
      h = Math.imul(h, 16777619) >>> 0;
    }
    return h;
  }
  module2.exports = { checksum };
});

// build/managed_fixtures_b/node_sea/app/index.js
var __dirname = "K:\\source\\peregrine-decomp\\.claude\\worktrees\\wf_c3a4e4a7-b61-6\\build\\managed_fixtures_b\\node_sea\\app";
var path = require("path");
var fs = require("fs");
var util = require_util();
var MARKER = "PG_NODE_FIXTURE_MARKER_a52f";
var URL = "https://example.invalid/peregrine/fixture";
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
