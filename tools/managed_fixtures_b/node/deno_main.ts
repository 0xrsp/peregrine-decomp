// Deno compile entry for the Node wrapper fixtures (same behaviour as app/index.js, ESM). Never run by the tests.
import { checksum } from "./app/lib/util_esm.js";

const MARKER = "PG_NODE_FIXTURE_MARKER_a52f";
const FIXTURE_URL = "https://example.invalid/peregrine/fixture";

let data = "(no asset)";
try {
  data = Deno.readTextFileSync(new URL("./app/assets/data.txt", import.meta.url));
} catch (_e) {
  // asset missing
}
console.log(JSON.stringify({ marker: MARKER, url: FIXTURE_URL, sum: checksum(data), args: Deno.args }));
