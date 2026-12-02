# Generates src/fmt/python/pyc_opcodes.inc: per-version CPython opcode tables, the pyc magic-number history and the
# Unicode "printable" table used by repr(), from the CPython sources / interpreters themselves (docs/MANAGED.md §3.8).
#
#   python tools/pyc/gen_pyc_opcodes.py [--toolchains DIR] [--cache DIR] [--out FILE]
#
# Sources:
#   3.5 - 3.14   each interpreter in <toolchains>/py-embed/* and <toolchains>/python/cpython-3.*: its own `opcode` /
#                `dis` / `_opcode_metadata` modules, dumped by tools/pyc/opcode_dump.py (run with -I)
#   2.7, 3.0-3.4 no interpreters: Lib/opcode.py of the release tag, downloaded once into --cache and PARSED as text
#                (def_op / name_op / jrel_op / jabs_op / hasX.append lines; never executed)
#   magic numbers Include/internal/pycore_magic_number.h of the newest interpreter (history comment, 2.x and 3.x)
#   printable    str.isprintable() of the newest interpreter (repr escapes non-printable characters)
# The output is committed; rerun only when a CPython version is added.
import argparse
import json
import os
import re
import subprocess
import sys
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
OLD_TAGS = [((2, 7), "v2.7.18"), ((3, 0), "v3.0.1"), ((3, 1), "v3.1.5"), ((3, 2), "v3.2.6"), ((3, 3), "v3.3.7"),
            ((3, 4), "v3.4.10")]
RAW = "https://raw.githubusercontent.com/python/cpython/%s/%s"

# Opcodes whose argument dis shows in a special way (src/fmt/python/pyc_internal.h, enum PySpecial).
SPECIALS = ["EXTENDED_ARG", "LOAD_GLOBAL", "LOAD_ATTR", "LOAD_SUPER_ATTR", "FORMAT_VALUE", "CONVERT_VALUE",
            "MAKE_FUNCTION", "SET_FUNCTION_ATTRIBUTE", "BINARY_OP", "CALL_INTRINSIC_1", "CALL_INTRINSIC_2",
            "LOAD_COMMON_CONSTANT", "LOAD_SPECIAL", "IS_OP", "CONTAINS_OP", "LOAD_FAST_LOAD_FAST",
            "LOAD_FAST_BORROW_LOAD_FAST_BORROW", "STORE_FAST_LOAD_FAST", "STORE_FAST_STORE_FAST", "END_ASYNC_FOR",
            "IMPORT_NAME", "IMPORT_FROM", "LOAD_CONST", "COMPARE_OP", "LOAD_SMALL_INT", "RETURN_CONST",
            "BUILD_CONST_KEY_MAP", "LOAD_METHOD", "CACHE", "RESUME", "MAKE_CLOSURE", "LOAD_CLOSURE",
            "LOAD_FAST_BORROW", "LOAD_CONST_IMMORTAL", "LOAD_CONST_MORTAL"]
RET_OPS = {"RETURN_VALUE", "RETURN_CONST"}
RAISE_OPS = {"RAISE_VARARGS", "RERAISE"}
JUMP_OPS = {"JUMP_FORWARD", "JUMP_ABSOLUTE", "JUMP_BACKWARD", "JUMP_BACKWARD_NO_INTERRUPT", "JUMP",
            "JUMP_NO_INTERRUPT", "CONTINUE_LOOP"}
NO_FLOW_JUMPS = {"END_ASYNC_FOR"}          # has a "target" in dis, but does not jump
INDIRECT_OPS = {"BREAK_LOOP"}               # leaves the loop block: target known only from the block stack


def fetch(cache, tag, path):
    os.makedirs(cache, exist_ok=True)
    local = os.path.join(cache, tag + "_" + path.replace("/", "_"))
    if not os.path.exists(local):
        url = RAW % (tag, path)
        print("download", url, file=sys.stderr)
        with urllib.request.urlopen(url, timeout=60) as r:
            data = r.read()
        with open(local, "wb") as f:
            f.write(data)
    with open(local, "r", encoding="utf-8", errors="replace") as f:
        return f.read()


def parse_old_opcode(text, ver):
    """Lib/opcode.py of 2.7 / 3.0-3.4 as data (regexes, not exec)."""
    names = [None] * 256
    lists = {k: [] for k in ("hasconst", "hasname", "hasjrel", "hasjabs", "haslocal", "hasfree", "hascompare",
                                  "hasnargs")}
    kinds = {"name_op": "hasname", "jrel_op": "hasjrel", "jabs_op": "hasjabs"}
    have_arg = ext = None
    for m in re.finditer(r"^(def_op|name_op|jrel_op|jabs_op)\('(\w+)',\s*(\d+)\)", text, re.M):
        fn, name, op = m.group(1), m.group(2), int(m.group(3))
        names[op] = name
        if fn in kinds:
            lists[kinds[fn]].append(op)
    for m in re.finditer(r"^(has\w+)\.append\((\d+)\)", text, re.M):
        if m.group(1) in lists:
            lists[m.group(1)].append(int(m.group(2)))
    m = re.search(r"^HAVE_ARGUMENT\s*=\s*(\d+)", text, re.M)
    have_arg = int(m.group(1))
    m = re.search(r"^EXTENDED_ARG\s*=\s*(\d+)", text, re.M)
    ext = int(m.group(1))
    m = re.search(r"cmp_op\s*=\s*\(([^)]*)\)", text, re.S)
    cmp_op = re.findall(r"'([^']*)'", m.group(1))
    return {
        "version": [ver[0], ver[1], 0], "magic": 0, "have_argument": have_arg, "extended_arg": ext, "opname": names,
        "hasarg": [op for op in range(have_arg, 256) if names[op] is not None],
        "hasconst": sorted(set(lists["hasconst"])), "hasname": sorted(set(lists["hasname"])),
        "hasjrel": sorted(set(lists["hasjrel"])), "hasjabs": sorted(set(lists["hasjabs"])),
        "haslocal": sorted(set(lists["haslocal"])), "hasfree": sorted(set(lists["hasfree"])),
        "hascompare": sorted(set(lists["hascompare"])), "hasnargs": sorted(set(lists["hasnargs"])),
        "jump_backward": [], "caches": [0] * 256,
        "cmp_op": cmp_op, "nb_ops": [], "intrinsic1": [], "intrinsic2": [], "common_constants": [],
        "special_methods": [], "make_function_flags": [],
    }


def interpreters(tc):
    found = []
    emb = os.path.join(tc, "py-embed")
    if os.path.isdir(emb):
        for d in os.listdir(emb):
            exe = os.path.join(emb, d, "python.exe")
            if os.path.exists(exe):
                found.append(exe)
    py = os.path.join(tc, "python")
    if os.path.isdir(py):
        for d in os.listdir(py):
            if re.match(r"cpython-3\.\d+\.\d+-", d):
                exe = os.path.join(py, d, "python.exe")
                if os.path.exists(exe):
                    found.append(exe)
    return found


def dump(exe, printable=False):
    args = [exe, "-I", os.path.join(HERE, "opcode_dump.py")]
    if printable:
        args.append("--printable")
    out = subprocess.check_output(args)
    return json.loads(out.decode("utf-8"))


def magic_history(newest_exe):
    """Every magic number listed in the history comment of pycore_magic_number.h (2.x and 3.x)."""
    hdr = os.path.join(os.path.dirname(newest_exe), "Include", "internal", "pycore_magic_number.h")
    with open(hdr, "r", encoding="utf-8") as f:
        text = f.read()
    rows = []
    in3000 = False
    for line in text.splitlines():
        m = re.match(r"\s*Python (\d)\.(\d+)(?:\.\d+)?([a-z]*\d*):?\s+(\d{4,5})\b", line)
        if m:
            rows.append(((int(m.group(1)), int(m.group(2))), m.group(3), int(m.group(4))))
            in3000 = False
            continue
        m = re.match(r"\s*Python 3000:\s+(\d{4})\b", line)
        if m:
            rows.append(((3, 0), "a0", int(m.group(1))))
            in3000 = True
            continue
        m = re.match(r"\s+(\d{4})\s+\(", line)
        if m and in3000:
            rows.append(((3, 0), "a0", int(m.group(1))))
    return rows


def c_str(s):
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def c_list(name, items):
    if not items:
        return "static const char* const %s[1] = { nullptr };" % name, 0
    body = ", ".join(c_str(x) for x in items)
    return "static const char* const %s[] = { %s };" % (name, body), len(items)


def op_rows(d):
    ver = d["version"]
    names = d["opname"]
    hasarg = set(d["hasarg"])
    order = [("PYK_CONST", "hasconst"), ("PYK_NAME", "hasname"), ("PYK_JABS", "hasjabs"), ("PYK_JREL", "hasjrel"),
             ("PYK_LOCAL", "haslocal"), ("PYK_FREE", "hasfree"), ("PYK_COMPARE", "hascompare"),
             ("PYK_NARGS", "hasnargs")]
    sets = {k: set(d[k]) for _, k in order}
    back = set(d["jump_backward"])
    rows = []
    for op in range(256):
        name = names[op]
        if name is None:
            rows.append('{ "<%d>", PYK_PLAIN, 0, FLOW_INVALID, 0, PYS_NONE }' % op)
            continue
        kind = "PYK_PLAIN"
        for k, lst in order:
            if op in sets[lst]:
                kind = k
                break
        flags = []
        if op in hasarg:
            flags.append("PYO_ARG")
        if op in back:
            flags.append("PYO_BACK")
        jump = kind in ("PYK_JREL", "PYK_JABS")
        if name in RET_OPS:
            flow = "FLOW_RET"
        elif name in RAISE_OPS:
            flow = "FLOW_TRAP"
        elif name in INDIRECT_OPS:
            flow = "FLOW_JMP_IND"
        elif jump and name in NO_FLOW_JUMPS:
            flow = "FLOW_NONE"
        elif jump and name in JUMP_OPS:
            flow = "FLOW_JMP"
        elif jump:
            flow = "FLOW_JCC"
        else:
            flow = "FLOW_NONE"
        special = "PYS_" + name if name in SPECIALS else "PYS_NONE"
        rows.append('{ "%s", %s, %s, %s, %d, %s }' % (name, kind, " | ".join(flags) or "0", flow, d["caches"][op],
                                                      special))
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--toolchains", default=os.path.join(ROOT, ".toolchains"))
    ap.add_argument("--cache", default=None)
    ap.add_argument("--out", default=os.path.join(ROOT, "src", "fmt", "python", "pyc_opcodes.inc"))
    a = ap.parse_args()
    cache = a.cache or os.path.join(a.toolchains, "cache", "cpython-src")

    tables = {}
    for ver, tag in OLD_TAGS:
        tables[ver] = parse_old_opcode(fetch(cache, tag, "Lib/opcode.py"), ver)
    exes = interpreters(a.toolchains)
    newest = None
    for exe in exes:
        d = dump(exe)
        ver = (d["version"][0], d["version"][1])
        tables[ver] = d
        if newest is None or ver > newest[0]:
            newest = (ver, exe)
    if newest is None:
        sys.exit("no CPython interpreters under " + a.toolchains)
    uni = dump(newest[1], printable=True)

    hist = magic_history(newest[1])
    # Final-release magic per version: the interpreters' own; for old versions the last listed one.
    finals = {}
    for ver, _, magic in hist:
        finals[ver] = max(finals.get(ver, 0), magic) if ver[0] == 3 else magic
    for ver, d in tables.items():
        if d["magic"]:
            finals[ver] = d["magic"]

    out = []
    out.append("// Generated by tools/pyc/gen_pyc_opcodes.py from the CPython sources / interpreters. Do not edit.")
    out.append("// Unicode printable table: Python %d.%d.%d (Unicode %s)." % (tuple(uni["version"]) + (uni["unidata_version"],)))
    out.append("// clang-format off")
    out.append("")
    vers = sorted(tables)
    for ver in vers:
        d = tables[ver]
        tag = "%d%02d" % ver
        out.append("// Python %d.%d%s" % (ver[0], ver[1], (" (%d.%d.%d)" % tuple(d["version"])) if d["version"][2] else
                                          " (Lib/opcode.py)"))
        out.append("static const PyOpRow PY_OPS_%s[256] = {" % tag)
        out.extend("    " + r + "," for r in op_rows(d))
        out.append("};")
        for key, cname in (("cmp_op", "CMP"), ("intrinsic1", "INTR1"), ("intrinsic2", "INTR2"),
                           ("common_constants", "COMMON"), ("special_methods", "SPECIAL"),
                           ("make_function_flags", "FNFLAGS")):
            line, _ = c_list("PY_%s_%s" % (cname, tag), d[key])
            out.append(line)
        line, _ = c_list("PY_NBOPS_%s" % tag, [b for _, b in d["nb_ops"]])
        out.append(line)
        out.append("")
    out.append("static const PyOpTable PY_OP_TABLES[] = {")
    for ver in vers:
        d = tables[ver]
        tag = "%d%02d" % ver
        def cnt(k):
            return len(d[k])
        out.append("    { 0x%02X%02X, %d, %d, %d, PY_OPS_%s, PY_CMP_%s, %d, PY_NBOPS_%s, %d, PY_INTR1_%s, %d, PY_INTR2_%s, %d, "
                   "PY_COMMON_%s, %d, PY_SPECIAL_%s, %d, PY_FNFLAGS_%s, %d }," %
                   (ver[0], ver[1], finals.get(ver, 0), d["have_argument"], d["extended_arg"], tag, tag, cnt("cmp_op"),
                    tag, len(d["nb_ops"]), tag, cnt("intrinsic1"), tag, cnt("intrinsic2"), tag,
                    cnt("common_constants"), tag, cnt("special_methods"), tag, cnt("make_function_flags")))
    out.append("};")
    out.append("")
    # Magic history: one row per listed magic, sorted, with its version and release tag (a / b / rc / '').
    out.append("static const PyMagicRow PY_MAGICS[] = {")
    seen = set()
    for ver, tag, magic in sorted(hist, key=lambda r: r[2]):
        if magic in seen:
            continue
        seen.add(magic)
        out.append("    { %d, 0x%02X%02X, %s }," % (magic, ver[0], ver[1], c_str(tag)))
    out.append("};")
    out.append("")
    out.append("static const PyUniRange PY_NONPRINTABLE[] = {")
    rows = uni["nonprintable"]
    for i in range(0, len(rows), 6):
        out.append("    " + " ".join("{ 0x%X, 0x%X }," % (lo, hi) for lo, hi in rows[i:i + 6]))
    out.append("};")
    text = "\n".join(out) + "\n"
    with open(a.out, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    print("wrote", a.out, "(%d versions, %d magics, %d non-printable ranges)" % (len(vers), len(seen), len(rows)))


main()
