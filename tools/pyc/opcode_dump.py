# Dumps the running interpreter's opcode / dis tables as JSON on stdout (run once per CPython 3.5+ by
# tools/pyc/gen_pyc_opcodes.py). Python 3.5 syntax: no f-strings.
import dis
import json
import opcode
import sys


def lst(mod, name):
    v = getattr(mod, name, None)
    return sorted(set(int(x) for x in v)) if v is not None else []


def caches():
    out = [0] * 256
    ice = getattr(opcode, "_inline_cache_entries", None)
    if ice is None:
        return out
    if isinstance(ice, dict):           # 3.13+: by name
        for name, n in ice.items():
            op = opcode.opmap.get(name)
            if op is not None and op < 256:
                out[op] = int(n)
    else:
        for op in range(min(256, len(ice))):
            out[op] = int(ice[op])
    return out


def strs(mod, name):
    v = getattr(mod, name, None)
    if v is None:
        return []
    return [str(x) for x in v]


def main():
    names = [None] * 256
    for name, op in opcode.opmap.items():
        if op < 256:
            names[op] = name
    hasarg = lst(opcode, "hasarg")
    if not hasattr(opcode, "hasarg"):
        hasarg = [op for op in range(256) if names[op] is not None and op >= opcode.HAVE_ARGUMENT]
    nb_ops = getattr(opcode, "_nb_ops", None) or getattr(dis, "_nb_ops", None) or []
    common = []
    for obj in getattr(dis, "_common_constants", []) or []:
        common.append(obj.__name__ if isinstance(obj, type) else repr(obj))
    # dis._is_backward_jump: 3.11 / 3.12 test the substring (POP_JUMP_BACKWARD_IF_* in 3.11), 3.13+ exact names.
    if sys.version_info >= (3, 13):
        jump_back = [op for op in range(256) if names[op] in ("JUMP_BACKWARD", "JUMP_BACKWARD_NO_INTERRUPT")]
    else:
        jump_back = [op for op in range(256) if names[op] and "JUMP_BACKWARD" in names[op]]
    if sys.version_info >= (3, 14) and "END_ASYNC_FOR" in opcode.opmap:
        jump_back.append(opcode.opmap["END_ASYNC_FOR"])
    hasjrel = lst(opcode, "hasjrel")
    if sys.version_info >= (3, 13):
        hasjrel = lst(opcode, "hasjump")
    out = {
        "version": [sys.version_info[0], sys.version_info[1], sys.version_info[2]],
        "magic": int.from_bytes(__import__("importlib.util").util.MAGIC_NUMBER[:2], "little"),
        "have_argument": opcode.HAVE_ARGUMENT,
        "extended_arg": opcode.EXTENDED_ARG,
        "opname": names,
        "hasarg": hasarg,
        "hasconst": lst(opcode, "hasconst"),
        "hasname": lst(opcode, "hasname"),
        "hasjrel": hasjrel,
        "hasjabs": lst(opcode, "hasjabs"),
        "haslocal": lst(opcode, "haslocal"),
        "hasfree": lst(opcode, "hasfree"),
        "hascompare": lst(opcode, "hascompare"),
        "hasnargs": lst(opcode, "hasnargs"),
        "jump_backward": sorted(jump_back),
        "caches": caches(),
        "cmp_op": list(opcode.cmp_op),
        "nb_ops": [[str(a), str(b)] for a, b in nb_ops],
        "intrinsic1": strs(opcode, "_intrinsic_1_descs") or strs(dis, "_intrinsic_1_descs"),
        "intrinsic2": strs(opcode, "_intrinsic_2_descs") or strs(dis, "_intrinsic_2_descs"),
        "common_constants": common,
        "special_methods": strs(opcode, "_special_method_names") or strs(dis, "_special_method_names"),
        "make_function_flags": strs(dis, "MAKE_FUNCTION_FLAGS") or strs(dis, "FUNCTION_ATTR_FLAGS"),
    }
    if "--printable" in sys.argv:
        ranges = []
        lo = None
        for cp in range(0x110000):
            bad = not chr(cp).isprintable()
            if bad and lo is None:
                lo = cp
            elif not bad and lo is not None:
                ranges.append([lo, cp - 1])
                lo = None
        if lo is not None:
            ranges.append([lo, 0x10FFFF])
        out["nonprintable"] = ranges
        out["unidata_version"] = __import__("unicodedata").unidata_version
    sys.stdout.write(json.dumps(out))


main()
