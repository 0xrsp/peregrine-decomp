# Marshal edge cases for the `marshal` reader: one blob per (case, marshal format version) written by the running
# interpreter, plus the CPython reader's own view of each blob as ground truth. Valid on Python 3.5+.
#
#   python py_marshal.py <out_dir>
#
# Outputs in <out_dir>: m<V>_<case>.bin (marshal.dumps(obj, V)) for V = 0 .. marshal.version, and marshal.txt:
#   <file> <size> <sha256-prefix> <repr(marshal.loads(blob))>
# Sets / frozensets hold ints only and dicts are built in a fixed order, so the bytes don't depend on hash seeds.
import hashlib
import marshal
import os
import sys


def cases():
    shared_list = [1, 2]
    shared_str = "shared string value"
    shared_tuple = ("t", 1)
    c = [
        ("singletons", (None, True, False, Ellipsis, StopIteration)),
        ("ints", (0, 1, -1, 255, 2 ** 15 - 1, 2 ** 15, 2 ** 30, 2 ** 31 - 1, -2 ** 31, 2 ** 31, -2 ** 31 - 1,
                  2 ** 62, -2 ** 63, 2 ** 100, -(2 ** 100), 2 ** 1000)),
        ("floats", (0.0, -0.0, 1.5, -2.25, 1e308, 5e-324, float("inf"), float("-inf"), 0.1)),
        ("complex", (1j, complex(1.5, -2.5), complex(0.0, -0.0))),
        ("strings", ("", "a", "ascii only", "a" * 300, "ünïcöde", "€", "\U0001F600",
                     "nul\x00inside", "𐏿 lone surrogates")),
        ("bytes", (b"", b"\x00\xff" * 10, bytearray(b"bytearray dumps as bytes"))),
        ("small_tuples", ((), (1,), (1, 2), tuple(range(255)))),
        ("big_tuple", tuple(range(300))),
        ("lists", ([], [1, [2, [3, []]]], list(range(20)))),
        ("dicts", ({}, {1: "a", 2: "b", "k": (1,)}, {(1, 2): [3]})),
        ("sets", (set(), {1, 2, 3}, frozenset(), frozenset({4, 5}))),
        ("refs", (shared_list, shared_list, shared_str, shared_str, shared_tuple, [shared_tuple, shared_str])),
        ("interned", (sys.intern("interned_name"), sys.intern("interned_name"), "co_name_like")),
        ("deep", None),
        ("code", compile("def f(a, b=1, *c, d, **e):\n    return a + b\nx = [f(i, d=0) for i in range(3)]\n",
                         "m.py", "exec")),
    ]
    deep = []
    cur = deep
    for _ in range(200):
        nxt = []
        cur.append(nxt)
        cur = nxt
    c[13] = ("deep", deep)
    if hasattr(sys, "version_info") and sys.version_info >= (3, 14):
        c.append(("slices", (slice(1, 2, 3), slice(None, -1, None))))
    return c


def show(obj):
    if isinstance(obj, (set, frozenset)):
        return type(obj).__name__ + "(" + repr(sorted(obj)) + ")"
    if isinstance(obj, (tuple, list)):
        inner = ", ".join(show(x) for x in obj)
        if isinstance(obj, tuple):
            return "(" + inner + ("," if len(obj) == 1 else "") + ")"
        return "[" + inner + "]"
    if type(obj).__name__ == "code":
        return "<code %s args=%d consts=%d names=%r>" % (obj.co_name, obj.co_argcount, len(obj.co_consts),
                                                         obj.co_names)
    return repr(obj)


def main():
    out_dir = sys.argv[1]
    lines = ["# Python %d.%d.%d marshal.version %d: file size sha256[:16] repr(marshal.loads(file))" %
             (sys.version_info[0], sys.version_info[1], sys.version_info[2], marshal.version)]
    for name, obj in cases():
        for v in range(marshal.version + 1):
            try:
                blob = marshal.dumps(obj, v)
            except ValueError as e:
                lines.append("m%d_%s.bin - - unmarshallable: %s" % (v, name, e))
                continue
            fname = "m%d_%s.bin" % (v, name)
            with open(os.path.join(out_dir, fname), "wb") as f:
                f.write(blob)
            back = marshal.loads(blob)
            lines.append("%s %d %s %s" % (fname, len(blob), hashlib.sha256(blob).hexdigest()[:16], show(back)))
    with open(os.path.join(out_dir, "marshal.txt"), "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
