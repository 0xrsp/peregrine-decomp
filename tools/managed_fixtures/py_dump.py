# Writes a .pyc for a Python source plus exact `dis` ground truth for every code object in it, using the running
# interpreter (run once per CPython version by tools/managed_fixtures/gen_python.ps1). Valid on Python 3.5+.
#
#   python py_dump.py <src.py> <out_dir> <name> [--hash]
#
# Outputs in <out_dir>:
#   <name>.pyc         timestamp pyc (fixed mtime 0x5F000000, size = source length); with --hash on 3.7+ also
#   <name>.hash.pyc    unchecked hash-based pyc (flags = 1, PEP 552) of the same code
#   <name>.dis.txt     per code object (depth-first, consts order): header fields + `dis` listing (non-recursive)
#   <name>.insns.txt   per code object: one line per instruction: offset opcode opname arg argval/target argrepr
# The code objects are compiled from the source with filename "<name>.py" (no absolute paths in the pyc).
import dis
import importlib.util
import marshal
import os
import re
import struct
import sys
import types

MTIME = 0x5F000000
ADDR = re.compile(r" at 0x[0-9A-Fa-f]+")


def pyc_header(src_bytes, hash_based):
    magic = importlib.util.MAGIC_NUMBER
    if sys.version_info < (3, 7):
        return magic + struct.pack("<II", MTIME, len(src_bytes) & 0xFFFFFFFF)
    if hash_based:
        return magic + struct.pack("<I", 1) + importlib.util.source_hash(src_bytes)
    return magic + struct.pack("<III", 0, MTIME, len(src_bytes) & 0xFFFFFFFF)


def walk(co, path, out):
    out.append((path, co))
    for c in co.co_consts:
        if isinstance(c, types.CodeType):
            walk(c, path + "/" + c.co_name, out)


def const_repr(c):
    if isinstance(c, types.CodeType):
        return "<code %s line %d>" % (c.co_name, c.co_firstlineno)
    if isinstance(c, (frozenset, set)):
        return type(c).__name__ + "(" + repr(sorted(c, key=repr)) + ")"
    return repr(c)


def attr(co, name, default="-"):
    return getattr(co, name) if hasattr(co, name) else default


def header_lines(path, co):
    lines = ["## code " + path]
    lines.append("name: " + co.co_name)
    lines.append("qualname: " + str(attr(co, "co_qualname")))
    lines.append("filename: " + co.co_filename)
    lines.append("firstlineno: %d" % co.co_firstlineno)
    lines.append("argcount: %d" % co.co_argcount)
    lines.append("posonlyargcount: %s" % attr(co, "co_posonlyargcount"))
    lines.append("kwonlyargcount: %d" % co.co_kwonlyargcount)
    lines.append("nlocals: %d" % co.co_nlocals)
    lines.append("stacksize: %d" % co.co_stacksize)
    lines.append("flags: 0x%08x %s" % (co.co_flags, dis.pretty_flags(co.co_flags)))
    lines.append("consts: %d" % len(co.co_consts))
    for i, c in enumerate(co.co_consts):
        lines.append("  %d: %s" % (i, const_repr(c)))
    for field in ("co_names", "co_varnames", "co_cellvars", "co_freevars"):
        vals = getattr(co, field)
        lines.append("%s: %d %s" % (field[3:], len(vals), " ".join(vals)))
    lines.append("code: %d bytes %s" % (len(co.co_code), co.co_code.hex()))
    if hasattr(co, "co_exceptiontable"):
        lines.append("exceptiontable: %s" % co.co_exceptiontable.hex())
    if hasattr(co, "co_linetable"):
        lines.append("linetable: %s" % co.co_linetable.hex())
    elif hasattr(co, "co_lnotab"):
        lines.append("lnotab: %s" % co.co_lnotab.hex())
    return lines


def dis_text(co):
    kw = {}
    try:
        import inspect
        if "show_offsets" in inspect.signature(dis.Bytecode).parameters:
            kw["show_offsets"] = True
    except (ValueError, TypeError):
        pass
    return dis.Bytecode(co, **kw).dis()


def jump_ops():
    s = set(dis.hasjrel) | set(dis.hasjabs)
    s |= set(getattr(dis, "hasjump", []))
    return s


def insn_lines(co):
    jumps = jump_ops()
    out = []
    for ins in dis.get_instructions(co):
        arg = "-" if ins.arg is None else str(ins.arg)
        if ins.opcode in jumps:
            val = "->%s" % ins.argval
        else:
            val = ""
        out.append("%d\t%d\t%s\t%s\t%s\t%s" % (ins.offset, ins.opcode, ins.opname, arg, val, ins.argrepr))
    return out


def main():
    src_path, out_dir, name = sys.argv[1], sys.argv[2], sys.argv[3]
    want_hash = "--hash" in sys.argv[4:]
    with open(src_path, "rb") as f:
        src = f.read()
    code = compile(src, name + ".py", "exec", dont_inherit=True, optimize=0)
    data = marshal.dumps(code)
    with open(os.path.join(out_dir, name + ".pyc"), "wb") as f:
        f.write(pyc_header(src, False) + data)
    if want_hash and sys.version_info >= (3, 7):
        with open(os.path.join(out_dir, name + ".hash.pyc"), "wb") as f:
            f.write(pyc_header(src, True) + data)
    objs = []
    walk(code, name, objs)
    vi = sys.version_info
    ver = "%d.%d.%d" % (vi[0], vi[1], vi[2])
    head = ["# Python %s, magic %s, marshal version %d, %d code objects" %
            (ver, importlib.util.MAGIC_NUMBER.hex(), marshal.version, len(objs))]
    dis_out = list(head)
    ins_out = list(head)
    ins_out.append("# offset opcode opname arg ->jump_target argrepr (tab-separated; dis.get_instructions, caches hidden)")
    for path, co in objs:
        dis_out.append("")
        dis_out.extend(header_lines(path, co))
        dis_out.append("dis:")
        dis_out.append(dis_text(co).rstrip("\n"))
        ins_out.append("")
        ins_out.append("## code " + path)
        ins_out.extend(insn_lines(co))
    # Code object reprs carry their memory address: "<code object f at 0x0000020F...>" -> "at 0x0".
    for fname, lines in ((".dis.txt", dis_out), (".insns.txt", ins_out)):
        text = ADDR.sub(" at 0x0", "\n".join(lines) + "\n")
        with open(os.path.join(out_dir, name + fname), "w", encoding="utf-8", newline="\n") as f:
            f.write(text)


if __name__ == "__main__":
    main()
