# Deterministic zip writer / lister for the jar, apk-bundle and container fixtures (Python 3.8+, stdlib only).
#
#   python zip_tool.py make <out.zip> <spec.txt>
#       spec lines: <stored|deflated> <name in archive> <source file>   ('#' comments; a name ending in '/' with
#       source '-' adds a directory entry). Entries keep spec order; every timestamp is 2026-01-01 00:00:00.
#   python zip_tool.py append <base.zip> <out.zip> <spec.txt>
#       as make, after copying every entry of <base.zip> unchanged
#   python zip_tool.py list <in.zip> <out.txt>
#       Ground truth from Python's zipfile: one line per entry, recursing into members that are zips themselves
#       (*.jar / *.apk / *.zip / ...), nested names joined with '!':
#       <name> <method> <compressed size> <size> <crc32 hex> <local header offset> <sha256[:16] of the data>
#   python zip_tool.py extract <in.zip> <name> <out file>
import hashlib
import io
import sys
import zipfile

STAMP = (2026, 1, 1, 0, 0, 0)
NESTED = (".jar", ".apk", ".zip", ".war", ".ear", ".aar", ".xapk", ".apks")


def make(out_path, spec_path, base_path=None):
    with open(spec_path, "r", encoding="utf-8") as f:
        rows = [l.rstrip("\n") for l in f if l.strip() and not l.startswith("#")]
    with zipfile.ZipFile(out_path, "w") as z:
        if base_path:
            # Entries of an existing archive first, same names / methods / timestamps.
            with zipfile.ZipFile(base_path) as b:
                for info in b.infolist():
                    z.writestr(info, b.read(info))
        for row in rows:
            method, name, src = row.split(" ", 2)
            info = zipfile.ZipInfo(name, STAMP)
            info.create_system = 0
            if name.endswith("/"):
                info.external_attr = 0x10
                z.writestr(info, b"")
                continue
            info.compress_type = zipfile.ZIP_STORED if method == "stored" else zipfile.ZIP_DEFLATED
            info.external_attr = 0
            with open(src, "rb") as f:
                z.writestr(info, f.read())


def walk(data, prefix, out, depth):
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        for info in z.infolist():
            body = z.read(info) if not info.is_dir() else b""
            method = {0: "stored", 8: "deflated"}.get(info.compress_type, str(info.compress_type))
            out.append("%s%s %s %d %d %08x %d %s" % (prefix, info.filename, method, info.compress_size,
                                                    info.file_size, info.CRC, info.header_offset,
                                                    hashlib.sha256(body).hexdigest()[:16]))
            if depth < 8 and info.filename.lower().endswith(NESTED) and body[:2] == b"PK":
                walk(body, prefix + info.filename + "!", out, depth + 1)


def list_zip(in_path, out_path):
    with open(in_path, "rb") as f:
        data = f.read()
    out = ["# name method compressed size crc32 offset sha256[:16] (nested archives joined with '!')"]
    walk(data, "", out, 0)
    with open(out_path, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(out) + "\n")


def extract(in_path, name, out_path):
    with zipfile.ZipFile(in_path) as z:
        data = z.read(name)
    with open(out_path, "wb") as f:
        f.write(data)


if __name__ == "__main__":
    if sys.argv[1] == "make":
        make(sys.argv[2], sys.argv[3])
    elif sys.argv[1] == "append":
        make(sys.argv[3], sys.argv[4], sys.argv[2])
    elif sys.argv[1] == "list":
        list_zip(sys.argv[2], sys.argv[3])
    elif sys.argv[1] == "extract":
        extract(sys.argv[2], sys.argv[3], sys.argv[4])
    else:
        sys.exit("usage: zip_tool.py make|list ...")
