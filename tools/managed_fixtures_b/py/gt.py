"""Ground-truth dumps for the wrapper / container fixtures (tools/gen_managed_fixtures_b.ps1).

Run with -I from the venv that built the fixture (pyi-toc needs that venv's PyInstaller):

  python -I gt.py pyi-toc   <exe>  <out.txt>    PyInstaller CArchive + embedded PYZ TOCs (PyInstaller's own reader)
  python -I gt.py zip-list  <file> <out.txt>    zip members (also a zip appended to an exe / stub)
  python -I gt.py tree      <dir>  <out.txt>    file tree: relative path, size, sha256
  python -I gt.py pyz-zip   <file> <out.txt>    zipapp: shebang line + zip members

Every output is UTF-8 text, '\n' line ends, sorted where the source order is not meaningful. Lines starting with
'#' are comments; data rows are tab-separated.
"""
import hashlib
import os
import sys
import zipfile


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def pyi_toc(exe, out):
    import PyInstaller
    from PyInstaller.archive import readers

    import struct

    r = readers.CArchiveReader(exe)
    toc = r.toc
    options = list(getattr(r, "options", []))
    # Cookie fields, located and unpacked with the reader's own pattern search and struct format.
    with open(exe, "rb") as fp:
        cookie_at = r._find_magic_pattern(fp, r._COOKIE_MAGIC_PATTERN)
        fp.seek(cookie_at)
        _, pkg_len, toc_off, toc_len, pyver, pylib = struct.unpack(r._COOKIE_FORMAT, fp.read(r._COOKIE_LENGTH))
    lines = ["# pyinstaller CArchive TOC (PyInstaller.archive.readers.CArchiveReader)",
             "# pyinstaller_version\t%s" % PyInstaller.__version__,
             "# file_size\t%d" % os.path.getsize(exe),
             "# cookie_offset\t%d" % cookie_at,
             "# cookie_format\t%s" % r._COOKIE_FORMAT,
             "# pkg_start\t%d" % r._start_offset,
             "# pkg_length\t%d" % pkg_len,
             "# toc_offset\t%d" % toc_off,
             "# toc_length\t%d" % toc_len,
             "# python_version\t%d" % pyver,
             "# python_libname\t%s" % pylib.rstrip(b"\0").decode("utf-8", "replace"),
             "[carchive]\tname\ttypecode\toffset\tlength\tuncompressed_length\tcompressed"]
    pyz_names = []
    for name, entry in toc.items():  # archive order
        offset, length, ulength, flag, typecode = entry
        if typecode == "o":
            options.append(name)
            continue
        lines.append("%s\t%s\t%d\t%d\t%d\t%d" % (name, typecode, offset, length, ulength, flag))
        if typecode == "z":
            pyz_names.append(name)
    lines.append("[options]")
    lines.extend(options)
    for pyz in pyz_names:
        try:
            z = r.open_embedded_archive(pyz)
        except Exception as e:  # noqa: BLE001 - ground truth just records the failure
            lines.append("[pyz %s]\terror\t%s" % (pyz, e))
            continue
        lines.append("[pyz %s]\tname\ttypecode\toffset\tlength" % pyz)
        for name in sorted(z.toc):
            entry = z.toc[name]
            if len(entry) == 3:
                typecode, offset, length = entry
            else:  # older layouts: (ispkg, offset, length)
                typecode, offset, length = entry[0], entry[1], entry[2]
            lines.append("%s\t%s\t%d\t%d" % (name, int(typecode), offset, length))
    _write(out, lines)


def zip_list(path, out, header=None):
    lines = list(header or [])
    with open(path, "rb") as fp:
        # End of central directory as zipfile reads it: where it is and the raw (unadjusted) directory offset.
        # zip_shift = bytes in front of the archive that its own offsets do not count (a stub the zip was
        # appended to without fixing offsets); 0 when offsets are absolute file offsets.
        endrec = zipfile._EndRecData(fp)
    eocd_at = endrec[zipfile._ECD_LOCATION]
    cd_size, cd_off = endrec[zipfile._ECD_SIZE], endrec[zipfile._ECD_OFFSET]
    with zipfile.ZipFile(path) as zf:
        infos = zf.infolist()
        lines.append("# zip members (python zipfile); header_offset is the absolute file offset of the local header")
        lines.append("# file_size\t%d" % os.path.getsize(path))
        lines.append("# eocd_offset\t%d" % eocd_at)
        lines.append("# central_directory_offset_raw\t%d" % cd_off)
        lines.append("# central_directory_size\t%d" % cd_size)
        lines.append("# zip_shift\t%d" % (eocd_at - cd_size - cd_off))
        lines.append("# member_count\t%d" % len(infos))
        lines.append("[zip]\tname\tsize\tcompressed_size\tmethod\tcrc32\theader_offset")
        for i in infos:  # central directory order
            lines.append("%s\t%d\t%d\t%d\t%08x\t%d" % (i.filename, i.file_size, i.compress_size, i.compress_type,
                                                       i.CRC, i.header_offset))
    _write(out, lines)


def tree(root, out):
    rows = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for fn in filenames:
            p = os.path.join(dirpath, fn)
            rel = os.path.relpath(p, root).replace("\\", "/")
            rows.append("%s\t%d\t%s" % (rel, os.path.getsize(p), _sha256(p)))
    rows.sort()
    _write(out, ["# file tree\tpath\tsize\tsha256", "# file_count\t%d" % len(rows)] + rows)


def pyz_zip(path, out):
    with open(path, "rb") as f:
        first = f.readline(512)
    header = []
    if first.startswith(b"#!"):
        header.append("# shebang\t%s" % first.rstrip(b"\r\n").decode("utf-8", "replace"))
    zip_list(path, out, header)


def _write(out, lines):
    with open(out, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines) + "\n")


def main(argv):
    cmds = {"pyi-toc": pyi_toc, "zip-list": zip_list, "tree": tree, "pyz-zip": pyz_zip}
    if len(argv) != 4 or argv[1] not in cmds:
        sys.stderr.write(__doc__)
        return 2
    cmds[argv[1]](argv[2], argv[3])
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
