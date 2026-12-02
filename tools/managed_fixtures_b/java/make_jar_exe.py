"""Synthetic Java exe wrappers (no Launch4j / exe4j / JSmooth / WinRun4J in the toolchains).

  python -I make_jar_exe.py <stub.exe> <app.jar> <out_shifted.exe> <out_absolute.exe>

out_shifted:  stub bytes + the jar bytes unchanged. The jar's central directory offsets stay relative to the jar
              start, i.e. shifted by len(stub) from file offsets: what Launch4j's "wrap" mode produces (the JVM's zip
              reader corrects the shift from the end-of-central-directory record).
out_absolute: stub bytes + the jar's members rewritten by Python's zipfile in append mode, which records absolute
              file offsets (like 'zip -A'). Member order, names, timestamps and methods are kept; deflate streams
              are recompressed, so compressed sizes / CRCs of the bytes differ from the jar but uncompressed
              contents are identical.
"""
import shutil
import sys
import zipfile


def main(argv):
    stub, jar, out_shifted, out_abs = argv[1:5]
    with open(out_shifted, "wb") as o:
        for p in (stub, jar):
            with open(p, "rb") as f:
                shutil.copyfileobj(f, o)
    shutil.copyfile(stub, out_abs)
    with zipfile.ZipFile(jar) as src, zipfile.ZipFile(out_abs, "a") as dst:
        for info in src.infolist():
            data = src.read(info) if not info.is_dir() else b""
            ni = zipfile.ZipInfo(info.filename, info.date_time)
            ni.compress_type = info.compress_type
            ni.external_attr = info.external_attr
            ni.extra = info.extra
            dst.writestr(ni, data)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
