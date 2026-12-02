"""Small committed PyInstaller-format fixture (tools/gen_managed_fixtures_b.ps1).

  python -I pyi_synth.py <stub.exe> <app_dir> <native.dll> <out.exe>

A real PyInstaller onefile is MBs (bootloader + python3XY.dll + stdlib), so it can only live in the corpus. This
writes the same container with PyInstaller's own writers (PyInstaller.archive.writers: ZlibArchiveWriter for the
PYZ, CArchiveWriter for the CArchive + cookie) from the running venv's PyInstaller and Python, with a minimal entry
set, and appends it to a tiny native stub instead of the bootloader. Never runnable; byte-format exact.

Entries (archive order, like a real build): bootstrap modules ('m', from PyInstaller/loader), the bootstrap and
the app script ('s'), one binary ('b': a small DLL named _pgnative.pyd), one data file ('x'), the PYZ ('z') with
the pgdemo package. pylib name: python<major><minor>.dll of the running Python.
"""
import os
import py_compile
import sys
import tempfile


def main(argv):
    stub, app, native, out = argv[1:5]
    import PyInstaller
    from PyInstaller.archive import writers

    loader = os.path.join(os.path.dirname(PyInstaller.__file__), "loader")
    tmp = tempfile.mkdtemp(prefix="pyi_synth_")

    def pyc(name, src):
        dst = os.path.join(tmp, name + ".pyc")
        py_compile.compile(src, cfile=dst, dfile=name + ".py", doraise=True)
        return dst

    # PYZ with the app package.
    pkg = os.path.join(app, "pgdemo")
    pyz_entries = [("pgdemo", os.path.join(pkg, "__init__.py"), "PYMODULE"),
                   ("pgdemo.util", os.path.join(pkg, "util.py"), "PYMODULE")]
    code_dict = {}
    for name, src, _ in pyz_entries:
        with open(src, "rb") as f:
            code_dict[name] = compile(f.read(), src, "exec")
    pyz_name = "PYZ.pyz" if int(PyInstaller.__version__.split(".")[0]) >= 6 else "PYZ-00.pyz"
    pyz_path = os.path.join(tmp, pyz_name)
    writers.ZlibArchiveWriter(pyz_path, pyz_entries, code_dict=code_dict)

    entries = []
    for m in ("pyimod01_archive", "pyimod02_importers", "pyimod03_ctypes"):
        src = os.path.join(loader, m + ".py")
        if os.path.exists(src):
            entries.append((m, pyc(m, src), True, "m"))
    entries.append(("pyiboot01_bootstrap", os.path.join(loader, "pyiboot01_bootstrap.py"), True, "s"))
    entries.append(("hello_app", os.path.join(app, "hello_app.py"), True, "s"))
    entries.append(("_pgnative.pyd", native, True, "b"))
    entries.append(("pgdemo/data.txt", os.path.join(pkg, "data.txt"), False, "x"))
    entries.append((pyz_name, pyz_path, False, "z"))

    pkg_path = os.path.join(tmp, "archive.pkg")
    pylib = "python%d%d.dll" % sys.version_info[:2]
    writers.CArchiveWriter(pkg_path, entries, pylib)
    with open(out, "wb") as o:
        for p in (stub, pkg_path):
            with open(p, "rb") as f:
                o.write(f.read())
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
