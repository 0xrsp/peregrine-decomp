# Large-scale ground truth for the pyc decoder: compiles CPython's own standard library (top-level Lib/*.py of each
# interpreter 3.8 - 3.14; 3.5 - 3.7 compile the 3.8 sources that their grammar accepts) with every interpreter and
# writes the same .pyc / .dis.txt / .insns.txt triples as tools/managed_fixtures/py_dump.py into the uncommitted corpus:
#
#   python tools/pyc/gen_stdlib_corpus.py [--toolchains DIR] [--corpus DIR] [--max N]
#
# -> <corpus>/python/stdlib/<X.Y>/<module>.pyc (+ .dis.txt, .insns.txt). peregrine-tests compares every file exactly
# when PEREGRINE_CORPUS is set (test "pyc: stdlib corpus").
import argparse
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
PY_DUMP = os.path.join(ROOT, "tools", "managed_fixtures", "py_dump.py")
# Default set: large modules with every construct (classes, closures, generators, async, comprehensions, try / with,
# match, big constant tables, EXTENDED_ARG jumps).
MODULES = ["argparse", "ast", "bdb", "calendar", "contextlib", "dataclasses", "datetime", "difflib", "dis", "enum",
           "fractions", "functools", "inspect", "ipaddress", "pickle", "pprint", "shutil", "statistics", "string",
           "subprocess", "tarfile", "textwrap", "threading", "tokenize", "traceback", "typing", "_pydecimal", "_pyio",
           "zipfile", "socket", "tempfile", "random", "smtplib", "imaplib", "configparser", "selectors"]


def interpreters(tc):
    out = {}
    emb = os.path.join(tc, "py-embed")
    if os.path.isdir(emb):
        for d in os.listdir(emb):
            exe = os.path.join(emb, d, "python.exe")
            if os.path.exists(exe):
                out[".".join(d.split(".")[:2])] = (exe, None)
    py = os.path.join(tc, "python")
    if os.path.isdir(py):
        for d in os.listdir(py):
            parts = d.split("-")
            if len(parts) > 1 and parts[0] == "cpython" and parts[1].count(".") == 2:
                exe = os.path.join(py, d, "python.exe")
                if os.path.exists(exe):
                    out[".".join(parts[1].split(".")[:2])] = (exe, os.path.join(py, d, "Lib"))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--toolchains", default=os.path.join(ROOT, ".toolchains"))
    ap.add_argument("--corpus", default=os.environ.get("PEREGRINE_CORPUS") or os.path.join(ROOT, ".corpus"))
    ap.add_argument("--all", action="store_true", help="every top-level Lib/*.py instead of the default list")
    ap.add_argument("--max", type=int, default=400, help="modules per version with --all")
    a = ap.parse_args()
    found = interpreters(a.toolchains)
    fallback_lib = found.get("3.8", (None, None))[1]
    total = 0
    for ver in sorted(found, key=lambda v: tuple(int(x) for x in v.split("."))):
        exe, lib = found[ver]
        lib = lib or fallback_lib
        if not lib:
            continue
        out = os.path.join(a.corpus, "python", "stdlib", ver)
        if os.path.isdir(out):
            shutil.rmtree(out)
        os.makedirs(out)
        if a.all:
            mods = sorted(f for f in os.listdir(lib) if f.endswith(".py"))[: a.max]
        else:
            mods = [m + ".py" for m in MODULES if os.path.exists(os.path.join(lib, m + ".py"))]
        ok = 0
        for f in mods:
            name = "std_" + f[:-3]
            r = subprocess.run([exe, "-I", PY_DUMP, os.path.join(lib, f), out, name], stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, env=dict(os.environ, PYTHONHASHSEED="0"))
            if r.returncode == 0:
                ok += 1
            else:
                for ext in (".pyc", ".dis.txt", ".insns.txt"):
                    p = os.path.join(out, name + ext)
                    if os.path.exists(p):
                        os.remove(p)
        total += ok
        print("%s: %d of %d modules" % (ver, ok, len(mods)))
    print("total", total)


main()
