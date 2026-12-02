# Symbolizes a sample file written by peregrine-tests with HD_PROFILE=<file> (tests/test_hd_prof.cpp) and prints the
# top functions by self and inclusive samples. Needs an exe with debug info (docs/notes/mg-harden.md: "profiling") and
# llvm-symbolizer on PATH.
#   python -I tools/hd_prof.py <peregrine-tests.exe> <samples.txt> [top]
import subprocess
import sys
from collections import Counter

def main():
    exe, samples = sys.argv[1], sys.argv[2]
    top = int(sys.argv[3]) if len(sys.argv) > 3 else 30
    lines = [l.split() for l in open(samples) if l.strip()]
    addrs = sorted({a for l in lines for a in l})
    # The exe's preferred base is 0x140000000 for lld x64 executables; RVAs are relative to it.
    inp = "\n".join("0x%x" % (0x140000000 + int(a, 16)) for a in addrs) + "\n"
    out = subprocess.run(["llvm-symbolizer", "--obj=" + exe, "--functions=linkage", "--no-inlines", "--demangle"],
                         input=inp, capture_output=True, text=True).stdout.split("\n\n")
    names = {}
    for a, block in zip(addrs, out):
        names[a] = block.strip().split("\n")[0] if block.strip() else a
    self_c, incl_c = Counter(), Counter()
    for l in lines:
        self_c[names[l[0]]] += 1
        for n in {names[a] for a in l}:
            incl_c[n] += 1
    total = len(lines)
    print("%d samples" % total)
    print("\n-- self --")
    for n, c in self_c.most_common(top):
        print("%6.1f%% %s" % (100.0 * c / total, n))
    print("\n-- inclusive --")
    for n, c in incl_c.most_common(top):
        print("%6.1f%% %s" % (100.0 * c / total, n))

if __name__ == "__main__":
    main()
