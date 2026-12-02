# Helper of tools/gen_perf_corpus.ps1: perf_apk.py <out.apk> <AndroidManifest.axml> <dex.zip>... writes an apk-shaped
# zip (manifest + classes.dex, classes2.dex ... from the dex zips in order, deflated, fixed timestamps).
import sys
import zipfile

def main():
    out, manifest, dex_zips = sys.argv[1], sys.argv[2], sys.argv[3:]
    dexes = []
    for z in dex_zips:
        with zipfile.ZipFile(z) as f:
            names = sorted((n for n in f.namelist() if n.endswith(".dex")),
                           key=lambda n: (len(n), n))         # classes.dex, classes2.dex ... classes10.dex
            dexes += [f.read(n) for n in names]
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        def put(name, data):
            info = zipfile.ZipInfo(name, (1981, 1, 1, 1, 1, 2))
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(info, data)
        with open(manifest, "rb") as f:
            put("AndroidManifest.xml", f.read())
        for i, d in enumerate(dexes):
            put("classes.dex" if i == 0 else "classes%d.dex" % (i + 1), d)
    print("%s: %d dex files, %d bytes of dex" % (out, len(dexes), sum(len(d) for d in dexes)))

if __name__ == "__main__":
    main()
