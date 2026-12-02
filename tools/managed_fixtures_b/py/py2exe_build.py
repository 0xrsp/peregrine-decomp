"""py2exe fixture build (tools/gen_managed_fixtures_b.ps1), run with the py3.12 venv:

  python -I py2exe_build.py <app_dir> <dist_dir> <bundle_files 0..3> <zipfile: library.zip | none>

zipfile 'none' appends the library archive to the exe (PYTHONSCRIPT resource + zip in the exe).
"""
import os
import sys


def main(argv):
    app, dist, bundle, zipname = argv[1], argv[2], int(argv[3]), argv[4]
    sys.path.insert(0, app)
    os.chdir(app)
    from py2exe import freeze

    freeze(
        console=[{"script": os.path.join(app, "hello_app.py"), "dest_base": "py2exe_app"}],
        data_files=[("pgdemo", [os.path.join(app, "pgdemo", "data.txt")])],
        zipfile=None if zipname == "none" else zipname,
        options={"bundle_files": bundle, "dist_dir": dist, "includes": ["pgdemo", "pgdemo.util"], "optimize": 0},
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
