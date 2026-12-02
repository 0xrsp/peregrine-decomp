# PyOxidizer fixture config (tools/gen_managed_fixtures_b.ps1): the app's modules embedded in memory in the exe
# (pyembed packed resources). APP_DIR is passed with --var. The standard library goes in as bytecode only and without
# the large packages the app never imports, so the packed resources stay a few MB (the fixture is never run).
SKIP_STDLIB = [
    "asyncio", "concurrent", "ctypes", "curses", "dbm", "distutils", "email", "ensurepip", "html", "http", "idlelib",
    "importlib.metadata", "lib2to3", "logging", "msilib", "multiprocessing", "pydoc", "pydoc_data", "sqlite3",
    "tkinter", "turtle", "turtledemo", "unittest", "urllib", "venv", "wsgiref", "xml", "xmlrpc", "test", "_pydecimal",
    "decimal", "_pyio", "doctest", "pdb", "difflib", "mailbox", "imaplib", "nntplib", "smtplib", "ftplib", "tarfile",
    "zipfile", "argparse", "optparse", "pickletools", "statistics", "fractions", "calendar", "ssl", "socket",
    "selectors", "subprocess", "tempfile", "shutil", "zoneinfo", "lzma", "bz2", "gzip", "configparser", "inspect",
    "dis", "ast", "typing", "dataclasses", "ipaddress", "uuid", "random", "datetime", "_strptime", "locale",
]

def skip(name):
    for p in SKIP_STDLIB:
        if name == p or name.startswith(p + "."):
            return True
    return False

# A registered callback replaces the policy's default inclusion of the app's own resources: set it for every kind.
def resource_callback(policy, resource):
    t = type(resource)
    if t == "PythonModuleSource":
        if resource.is_stdlib:
            resource.add_include = not skip(resource.name)
            resource.add_source = False
        else:
            resource.add_include = True
    elif t in ("PythonPackageResource", "PythonPackageDistributionResource"):
        resource.add_include = not (resource.is_stdlib and skip(resource.package))
    elif t == "PythonExtensionModule":
        n = resource.name
        if n.startswith("_"):
            n = n[1:]
        if resource.is_stdlib and skip(n):
            resource.add_include = False

def make_exe():
    dist = default_python_distribution()
    policy = dist.make_python_packaging_policy()
    policy.resources_location = "in-memory"
    policy.include_test = False
    policy.include_distribution_sources = False
    policy.register_resource_callback(resource_callback)
    config = dist.make_python_interpreter_config()
    config.run_module = "hello_app"
    exe = dist.to_python_executable(name = "pyox_app", packaging_policy = policy, config = config)
    for r in exe.read_package_root(path = VARS["APP_DIR"], packages = ["hello_app", "pgdemo"]):
        exe.add_python_resource(r)
    return exe

def make_install(exe):
    files = FileManifest()
    files.add_python_resource(".", exe)
    return files

register_target("exe", make_exe)
register_target("install", make_install, depends = ["exe"], default = True)
resolve_targets()
