# PyOxidizer fixture config (tools/gen_managed_fixtures_b.ps1): the app's modules embedded in memory in the exe
# (pyembed packed resources). APP_DIR is passed with --var.
def make_exe():
    dist = default_python_distribution()
    policy = dist.make_python_packaging_policy()
    policy.resources_location = "in-memory"
    policy.include_test = False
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
