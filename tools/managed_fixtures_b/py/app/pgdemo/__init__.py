"""pgdemo: a small package bundled into every Python wrapper fixture."""
VERSION = "1.2.3"
SECRET_MARKER = "PG_PYTHON_FIXTURE_MARKER_7f3a"


def greet(name):
    return "hello, %s (pgdemo %s)" % (name, VERSION)
