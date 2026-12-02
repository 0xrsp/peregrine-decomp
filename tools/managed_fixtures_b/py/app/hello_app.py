"""Fixture app for the Python wrapper fixtures (docs/MANAGED.md 3.8). Never run by the tests."""
import json
import sys

from pgdemo import greet, VERSION
from pgdemo.util import checksum, load_data


def main(argv):
    data = load_data()
    report = {"greeting": greet("peregrine"), "version": VERSION, "checksum": checksum(data), "argv": argv[1:]}
    print(json.dumps(report, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
