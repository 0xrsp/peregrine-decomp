import os
import zlib


def checksum(data):
    return zlib.crc32(data) & 0xFFFFFFFF


def load_data():
    here = os.path.dirname(os.path.abspath(__file__))
    for path in (os.path.join(here, "data.txt"), os.path.join(here, "..", "pgdemo", "data.txt")):
        if os.path.exists(path):
            with open(path, "rb") as f:
                return f.read()
    return b""


class Counter:
    def __init__(self):
        self.n = 0

    def bump(self, k=1):
        self.n += k
        return [i * i for i in range(self.n)]
