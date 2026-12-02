"""Peregrine pyc fixture: Python 3.6+ syntax (f-strings, async generators, annotations)."""
from typing import List, Dict

counter: int = 0
names: List[str]
MILLION = 1_000_000
MASK = 0xFF_FF


def fstrings(name: str, value: float, width: int = 10) -> str:
    a = f"plain {name}"
    b = f"{name!r} {name!s} {name!a}"
    c = f"{value:.3f} {value:>{width}.2f} {value:{width}}"
    d = f"{'nested ' + name} {{literal braces}} {value * 2 + 1}"
    e = f"{name}" f" concat" " plain"
    return a + b + c + d + e


async def agen(n: int):
    for i in range(n):
        yield i
        await something(i)


async def acomp(source):
    xs = [x async for x in source]
    ys = [await f for f in source.futures]
    zs = {k: v async for k, v in source.items() if k}
    gen = (x async for x in source)
    return xs, ys, zs, gen


async def something(i):
    return i


class Annotated:
    field: int = 3
    other: "Dict[str, int]"

    def method(self, a: int, *, key: str = "k") -> "Annotated":
        local: int = a
        return self
