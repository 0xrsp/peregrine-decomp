"""Peregrine pyc fixture: Python 3.12+ syntax (PEP 695 type parameters, type aliases, PEP 701 f-strings)."""

type Pair[T] = tuple[T, T]
type IntList = list[int]


def first[T](items: list[T]) -> T:
    return items[0]


def bounded[N: (int, float), S: str, *Ts, **P](n: N, s: S) -> N:
    return n


class Box[T]:
    def __init__(self, item: T) -> None:
        self.item = item

    def get(self) -> T:
        return self.item

    def map[U](self, fn: "Callable[[T], U]") -> "Box[U]":
        return Box(fn(self.item))


def fstrings_pep701(items, sep):
    a = f"{'-'.join(items)}"
    b = f"{f"{sep}"}"
    c = f"{
        len(items)  # comment inside a replacement field
    }"
    return a, b, c


def inlined_comprehension(data):
    seen = 1
    return [seen * x for x in data], seen
