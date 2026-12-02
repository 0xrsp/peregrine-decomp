"""Peregrine pyc fixture: Python 3.10+ syntax (structural pattern matching, parenthesized context managers)."""
import enum


class Color(enum.Enum):
    RED = 1
    GREEN = 2


class Point:
    __match_args__ = ("x", "y")

    def __init__(self, x, y):
        self.x = x
        self.y = y


def match_all(subject):
    match subject:
        case 0:
            return "zero"
        case 1 | 2 | 3:
            return "small"
        case "text" | b"bytes":
            return "literal"
        case None:
            return "none"
        case True:
            return "true"
        case Color.RED:
            return "red"
        case [x]:
            return f"one {x}"
        case [x, y, *rest] if x < y:
            return f"seq {x} {y} {rest}"
        case (a, (b, c)):
            return "nested"
        case {"kind": "point", "x": px, **extra}:
            return f"map {px} {extra}"
        case {"kind": _}:
            return "kind"
        case Point(0, y=0):
            return "origin"
        case Point(x=px, y=py) as p if px == py:
            return f"diag {p}"
        case str() | bytes() as s:
            return f"str {s}"
        case int(n) if n > 100:
            return "big"
        case [*_]:
            return "any seq"
        case _:
            return "other"


def match_capture(cmd):
    match cmd.split():
        case ["go", direction]:
            return direction
        case ["drop", *objects]:
            return objects
        case []:
            return None
    return cmd


def context_managers(a, b):
    with (
        open(a) as fa,
        open(b) as fb,
    ):
        return fa.read() + fb.read()


def union_types(x: int | str | None) -> list[int] | None:
    return isinstance(x, int | str)
