"""Peregrine pyc fixture: Python 3.14+ syntax (template strings, unparenthesized except, deferred annotations)."""


def templates(name, value):
    t = t"Hello {name}! {value:.2f} {name!r}"
    raw = rt"raw \n {name}"
    return t, raw


def handlers(fn):
    try:
        return fn()
    except ValueError, TypeError:
        return None


class Lazy:
    attr: UndefinedYet
    other: "str"

    def method(self, x: AlsoUndefined) -> Lazy:
        return self


def annotated(a: int, b: Forward) -> Forward:
    return b
