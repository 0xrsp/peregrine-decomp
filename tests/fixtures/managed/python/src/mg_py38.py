"""Peregrine pyc fixture: Python 3.8+ syntax (walrus, positional-only parameters, f-string =)."""
import re


def walrus(data, pattern):
    if (n := len(data)) > 10:
        print(f"{n=} too long")
    while (chunk := data[:4]):
        data = data[4:]
    found = [m for s in data if (m := re.match(pattern, s))]
    return n, chunk, found


def posonly(a, b, /, c, d=4, *, e, f=6):
    return a + b + c + d + e + f


def finally_continue(items):
    out = []
    for x in items:
        try:
            out.append(x)
        finally:
            continue
    return out


def unparenthesized(*a):
    return 1, *a, 2


def dict_order(keys):
    return {k: (v := k * 2) for k in keys}, v if keys else None
