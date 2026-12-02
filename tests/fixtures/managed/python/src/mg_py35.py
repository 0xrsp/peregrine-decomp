"""Peregrine pyc fixture: syntax valid on every Python 3.5+ (module docstring)."""
import os
import sys as system
from collections import OrderedDict as OD, namedtuple
from os.path import *
from . import sibling
from .. import parent as par

CONST_INT = 42
CONST_NEG = -7
CONST_BIG = 1267650600228229401496703205376
CONST_HUGE_NEG = -340282366920938463463374607431768211456
CONST_FLOAT = 3.25
CONST_COMPLEX = 2 - 3j
CONST_BYTES = b"\x00\x01peregrine\xff"
CONST_STR = "ünïcöde € \U0001F600"
CONST_TUPLE = (1, 2.5, "three", (4, b"five"), None, True, False, ...)
CONST_LONG_STR = "x" * 40
Point = namedtuple("Point", "x y")


def arith(a, b, c=3, *args, d, e=5, **kwargs):
    x = a + b - c * d / e // 2 % 7 ** 2
    x = x << 1 >> 1 & 0xFF | 0x10 ^ 0x01
    x = -x
    x = +x
    x = ~int(x)
    y = a @ b if hasattr(a, "__matmul__") else None
    x += 1
    x -= 1
    x *= 2
    x /= 2
    x //= 1
    x %= 100
    x **= 1
    x <<= 1
    x >>= 1
    x &= 0xFFFF
    x |= 0
    x ^= 0
    return x, y, args, kwargs


def compare(a, b):
    r = []
    r.append(a < b)
    r.append(a <= b)
    r.append(a == b)
    r.append(a != b)
    r.append(a > b)
    r.append(a >= b)
    r.append(a is b)
    r.append(a is not b)
    r.append(a in (1, 2, 3))
    r.append(a not in [b])
    r.append(a in {1, 2, 3})
    r.append(0 < a < b <= 10)
    r.append(not a)
    r.append(a and b or not a)
    return r


def containers(n):
    lst = [1, 2, n]
    tup = (n, n + 1)
    st = {n, n * 2}
    dct = {"a": n, "b": n + 1, n: "c"}
    lst2 = [*lst, *tup]
    dct2 = {**dct, "z": 26}
    st2 = {*st, *lst}
    a, *rest = lst2
    (b, c), d = (1, 2), 3
    lst[0] = lst[-1]
    lst[1:2] = [9, 9]
    del lst[0]
    del dct["a"]
    s = lst2[::2], lst2[1:], lst2[:-1], lst2[1:3:1]
    return lst, tup, st, dct2, st2, a, rest, b, c, d, s


def comprehensions(data):
    squares = [x * x for x in data if x % 2]
    pairs = [(x, y) for x in data for y in data if x != y]
    uniq = {x % 3 for x in data}
    index = {x: i for i, x in enumerate(data)}
    gen = sum(x for x in data)
    nested = [[y for y in range(x)] for x in data]
    return squares, pairs, uniq, index, gen, nested


def generators(n):
    for i in range(n):
        yield i
    yield from range(3)
    x = yield
    return x


def make_counter(start=0):
    count = start

    def inc(step=1):
        nonlocal count
        count += step
        return count

    def peek():
        return count

    return inc, peek


def make_adders():
    return [lambda x, i=i: x + i for i in range(3)]


_g = 0


def use_global():
    global _g
    _g += 1
    del_me = 1
    del del_me
    return _g


def decorator(fn):
    def wrapper(*a, **k):
        return fn(*a, **k)
    return wrapper


def decorator_factory(tag):
    def deco(fn):
        fn.tag = tag
        return fn
    return deco


@decorator
@decorator_factory("t")
def decorated(x, y=2):
    """Docstring of decorated."""
    return x * y


class Meta(type):
    def __new__(mcs, name, bases, ns, **kw):
        return super().__new__(mcs, name, bases, ns)


class Base(object):
    __slots__ = ("a",)

    def __init__(self, a):
        self.a = a


class Derived(Base, metaclass=Meta, flag=True):
    """Class docstring."""
    cls_attr = [1, 2]
    __slots__ = ("b",)

    def __init__(self, a, b):
        super().__init__(a)
        self.b = b

    @property
    def total(self):
        return self.a + self.b

    @total.setter
    def total(self, v):
        self.b = v - self.a

    @staticmethod
    def static(x):
        return x

    @classmethod
    def create(cls):
        return cls(1, 2)

    def __private(self):
        return self.__class__

    class Inner:
        def method(self):
            return Derived.cls_attr


def exceptions(f, path):
    try:
        v = f()
    except (ValueError, TypeError) as e:
        v = str(e)
    except KeyError:
        v = None
        raise
    except Exception as e:
        raise RuntimeError("wrapped") from e
    else:
        v = v * 2
    finally:
        f = None
    try:
        with open(path) as fh, open(path + ".bak", "w") as out:
            out.write(fh.read())
    except OSError:
        pass
    assert v is not None, "v must be set"
    return v


def loops(items):
    total = 0
    for x in items:
        if x < 0:
            continue
        if x > 100:
            break
        total += x
    else:
        total = -1
    i = 0
    while i < 10:
        i += 1
        try:
            if i == 5:
                continue
        finally:
            total += 1
    else:
        total += 1000
    while True:
        try:
            break
        finally:
            total -= 1
    return total


def calls(f, *a, **k):
    f()
    f(1, 2)
    f(1, x=2)
    f(*a)
    f(**k)
    f(1, *a, 2, **k)
    f(*a, *a, **k, **k)
    getattr(f, "x", None)
    return system.getsizeof(f), os.sep, OD()


def formatting(name, n):
    a = "%s has %d items (%.2f%%)" % (name, n, n / 3)
    b = "{} {name} {0!r:>10}".format(name, name=name)
    c = "%(k)s" % {"k": name}
    return a + b + c


async def coroutine(session, urls):
    async with session as s:
        for u in urls:
            await s.get(u)
    async for item in session:
        print(item)
    return await session.close()


def conditional(x):
    if x == 0:
        return "zero"
    elif x == 1:
        return "one"
    elif x in (2, 3):
        return "two or three"
    else:
        return "many" if x > 3 else "negative"


def many_consts(x):
    # Over 256 constants (130 ints + 130 strings) and long jumps: EXTENDED_ARG in every version.
    if x == 0: return "k0"
    if x == 1: return "k1"
    if x == 2: return "k2"
    if x == 3: return "k3"
    if x == 4: return "k4"
    if x == 5: return "k5"
    if x == 6: return "k6"
    if x == 7: return "k7"
    if x == 8: return "k8"
    if x == 9: return "k9"
    if x == 10: return "k10"
    if x == 11: return "k11"
    if x == 12: return "k12"
    if x == 13: return "k13"
    if x == 14: return "k14"
    if x == 15: return "k15"
    if x == 16: return "k16"
    if x == 17: return "k17"
    if x == 18: return "k18"
    if x == 19: return "k19"
    if x == 20: return "k20"
    if x == 21: return "k21"
    if x == 22: return "k22"
    if x == 23: return "k23"
    if x == 24: return "k24"
    if x == 25: return "k25"
    if x == 26: return "k26"
    if x == 27: return "k27"
    if x == 28: return "k28"
    if x == 29: return "k29"
    if x == 30: return "k30"
    if x == 31: return "k31"
    if x == 32: return "k32"
    if x == 33: return "k33"
    if x == 34: return "k34"
    if x == 35: return "k35"
    if x == 36: return "k36"
    if x == 37: return "k37"
    if x == 38: return "k38"
    if x == 39: return "k39"
    if x == 40: return "k40"
    if x == 41: return "k41"
    if x == 42: return "k42"
    if x == 43: return "k43"
    if x == 44: return "k44"
    if x == 45: return "k45"
    if x == 46: return "k46"
    if x == 47: return "k47"
    if x == 48: return "k48"
    if x == 49: return "k49"
    if x == 50: return "k50"
    if x == 51: return "k51"
    if x == 52: return "k52"
    if x == 53: return "k53"
    if x == 54: return "k54"
    if x == 55: return "k55"
    if x == 56: return "k56"
    if x == 57: return "k57"
    if x == 58: return "k58"
    if x == 59: return "k59"
    if x == 60: return "k60"
    if x == 61: return "k61"
    if x == 62: return "k62"
    if x == 63: return "k63"
    if x == 64: return "k64"
    if x == 65: return "k65"
    if x == 66: return "k66"
    if x == 67: return "k67"
    if x == 68: return "k68"
    if x == 69: return "k69"
    if x == 70: return "k70"
    if x == 71: return "k71"
    if x == 72: return "k72"
    if x == 73: return "k73"
    if x == 74: return "k74"
    if x == 75: return "k75"
    if x == 76: return "k76"
    if x == 77: return "k77"
    if x == 78: return "k78"
    if x == 79: return "k79"
    if x == 80: return "k80"
    if x == 81: return "k81"
    if x == 82: return "k82"
    if x == 83: return "k83"
    if x == 84: return "k84"
    if x == 85: return "k85"
    if x == 86: return "k86"
    if x == 87: return "k87"
    if x == 88: return "k88"
    if x == 89: return "k89"
    if x == 90: return "k90"
    if x == 91: return "k91"
    if x == 92: return "k92"
    if x == 93: return "k93"
    if x == 94: return "k94"
    if x == 95: return "k95"
    if x == 96: return "k96"
    if x == 97: return "k97"
    if x == 98: return "k98"
    if x == 99: return "k99"
    if x == 100: return "k100"
    if x == 101: return "k101"
    if x == 102: return "k102"
    if x == 103: return "k103"
    if x == 104: return "k104"
    if x == 105: return "k105"
    if x == 106: return "k106"
    if x == 107: return "k107"
    if x == 108: return "k108"
    if x == 109: return "k109"
    if x == 110: return "k110"
    if x == 111: return "k111"
    if x == 112: return "k112"
    if x == 113: return "k113"
    if x == 114: return "k114"
    if x == 115: return "k115"
    if x == 116: return "k116"
    if x == 117: return "k117"
    if x == 118: return "k118"
    if x == 119: return "k119"
    if x == 120: return "k120"
    if x == 121: return "k121"
    if x == 122: return "k122"
    if x == 123: return "k123"
    if x == 124: return "k124"
    if x == 125: return "k125"
    if x == 126: return "k126"
    if x == 127: return "k127"
    if x == 128: return "k128"
    if x == 129: return "k129"
    return None


if __name__ == "__main__":
    print(arith(1, 2, d=4), compare(1, 2), containers(3))
