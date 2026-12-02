"""Peregrine pyc fixture: Python 3.11+ syntax (except*, variadic generics)."""
from typing import TypeVarTuple

Ts = TypeVarTuple("Ts")


def groups(fn):
    try:
        fn()
    except* ValueError as eg:
        handled = eg.exceptions
    except* (TypeError, KeyError):
        handled = None
    except* OSError:
        raise
    finally:
        cleanup = True
    return handled, cleanup


def raise_group():
    raise ExceptionGroup("many", [ValueError(1), TypeError(2)])


def variadic(*args: *Ts) -> tuple[*Ts]:
    return args


def nested_handlers(fn):
    try:
        try:
            return fn()
        except ZeroDivisionError:
            return 0
        finally:
            fn = None
    except BaseException as e:
        return e


async def tasks(tg_factory, coros):
    async with tg_factory() as tg:
        for c in coros:
            tg.create_task(c)
    return tg
