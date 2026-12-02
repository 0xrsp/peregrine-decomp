"""Peregrine pyc fixture: Python 3.13+ syntax (PEP 696 type parameter defaults)."""


def with_default[T = int](x: T) -> T:
    return x


class Container[K = str, *Ts = *tuple[int, ...]]:
    def keys(self) -> list[K]:
        return []


type Mapping[V = bytes] = dict[str, V]
