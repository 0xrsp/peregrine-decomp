// Fixture: freestanding C++ for the Itanium RTTI / EH passes (no libstdc++): polymorphic classes with single,
// multiple (vmi) inheritance and an abstract base, exceptions caught by type and by (...), a cleanup landing pad.
// The C++ ABI runtime is either imported (shared object, like libstdc++) or the stubs in elf_cppabi.c (static).
#define NOINLINE __attribute__((noinline))
typedef __SIZE_TYPE__ usize;

static char fx_heap[4096];
static usize fx_heap_used;
void* operator new(usize n) {
    void* p = fx_heap + fx_heap_used;
    fx_heap_used += (n + 15) & ~(usize)15;
    return p;
}
void operator delete(void*) noexcept {}
void operator delete(void*, usize) noexcept {}

struct FxShape {
    int id = 1;
    virtual ~FxShape() {}
    virtual int area() const = 0;
    virtual const char* name() const { return "shape"; }
};

struct FxCircle : FxShape {
    int r;
    explicit FxCircle(int r_) : r(r_) {}
    int area() const override { return 3 * r * r; }
    const char* name() const override { return "circle"; }
};

struct FxRect : FxShape {
    int w, h;
    FxRect(int w_, int h_) : w(w_), h(h_) {}
    int area() const override { return w * h; }
};

struct FxMixin {
    virtual ~FxMixin() {}
    virtual int mix(int x) { return x + 1; }
};

struct FxBoth : FxCircle, FxMixin {
    FxBoth() : FxCircle(2) {}
    int mix(int x) override { return x * 2 + r; }
    int area() const override { return 7; }
};

struct FxError {
    int code;
};

struct FxGuard {
    int* p;
    ~FxGuard() { ++*p; }
};

NOINLINE FxShape* fx_make(int k) {
    if (k == 0) return new FxCircle(k + 1);
    if (k == 1) return new FxRect(k, k + 2);
    return new FxBoth();
}

NOINLINE int fx_total(int n) {
    int t = 0;
    for (int i = 0; i < n; ++i) {
        FxShape* s = fx_make(i % 3);
        t += s->area() + s->name()[0];
        delete s;
    }
    return t;
}

NOINLINE int fx_throws(int x) {
    if (x > 3) throw FxError{ x };
    return x;
}

NOINLINE int fx_catches(int x) {
    try {
        return fx_throws(x);
    } catch (const FxError& e) {
        return -e.code;
    } catch (...) {
        return -1;
    }
}

NOINLINE int fx_cleanup(int x, int* counter) {
    FxGuard g{ counter };
    return fx_throws(x) + 1;
}

NOINLINE int fx_mixed(FxMixin* m, int x) { return m->mix(x); }

extern "C" int fx_cpp_main(int argc) {
    int counter = 0;
    FxBoth both;
    return fx_total(argc + 3) + fx_catches(argc) + fx_cleanup(argc, &counter) + fx_mixed(&both, argc) + counter;
}
