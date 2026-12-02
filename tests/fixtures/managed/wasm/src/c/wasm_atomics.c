// Wasm threads fixture (-matomics -mbulk-memory, shared memory): atomic RMW, cmpxchg, wait / notify, fences.
#define EXPORT(name) __attribute__((export_name(name)))

int g_count;
long long g_wide;
int g_flag;

EXPORT("inc") int inc(int by) { return __atomic_fetch_add(&g_count, by, __ATOMIC_SEQ_CST); }

EXPORT("swap_wide") long long swap_wide(long long v) { return __atomic_exchange_n(&g_wide, v, __ATOMIC_SEQ_CST); }

EXPORT("cas") int cas(int expected, int desired) {
    return __atomic_compare_exchange_n(&g_flag, &expected, desired, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
}

EXPORT("bits") int bits(int m) {
    int a = __atomic_fetch_and(&g_flag, m, __ATOMIC_SEQ_CST);
    int o = __atomic_fetch_or(&g_flag, m << 1, __ATOMIC_SEQ_CST);
    int x = __atomic_fetch_xor(&g_flag, 1, __ATOMIC_SEQ_CST);
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    return a + o + x + __atomic_load_n(&g_flag, __ATOMIC_ACQUIRE);
}

EXPORT("wait") int wait(int expected) {
    return __builtin_wasm_memory_atomic_wait32(&g_flag, expected, -1);
}

EXPORT("wake") unsigned wake(unsigned n) { return __builtin_wasm_memory_atomic_notify(&g_flag, n); }
