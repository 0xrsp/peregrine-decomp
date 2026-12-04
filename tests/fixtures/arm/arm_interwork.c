// Freestanding ARM32 + Thumb-2 interworking fixture: mixes ARM (-marm) and Thumb (-mthumb)
// functions in the same binary with BLX transitions, literal pools ($d), and $a/$t mapping symbols.
#define NOINLINE __attribute__((noinline))
#define ARM_FN __attribute__((noinline, target("arm")))
#define THUMB_FN __attribute__((noinline, target("thumb")))

void __aeabi_unwind_cpp_pr0(void) {}

int g_iw_val = 9;

THUMB_FN int iw_thumb_leaf(int x) {
    int s = x;
    if (x > 5) s += 17;
    else s -= 3;
    return s + g_iw_val;
}

THUMB_FN int iw_thumb_switch(int x) {
    switch (x) {
        case 0: return iw_thumb_leaf(x + 11);
        case 1: return x * 23 + 3;
        case 2: return iw_thumb_leaf(x * 7);
        case 3: return x * 41 - 5;
        case 4: return iw_thumb_leaf(x ^ 19);
        case 5: return x * 59 + 9;
        case 6: return iw_thumb_leaf(x + 31);
        case 7: return x * 73 - 13;
        default: return -1;
    }
}

ARM_FN int iw_arm_helper(int x) {
    // Calls Thumb from ARM -> BLX
    return iw_thumb_leaf(x + 2) + iw_thumb_switch(x & 7);
}

THUMB_FN int iw_thumb_caller(int x) {
    // Calls ARM from Thumb -> BLX
    int a = iw_arm_helper(x);
    return a * 2 + 0x12345678;  // constant pool ($d) in Thumb code section
}

ARM_FN int _start(void) {
    int r = iw_arm_helper(g_iw_val) + iw_thumb_caller(3);
    return r & 0x7F;
}
