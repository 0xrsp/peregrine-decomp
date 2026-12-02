// Tiny JNI-style native library for lib/<abi>/libfx.so in the apk fixture (freestanding, no NDK sysroot).
int Java_com_peregrine_apk_Payloads_nativeAdd(void* env, void* cls, int a, int b) { return a + b; }

const char fx_banner[] = "peregrine native lib";
