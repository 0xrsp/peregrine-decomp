# LZMA SDK decoder (public domain, third_party/README.md): UEFI firmware volumes, .lzma streams. Warnings off.
add_library(lzma STATIC third_party/lzma/LzmaDec.c third_party/lzma/Lzma2Dec.c)
target_include_directories(lzma SYSTEM PUBLIC third_party/lzma)
target_compile_options(lzma PRIVATE /W0 /clang:-march=x86-64-v2 /clang:-mtune=generic)
target_link_libraries(peregrine_core PRIVATE lzma)
