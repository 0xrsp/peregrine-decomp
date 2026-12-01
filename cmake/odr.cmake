# tests/test_odr.cpp scans the source tree for type names defined in more than one file (ODR violations the linker
# merges silently). peregrine-tests is defined after this file is included, so the definition is deferred.
cmake_language(DEFER CALL target_compile_definitions peregrine-tests PRIVATE PG_SOURCE_DIR="${CMAKE_SOURCE_DIR}")
