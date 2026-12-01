# pg-decomp: developer tool for the decompiler (prints IL / C for one function, or times every function of a file).
# The real `decompile` / `il` commands come from the command table (src/api/).
add_executable(pg-decomp tools/decomp_dev.cpp)
target_link_libraries(pg-decomp PRIVATE peregrine_core pg_flags pg_warnings)
