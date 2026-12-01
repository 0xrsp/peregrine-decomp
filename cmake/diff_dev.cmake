# pg-diff: development tool for the diff area (tools/diff_dev.cpp). Replaced by `peregrine-cli diff` once the command
# table has diff rows.
add_executable(pg-diff tools/diff_dev.cpp)
target_link_libraries(pg-diff PRIVATE peregrine_core pg_flags pg_warnings)
