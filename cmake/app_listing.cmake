# The GUI's listing line model (src/app/listing.cpp, with stack_names.cpp) has no ImGui dependency; the tests compile
# it too (tests/test_listing.cpp). peregrine-tests is defined after this file is included, so the call is deferred.
cmake_language(DEFER CALL target_sources peregrine-tests PRIVATE ${CMAKE_SOURCE_DIR}/src/app/listing.cpp
               ${CMAKE_SOURCE_DIR}/src/app/stack_names.cpp)
