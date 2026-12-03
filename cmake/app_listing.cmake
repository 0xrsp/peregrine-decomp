# The GUI's listing line model (src/app/listing.cpp, with stack_names.cpp), find bar matcher (find_text.cpp), and
# compact C-text chunk store (decomp_text.cpp) have no ImGui dependency; the tests compile them too. peregrine-tests is
# defined after this file is included, so the call is deferred.
cmake_language(DEFER CALL target_sources peregrine-tests PRIVATE ${CMAKE_SOURCE_DIR}/src/app/listing.cpp
               ${CMAKE_SOURCE_DIR}/src/app/stack_names.cpp ${CMAKE_SOURCE_DIR}/src/app/find_text.cpp
               ${CMAKE_SOURCE_DIR}/src/app/decomp_text.cpp)
