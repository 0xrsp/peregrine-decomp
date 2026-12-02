# Emulator (src/emu/**, DESIGN.md §6.18) and the target model shared with the debugger (src/target/**): new areas that
# join peregrine_core by glob without editing the directory list in CMakeLists.txt.
file(GLOB_RECURSE PG_EMU_SRC CONFIGURE_DEPENDS
    ${CMAKE_SOURCE_DIR}/src/emu/*.cpp ${CMAKE_SOURCE_DIR}/src/target/*.cpp)
target_sources(peregrine_core PRIVATE ${PG_EMU_SRC})
