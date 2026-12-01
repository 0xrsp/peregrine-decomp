# Build id of the analysis code for the .pgdb analysis cache (db/an_cache.cpp): regenerated whenever a core source
# changes. See cmake/scripts/analysis_id_gen.cmake.
set(PG_GEN_DIR ${CMAKE_BINARY_DIR}/generated)
set(PG_ANALYSIS_ID_H ${PG_GEN_DIR}/analysis_build_id.h)
file(GLOB_RECURSE PG_ANALYSIS_ID_DEPS CONFIGURE_DEPENDS
    ${CMAKE_SOURCE_DIR}/src/*.cpp ${CMAKE_SOURCE_DIR}/src/*.h ${CMAKE_SOURCE_DIR}/src/*.c ${CMAKE_SOURCE_DIR}/src/*.inc)
list(FILTER PG_ANALYSIS_ID_DEPS EXCLUDE REGEX "/src/app/")
add_custom_command(OUTPUT ${PG_ANALYSIS_ID_H}
    COMMAND ${CMAKE_COMMAND} -DROOT=${CMAKE_SOURCE_DIR} -DOUT=${PG_ANALYSIS_ID_H} -P ${CMAKE_SOURCE_DIR}/cmake/scripts/analysis_id_gen.cmake
    DEPENDS ${PG_ANALYSIS_ID_DEPS} ${CMAKE_SOURCE_DIR}/cmake/scripts/analysis_id_gen.cmake
    COMMENT "Analysis build id" VERBATIM)
target_sources(peregrine_core PRIVATE ${PG_ANALYSIS_ID_H})
target_include_directories(peregrine_core PRIVATE ${PG_GEN_DIR})
