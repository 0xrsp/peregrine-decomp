# cmake -DTOOL=<exe> -DIN=<stdin file> -DOUT=<stdout file> [-DARG=<one argument>] -P run.cmake
# Runs a demangler tool over a name list. llvm-undname exits non-zero when any name fails, which is expected here.
if(DEFINED ARG)
    execute_process(COMMAND ${TOOL} ${ARG} INPUT_FILE ${IN} OUTPUT_FILE ${OUT} ERROR_QUIET)
else()
    execute_process(COMMAND ${TOOL} INPUT_FILE ${IN} OUTPUT_FILE ${OUT} ERROR_QUIET)
endif()
