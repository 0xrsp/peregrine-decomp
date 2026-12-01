# cmake -DIN=<llvm-pdbutil dump --publics output> -DOUT=<names file> -P publics.cmake
# Extracts the `quoted` public symbol names, one per line.
file(READ ${IN} content)
string(REGEX MATCHALL "`[^`\r\n]+`" names "${content}")
set(out "")
foreach(n IN LISTS names)
    string(LENGTH "${n}" len)
    math(EXPR len "${len} - 2")
    string(SUBSTRING "${n}" 1 ${len} n)
    string(APPEND out "${n}\n")
endforeach()
file(WRITE ${OUT} "${out}")
