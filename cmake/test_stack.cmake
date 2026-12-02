# The bytecode evaluator (tests/vl_eval.cpp) interprets decompiled C recursively: a call nests several expression and
# statement frames, so the deep recursion cases (call depth up to 200) need more than the default 1 MiB main stack.
# peregrine-tests is defined after this file is included, so the option is deferred.
cmake_language(DEFER CALL target_link_options peregrine-tests PRIVATE /STACK:33554432)
