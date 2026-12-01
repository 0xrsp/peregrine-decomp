# Command table rows register themselves at static-init time (CMD_REGISTER in src/api/api.h), from object files
# nothing else references. Link every object of peregrine_core into its consumers so the linker keeps them.
target_link_options(peregrine_core INTERFACE "/WHOLEARCHIVE:$<TARGET_FILE:peregrine_core>")
