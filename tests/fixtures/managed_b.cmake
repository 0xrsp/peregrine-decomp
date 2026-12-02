# Offline-generated managed / wrapper / installer fixtures (tools/gen_managed_fixtures_b.ps1, docs/MANAGED.md section 5):
# nothing to build, the tests only need to find the committed directory. Large fixtures are in %PEREGRINE_CORPUS%.
add_compile_definitions(PG_MANAGED_FIXTURE_DIR="${CMAKE_SOURCE_DIR}/tests/fixtures/managed")
