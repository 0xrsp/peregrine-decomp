# Ruby OCRAN fixture script (docs/MANAGED.md 3.14). Never run by the tests.
require_relative "lib/pg_demo"

MARKER = "PG_RUBY_FIXTURE_MARKER_3e90"

data_path = File.join(__dir__, "data.txt")
data = File.exist?(data_path) ? File.read(data_path) : ""
puts "#{PgDemo.greet('peregrine')} #{MARKER} #{PgDemo.checksum(data)}"
exit 0
