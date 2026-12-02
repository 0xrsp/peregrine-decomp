# Module bundled into the OCRAN fixture.
module PgDemo
  VERSION = "1.2.3"

  def self.greet(name)
    "hello, #{name} (PgDemo #{VERSION})"
  end

  def self.checksum(text)
    h = 2166136261
    text.each_byte { |c| h = ((h ^ c) * 16777619) % 4294967296 }
    h
  end
end
