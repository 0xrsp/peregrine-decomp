#!/usr/bin/perl
# Perl PAR::Packer (pp) fixture script (docs/MANAGED.md 3.13). Never run by the tests.
use strict;
use warnings;
use FindBin;
use lib "$FindBin::Bin/lib";
use PgDemo;

my $marker = "PG_PERL_FIXTURE_MARKER_6d21";
print PgDemo::greet("peregrine"), " ", $marker, "\n";
printf("checksum %08x\n", PgDemo::checksum(join(",", @ARGV)));
exit 0;
