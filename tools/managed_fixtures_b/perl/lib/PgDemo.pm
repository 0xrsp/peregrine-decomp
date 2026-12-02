package PgDemo;
# Module bundled into the pp fixture.
use strict;
use warnings;

our $VERSION = '1.2.3';

sub greet {
    my ($name) = @_;
    return "hello, $name (PgDemo $VERSION)";
}

sub checksum {
    my ($text) = @_;
    my $h = 2166136261;
    for my $c (split //, $text) {
        $h ^= ord($c);
        $h = ($h * 16777619) % 4294967296;
    }
    return $h;
}

1;
