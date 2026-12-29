#! /usr/bin/env perl
use warnings;
use strict;

use FindBin '$Bin';
use lib ("$Bin/../lib", "$Bin/lib");

use Test::More;
use QBitcoin::Const;
use QBitcoin::MinFee qw(min_fee block_norm size_norm MIN_FEE MIN_NORM SURGE_FEE);

# Unit test for min_fee() and the norm of the size it depends on, see QBitcoin::MinFee:
# MIN_FEE up to the norm, the surge rate in proportion to the size above it; the norm
# grows only with a block above it and reduces slowly with the blocks less than its half

package MockBlock;
sub new  { my ($class, $norm) = @_; return bless { norm => $norm }, $class }
sub norm { $_[0]->{norm} }

package main;

my $warnings = 0;
local $SIG{__WARN__} = sub { $warnings++; diag("warning: $_[0]") };

is(size_norm(undef), MIN_NORM, "the norm for the first block");
is(size_norm(MockBlock->new(200000)), 200000, "the norm for the next block is the norm of the block");

is(min_fee(undef, 0), 0, "empty block: any fee");
is(min_fee(undef, 255), 0, "tiny block: any fee");
is(min_fee(undef, 256), MIN_FEE, "the floor rate from the size which is not tiny");
is(min_fee(undef, MIN_NORM), MIN_FEE, "the floor rate for a block of the norm");
is(min_fee(undef, MIN_NORM + 1), SURGE_FEE, "the surge rate for a block above the norm");
is(min_fee(undef, 2 * MIN_NORM), 2 * SURGE_FEE, "twice the norm: twice the surge rate");
is(min_fee(undef, MAX_BLOCK_SIZE), int(SURGE_FEE * MAX_BLOCK_SIZE / MIN_NORM), "the largest block on the lowest norm");

my $large = MockBlock->new(200000);
is(min_fee($large, 200000), MIN_FEE, "larger norm: the floor rate for a block of the norm");
is(min_fee($large, 200001), SURGE_FEE, "larger norm: the surge rate above it");
is(min_fee($large, 300000), int(SURGE_FEE * 3 / 2), "larger norm: one and a half of it");
is(min_fee($large, 255), 0, "larger norm: tiny block");

{
    my @size = (0, 255, 256, 1000, MIN_NORM - 1, MIN_NORM, MIN_NORM + 1, 100000, 199999, 200000, 200001, 1000000, MAX_BLOCK_SIZE);
    foreach my $prev (undef, $large) {
        my @fee = map { min_fee($prev, $_) } @size;
        is(scalar(grep { $fee[$_] < $fee[$_ - 1] } 1 .. $#fee), 0,
            "min_fee does not reduce when the block grows, norm " . size_norm($prev));
    }
}

is(block_norm(undef, 0), MIN_NORM, "empty block: the norm is not below the lowest one");
is(block_norm(undef, MIN_NORM), MIN_NORM, "a block of the norm does not move it");
is(block_norm(undef, MIN_NORM + 1), MIN_NORM + int((MIN_NORM + 2) / 100), "a block above the norm raises it");
is(block_norm(undef, 2 * MIN_NORM), MIN_NORM + int(3 * MIN_NORM / 100), "a block of two norms raises it more");
is(block_norm($large, 200000), 200000, "larger norm: a block of the norm does not move it");
is(block_norm($large, 100000), 200000, "larger norm: neither does a block of its half");
is(block_norm($large, 99999), 200000, "larger norm: a block just below the half reduces it by less than a byte");
is(block_norm($large, 0), 200000 - int(200000 / 60480), "larger norm: an empty block reduces it");
is(block_norm($large, 50000), 200000 - int(100000 / 60480), "larger norm: a block of a quarter reduces it less");
is(block_norm(MockBlock->new(MIN_NORM + 1), 0), MIN_NORM, "the norm reduces to the lowest one");
is(block_norm(MockBlock->new(MAX_BLOCK_SIZE - 10), MAX_BLOCK_SIZE), MAX_BLOCK_SIZE, "the norm is not above the block size limit");

# Blocks filled up to the norm at any rate below the surge one do not move the norm
{
    my $block = MockBlock->new(MIN_NORM);
    $block = MockBlock->new(block_norm($block, size_norm($block))) foreach 1 .. 1000;
    is(size_norm($block), MIN_NORM, "a thousand blocks of the norm leave it as it was");
}

# Blocks just above the norm raise it by a hundredth each
{
    my $block = MockBlock->new(MIN_NORM);
    my $paid = 0;
    foreach (1 .. 100) {
        my $size = size_norm($block) + 1;
        $paid += min_fee($block, $size) * $size / 1024;
        $block = MockBlock->new(block_norm($block, $size));
    }
    cmp_ok(size_norm($block), '>', 2.6 * MIN_NORM, "a hundred blocks above the norm raise it 2.7 times");
    cmp_ok(size_norm($block), '<', 2.8 * MIN_NORM, "...and not more");
    cmp_ok($paid, '>', SURGE_FEE * MIN_NORM / 1024 * 100, "...and each of them pays the surge rate for the whole norm");
}

# The norm returns after the blocks became small
{
    my $block = MockBlock->new(4 * MIN_NORM);
    my $blocks = 0;
    while (size_norm($block) > MIN_NORM && $blocks < 10_000_000) {
        $block = MockBlock->new(block_norm($block, 1000));
        $blocks++;
    }
    is(size_norm($block), MIN_NORM, "the norm is back to the lowest one with small blocks");
    cmp_ok($blocks, '>', 60480, "...in more than a week of blocks, $blocks");
}

is($warnings, 0, "no warnings");

done_testing();
