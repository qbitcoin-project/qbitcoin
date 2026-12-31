#! /usr/bin/env perl
use warnings;
use strict;

# The total of the static block rewards computed on the node startup: a block is paid for all
# timeslots since the previous one, and only after the start of the static reward

use FindBin '$Bin';
use lib ("$Bin/../lib", "$Bin/lib");

use Test::More;
use Test::MockModule;
use QBitcoin::Test::ORM;
use QBitcoin::Const;
use QBitcoin::Config;
use QBitcoin::BlockchainParams;
use QBitcoin::Block;
use QBitcoin::Coins;

$config->{regtest} = 1;

# The coins differ in the condition for the start of the static reward and in its rules for the old
# blocks, so the start is set here, and the time is after the changes of the rules in all of them
my $start_time = 1790000000;

# The static reward starts between the blocks 7 and 8
my @slots = (0, 3, 4, 10, 50, 51, 60, 80, 95, 96, 100, 150, 151, 200);
my $static_start = $start_time + 90 * BLOCK_INTERVAL;
my $bitcoin_module = Test::MockModule->new('Bitcoin::Block');
$bitcoin_module->mock('upgrade_stopped', sub { $_[1] >= $static_start });
my $block_module = Test::MockModule->new('QBitcoin::Block');
$block_module->mock('static_reward', sub { $_[2] >= $static_start ? $block_module->original('static_reward')->(@_) : 0 });

my @blocks;
foreach my $height (0 .. $#slots) {
    push @blocks, QBitcoin::Block->new(
        height      => $height,
        time        => $start_time + $slots[$height] * BLOCK_INTERVAL,
        hash        => pack("N", $height) x 8,
        prev_hash   => $height ? pack("N", $height-1) x 8 : undef,
        merkle_root => "\x00" x 32,
        size        => 0,
        weight      => $height,
        upgraded    => 0,
    );
    $blocks[-1]->replace;
}

# As the total is maintained on confirm of the blocks
sub paid {
    my ($height) = @_;
    my $total = 0;
    $total += QBitcoin::Block->static_reward($blocks[$_-1], $blocks[$_]->time) foreach 1 .. $height;
    return $total;
}

is(paid(7), 0, "no static reward before its start");
ok(paid(8) > 0, "static reward is started");
foreach my $height (0 .. $#blocks) {
    is(QBitcoin::Coins::_static_total($blocks[$height]), paid($height), "total for the chain up to the height $height");
}

$block_module->unmock('static_reward');
$bitcoin_module->mock('upgrade_stopped', sub { 1 });

# The sum over the epochs is the sum of the rewards of the single timeslots
my $halving = QBitcoin::Block->halving_start + REWARD_HALVING * BLOCK_INTERVAL;
foreach my $range ([-3, -1], [-3, 0], [-1, 0], [-1, 1], [-5, 5], [0, 4]) {
    my ($from, $to) = map { $halving + $_ * BLOCK_INTERVAL } @$range;
    my $sum = 0;
    for (my $time = $from + BLOCK_INTERVAL; $time <= $to; $time += BLOCK_INTERVAL) {
        $sum += QBitcoin::Block->static_reward(QBitcoin::Block->new(time => $time - BLOCK_INTERVAL, upgraded => 0), $time);
    }
    is(QBitcoin::Coins::_halving_sum($from, $to), $sum, "timeslots $range->[0] .. $range->[1] around the halving");
}
is(QBitcoin::Coins::_halving_sum($halving - REWARD_HALVING * BLOCK_INTERVAL, $halving + 2 * REWARD_HALVING * BLOCK_INTERVAL),
    # the first timeslot of an epoch is on its boundary, so the last epoch gives one timeslot here
    STATIC_REWARD * (REWARD_HALVING - 1) + STATIC_REWARD / 2 * REWARD_HALVING + STATIC_REWARD / 4 * REWARD_HALVING + STATIC_REWARD / 8,
    "several epochs");

done_testing();
