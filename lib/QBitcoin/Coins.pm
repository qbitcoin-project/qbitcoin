package QBitcoin::Coins;
use warnings;
use strict;

# Running total of the generated (emitted) coins for the best blockchain branch.
# emission = GENESIS_REWARD + sum(coinbase up_value) + sum(static block reward)
# Neither the dynamic block reward nor transaction fees are counted separately: they
# recirculate already existing coins through the reward fund and do not create emission.
#
# The total is computed once on the node startup (the only place where we scan the
# coinbase table) and then maintained incrementally on confirm/unconfirm of coinbase
# and stake transactions, so getblockchaininfo does not run a heavy query on each call
# and the value stays accurate for blocks which are still in memory (not yet stored).

use QBitcoin::Const;
use QBitcoin::BlockchainParams;
use QBitcoin::Log;
use QBitcoin::ORM qw(dbh);
use QBitcoin::Coinbase;

my $UPGRADE_TOTAL = 0; # sum of up_value of all coinbase transactions in the best branch
my $STATIC_TOTAL  = 0; # sum of static block rewards in the best branch
my $INITIALIZED;

# Compute the base totals from the database. On startup the best block always equals
# max_db_height, so the persisted coinbase rows cover the whole best branch.
sub init {
    my $class = shift;
    return if $INITIALIZED;
    my ($sum) = dbh->selectrow_array("SELECT SUM(value) FROM `" . QBitcoin::Coinbase->TABLE . "` WHERE tx_out IS NOT NULL");
    $UPGRADE_TOTAL = ($sum // 0) + 0;
    my $tip;
    if (defined(my $height = QBitcoin::Block->blockchain_height)) {
        $tip = QBitcoin::Block->best_block($height);
    }
    $STATIC_TOTAL = _static_total($tip);
    $INITIALIZED = 1;
    Debugf("Coins accounting initialized: upgraded %lu, static %lu", $UPGRADE_TOTAL, $STATIC_TOTAL);
    return;
}

# Total emitted coins in satoshi (raw value, callers divide by DENOMINATOR if needed).
sub total {
    my $class = shift;
    return 0 unless defined QBitcoin::Block->blockchain_height;
    return GENESIS_REWARD + $UPGRADE_TOTAL + $STATIC_TOTAL;
}

sub add_coinbase { my (undef, $value) = @_; $UPGRADE_TOTAL += $value if $INITIALIZED }
sub del_coinbase { my (undef, $value) = @_; $UPGRADE_TOTAL -= $value if $INITIALIZED }
sub add_static   { my (undef, $value) = @_; $STATIC_TOTAL  += $value if $INITIALIZED }
sub del_static   { my (undef, $value) = @_; $STATIC_TOTAL  -= $value if $INITIALIZED }

# Sum of static block rewards for the whole best branch up to the given tip.
# The reward of a block is paid for all timeslots since the previous block, so the sum depends
# on the time only and has a closed form over the halving epochs: no scan of the blocks.
# NB: this is an estimate. The timeslots of the blocks which pay no reward (no fee and not
# a forced slot) are counted too; the forward accounting via confirm/unconfirm is exact.
sub _static_total {
    my ($tip) = @_;
    return 0 unless $tip;
    my $height = _first_static_height($tip)
        // return 0;
    my ($prev) = QBitcoin::Block->find(height => $height - 1);
    return $prev ? _halving_sum(timeslot($prev->time), timeslot($tip->time)) : 0;
}

# The block of this height is paid the static reward, by the rule for its validation
sub _has_static_reward {
    my ($height) = @_;
    my ($block) = QBitcoin::Block->find(height => $height);
    my ($prev)  = QBitcoin::Block->find(height => $height - 1);
    return $block && $prev && QBitcoin::Block->static_reward($prev, $block->time) > 0;
}

# The lowest height at which the static reward is non-zero, or undef if there is no static
# reward even at the tip. Once started it is paid until the halvings make it zero (in ~80 years),
# so this is a binary search.
sub _first_static_height {
    my ($tip) = @_;
    my $lo = 1;
    my $hi = $tip->height;
    return undef if $hi < $lo || !_has_static_reward($hi);
    while ($lo < $hi) {
        my $mid = int(($lo + $hi) / 2);
        if (_has_static_reward($mid)) {
            $hi = $mid;
        }
        else {
            $lo = $mid + 1;
        }
    }
    return $lo;
}

# Sum of the static reward for the timeslots after $from up to $to.
# The reward is constant within a halving epoch, so iterate epoch by epoch.
sub _halving_sum {
    my ($from, $to) = @_;
    my $start = QBitcoin::Block->halving_start;
    my $total = 0;
    while ($from < $to) {
        # the epoch of the first timeslot to count
        my $epoch  = int(($from + BLOCK_INTERVAL - $start) / BLOCK_INTERVAL / REWARD_HALVING);
        my $reward = int(STATIC_REWARD / 2**$epoch);
        last if $reward <= 0;
        # the last timeslot of this epoch
        my $end = $start + (($epoch + 1) * REWARD_HALVING - 1) * BLOCK_INTERVAL;
        $end = $to if $end > $to;
        $total += $reward * (($end - $from) / BLOCK_INTERVAL);
        $from = $end;
    }
    return $total;
}

1;
