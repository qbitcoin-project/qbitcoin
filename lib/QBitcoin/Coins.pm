package QBitcoin::Coins;
use warnings;
use strict;

# Running totals of the coins for the best blockchain branch.
# minted (emission) = sum(coinbase up_value) + sum(static block reward)
# burned            = sum(input value of TX_TYPE_BURN transactions)
# total (in circulation) = minted - burned
# Neither the dynamic block reward nor transaction fees are counted separately: they
# recirculate already existing coins through the reward fund and do not create emission.
# GENESIS_REWARD is not counted either: the genesis-reward coins are service coins for
# the initial validation weight, their balance can never decrease (see
# QBitcoin::Transaction::check_genesis_balance), so they never enter circulation.
# A burn transaction (the final step of the trustless downgrade) has exactly one input,
# no outputs and zero fee, so its whole input value leaves circulation; the downgrade
# transaction itself only moves the value into the downgrade output and is not counted.
#
# The totals are computed once on the node startup (the only place where we scan the
# coinbase and txo tables) and then maintained incrementally on confirm/unconfirm of
# coinbase, stake and burn transactions, so getblockchaininfo does not run a heavy
# query on each call and the values stay accurate for blocks which are still in memory
# (not yet stored).

use QBitcoin::Const;
use QBitcoin::BlockchainParams;
use QBitcoin::Log;
use QBitcoin::Config;
use QBitcoin::ORM qw(dbh);
use QBitcoin::Coinbase;
use QBitcoin::TXO;
use QBitcoin::RedeemScript;

my $UPGRADE_TOTAL = 0; # sum of up_value of all coinbase transactions in the best branch
my $STATIC_TOTAL  = 0; # sum of static block rewards in the best branch
my $BURN_TOTAL    = 0; # sum of input values of burn transactions in the best branch
my $INITIALIZED;

# Compute the base totals from the database. On startup the best block always equals
# max_db_height, so the persisted coinbase rows cover the whole best branch.
sub init {
    my $class = shift;
    return if $INITIALIZED;
    my ($sum) = dbh->selectrow_array("SELECT SUM(value) FROM `" . QBitcoin::Coinbase->TABLE . "` WHERE tx_out IS NOT NULL");
    $UPGRADE_TOTAL = ($sum // 0) + 0;
    # A burn transaction spends its single input entirely (no outputs, zero fee),
    # so the burned value is the value of the txo spent by a TX_TYPE_BURN transaction
    my ($burned) = dbh->selectrow_array("SELECT SUM(t.value) FROM `" . QBitcoin::TXO->TABLE . "` t" .
        " JOIN `" . QBitcoin::TXO->TRANSACTION_TABLE . "` x ON (x.id = t.tx_out) WHERE x.tx_type = ?",
        undef, TX_TYPE_BURN);
    $BURN_TOTAL = ($burned // 0) + 0;
    my $tip;
    if (defined(my $height = QBitcoin::Block->blockchain_height)) {
        $tip = QBitcoin::Block->best_block($height);
    }
    $STATIC_TOTAL = _static_total($tip);
    $INITIALIZED = 1;
    Debugf("Coins accounting initialized: upgraded %lu, static %lu, burned %lu", $UPGRADE_TOTAL, $STATIC_TOTAL, $BURN_TOTAL);
    return;
}

# All values are in satoshi (raw value, callers divide by DENOMINATOR if needed).
# The genesis reward is excluded: those coins can never be spent, only staked.

# Total minted (emitted) coins: upgraded plus static block rewards.
sub minted {
    my $class = shift;
    return 0 unless defined QBitcoin::Block->blockchain_height;
    return $UPGRADE_TOTAL + $STATIC_TOTAL;
}

# Total coins destroyed by burn transactions (downgraded back to BTC).
sub burned {
    my $class = shift;
    return 0 unless defined QBitcoin::Block->blockchain_height;
    return $BURN_TOTAL;
}

# Total coins in circulation: minted minus burned.
sub total {
    my $class = shift;
    return $class->minted - $class->burned;
}

# Scripthashes holding the genesis reward: the outputs of the genesis block's
# inputless stake transaction. These are service coins - they provide a non-zero
# validation weight at the chain start but are not backed by upgraded BTC, so
# consensus forbids decreasing their balance (QBitcoin::Transaction::check_genesis_balance).
# Returns a hashref { scripthash => 1 } (empty if no genesis reward is configured),
# or undef if the genesis block is not known yet (the result is cached only once known).
my $GENESIS_SCRIPTHASHES;
sub genesis_scripthashes {
    my $class = shift;
    return $GENESIS_SCRIPTHASHES if defined $GENESIS_SCRIPTHASHES;
    my $genesis_reward = $config->{regtest} ? $config->{genesis_reward} // 0 : GENESIS_REWARD;
    return $GENESIS_SCRIPTHASHES = {} unless $genesis_reward;
    my %scripthash;
    if (my $block = QBitcoin::Block->best_block(0)) {
        # Genesis block is still in-core (fresh chain, possibly not stored yet)
        my $tx = $block->transactions->[0];
        $tx && $tx->is_stake && !@{$tx->in}
            or return undef;
        $scripthash{$_->scripthash} = 1 foreach grep { $_->value > 0 } @{$tx->out};
    }
    else {
        # QBitcoin::Transaction is always loaded by the time any transaction is
        # validated; not use'd here to avoid a compile-time dependency loop.
        my ($tx_row) = QBitcoin::Transaction->fetch(block_height => 0, block_pos => 0)
            or return undef;
        $tx_row->{tx_type} == TX_TYPE_STAKE
            or return undef;
        my $sql = "SELECT s.hash FROM `" . QBitcoin::TXO->TABLE . "` t" .
            " JOIN `" . QBitcoin::RedeemScript->TABLE . "` s ON (t.scripthash = s.id)" .
            " WHERE t.tx_in = ? AND t.value > 0";
        my $hashes = dbh->selectcol_arrayref($sql, undef, $tx_row->{id});
        $scripthash{$_} = 1 foreach @$hashes;
    }
    %scripthash
        or return undef;
    return $GENESIS_SCRIPTHASHES = \%scripthash;
}

# Prime the genesis-scripthash cache directly from the genesis stake transaction,
# called when it is confirmed. At that moment the genesis block is not yet
# installed in the best branch (Block::Receive sets best_block after validate_chain
# confirms the transactions), so the genesis_scripthashes lookup above cannot see
# it - and its outputs are entering the wallet-utxo registry right now, so their
# stake-only roles must already be decidable.
sub set_genesis_tx {
    my ($class, $tx) = @_;
    return if defined $GENESIS_SCRIPTHASHES;
    my $genesis_reward = $config->{regtest} ? $config->{genesis_reward} // 0 : GENESIS_REWARD;
    if (!$genesis_reward) {
        $GENESIS_SCRIPTHASHES = {};
        return;
    }
    $tx->is_stake && !@{$tx->in}
        or return;
    my %scripthash;
    $scripthash{$_->scripthash} = 1 foreach grep { $_->value > 0 } @{$tx->out};
    $GENESIS_SCRIPTHASHES = \%scripthash if %scripthash;
    return;
}

sub add_coinbase { my (undef, $value) = @_; $UPGRADE_TOTAL += $value if $INITIALIZED }
sub del_coinbase { my (undef, $value) = @_; $UPGRADE_TOTAL -= $value if $INITIALIZED }
sub add_static   { my (undef, $value) = @_; $STATIC_TOTAL  += $value if $INITIALIZED }
sub del_static   { my (undef, $value) = @_; $STATIC_TOTAL  -= $value if $INITIALIZED }
sub add_burn     { my (undef, $value) = @_; $BURN_TOTAL    += $value if $INITIALIZED }
sub del_burn     { my (undef, $value) = @_; $BURN_TOTAL    -= $value if $INITIALIZED }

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
