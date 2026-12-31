#! /usr/bin/env perl
use warnings;
use strict;

use FindBin '$Bin';
use lib ("$Bin/../lib", "$Bin/lib");

use Test::More;
use Test::MockModule;
use List::Util qw(sum0);
use QBitcoin::Test::ORM;
use QBitcoin::Test::BlockSerialize;
use QBitcoin::Test::MakeTx;
use QBitcoin::Test::Send qw(send_block send_tx send_raw_tx);
use QBitcoin::Const;
use QBitcoin::Config;
use QBitcoin::BlockchainParams;
use QBitcoin::ProtocolState qw(blockchain_synced mempool_synced);
use QBitcoin::MinFee qw(min_fee MIN_FEE MIN_NORM SURGE_FEE);
use QBitcoin::Block;
use QBitcoin::Transaction;
use QBitcoin::Mempool;
use QBitcoin::Utils qw(estimate_fee target_tx_size);

# The estimate is the lowest rate with which a transaction enters a block as a paying one.
# A block within the norm of the size needs the floor rate, so with a queue larger than
# the norm the rate is just above the one of the queue: the transaction is chosen before it.
# When the transactions before us are above the norm together, the block needs the surge
# rate from each of them and from us.
# The estimate for several blocks counts the transactions which leave the mempool before.

use constant {
    STAKE_SIZE => 176,
    SMALL_SIZE => 207,
    LARGE_SIZE => 28700, # two of them are within the lowest norm, three are above it
    OVER_SIZE  => 100000, # above the norm by itself
    QUEUE_LEN  => 20,
    PAYING_LEN => 3,
};

#$config->{debug} = 1;

my $protocol_module = Test::MockModule->new('QBitcoin::Protocol');
$protocol_module->mock('send_message', sub { 1 });
$config->{regtest} = 1;

my %size; # tx hash => size, for the transactions which are not small
my $transaction_module = Test::MockModule->new('QBitcoin::Transaction');
$transaction_module->mock('validate_coinbase', sub { 0 });
$transaction_module->mock('coins_created', sub { $_[0]->{coins_created} //= @{$_[0]->in} ? 0 : sum0(map { $_->value } @{$_[0]->out}) });
$transaction_module->mock('serialize_coinbase', sub { "\x00" });
$transaction_module->mock('deserialize_coinbase', sub { unpack("C", shift->get(1)) });
$transaction_module->mock('size', sub : lvalue {
    my $tx = $_[0];
    $tx->{size} = defined($tx->{hash}) && $size{$tx->{hash}} // (($tx->{fee} // 0) < 0 ? STAKE_SIZE : SMALL_SIZE);
    $tx->{size};
});

my $block_module = Test::MockModule->new('QBitcoin::Block');
$block_module->mock('static_reward', sub { 0 });

blockchain_synced(1);
mempool_synced(1);

sub send_sized_tx {
    my ($size, $fee, $prev_tx) = @_;
    my $tx = make_tx($prev_tx, $fee);
    $size{$tx->hash} = $size;
    return send_raw_tx($tx);
}

sub fee_by_rate {
    my ($fee_per_kb, $size) = @_;
    return int(($fee_per_kb * $size + 1023) / 1024);
}

# The estimate for a transaction of $tx_size to be confirmed within $target blocks
sub estimate {
    my ($tx_size, $target, $economical) = @_;
    $target //= 1;
    my ($fee_per_kb, $error) = estimate_fee($tx_size, $economical, $target);
    return ($fee_per_kb && $fee_per_kb->{$target}, $error);
}

send_block(0, "a0", undef, 50, send_tx(0, undef));
# Confirmed coins for the transactions of the test; the output value grows with each
# transaction made: the first ones are enough for the rate of the queue,
make_tx(undef, 0) foreach 1 .. 30;
my @coins = map { send_tx(0, undef) } 1 .. QUEUE_LEN + 60;
# ...these for the surge rate of a large transaction,
make_tx(undef, 0) foreach 1 .. 100;
my @rich = map { send_tx(0, undef) } 1 .. 2 * PAYING_LEN + 2;
# ...and these for a transaction above the norm
make_tx(undef, 0) foreach 1 .. 320;
my @richest = map { send_tx(0, undef) } 1 .. 2;
send_block(1, "a1", "a0", 52, @coins, @rich, @richest);
is(QBitcoin::Block->blockchain_height, 1, "Block with coins accepted");
my $best_block = QBitcoin::Block->best_block;
is($best_block->norm, MIN_NORM, "The norm is the lowest one");
my $block_time = $best_block->time + BLOCK_INTERVAL * FORCE_BLOCKS;

sub next_block_txs {
    return QBitcoin::Mempool->choose_for_block(STAKE_SIZE, $block_time, $best_block, 1);
}

sub next_block_min_fee {
    return min_fee($best_block, sum0(map { $_->size } @_));
}

my $block_min_fee; # of the last generated block
# Generate the next block of the mempool transactions
sub generate_block {
    my @chosen = next_block_txs();
    $block_min_fee = next_block_min_fee(@chosen);
    my $reward = QBitcoin::Block->block_reward($best_block, sum0(map { $_->fee } @chosen), $block_time);
    my $stake = send_tx(-$reward, shift @coins);
    my $height = $best_block->height + 1;
    send_block($height, "a$height", "a" . ($height - 1), 50 + 2 * $height, $stake, @chosen);
    $best_block = QBitcoin::Block->best_block;
    is($best_block->height, $height, "Block $height generated");
    $block_time = $best_block->time + BLOCK_INTERVAL * FORCE_BLOCKS;
}

# Pay for a transaction of $tx_size by the estimate for $estimate_size and check that
# it is chosen for the next block and pays not less than min_fee of this block
sub check_estimate {
    my ($name, $estimate_size, $tx_size, $coin) = @_;
    my ($fee_per_kb, $error) = estimate($estimate_size);
    is($error, undef, "$name: no error");
    my $fee = fee_by_rate($fee_per_kb, $tx_size);
    my $tx = send_sized_tx($tx_size, $fee, $coin // shift @coins);
    my @chosen = next_block_txs();
    ok(scalar(grep { $_->hash eq $tx->hash } @chosen), "$name: chosen for the next block with fee rate $fee_per_kb");
    cmp_ok(int($fee * 1024 / $tx_size), '>=', next_block_min_fee(@chosen), "$name: pays min_fee of the next block");
    QBitcoin::Transaction->get($tx->hash)->drop;
    return $fee_per_kb;
}

# Empty mempool: min_fee of a block of the transaction alone, for any target
{
    my @targets = (1, 2, 3, 1008);
    foreach my $economical (0, 1) {
        my $mode = $economical ? "economical" : "conservative";
        my ($small) = estimate_fee(SMALL_SIZE, $economical, @targets);
        is_deeply($small, { map { $_ => MIN_FEE } @targets }, "$mode, empty mempool: the floor rate for a small transaction");
        my ($large) = estimate_fee(LARGE_SIZE, $economical, @targets);
        is_deeply($large, { map { $_ => MIN_FEE } @targets }, "$mode, empty mempool: the floor rate for a large one, it is within the norm");
        my ($over) = estimate_fee(OVER_SIZE, $economical, @targets);
        my $surge = int(SURGE_FEE * OVER_SIZE / MIN_NORM);
        is_deeply($over, { map { $_ => $surge } @targets }, "$mode, empty mempool: the surge rate for a transaction above the norm");
    }
    is(check_estimate("transaction above the norm", OVER_SIZE, OVER_SIZE, shift @richest), min_fee($best_block, OVER_SIZE),
        "The estimate for a transaction above the norm is min_fee of a block of it");
}

# A queue of large transactions on the floor rate, much more than the norm, and a few small
# ones which pay more
my $queue_fee = fee_by_rate(MIN_FEE, LARGE_SIZE);
my $queue_rate = int($queue_fee * 1024 / LARGE_SIZE);
my @queue = map { send_sized_tx(LARGE_SIZE, $queue_fee, shift @coins) } 1 .. QUEUE_LEN;
my $small_fee = fee_by_rate(MIN_FEE, SMALL_SIZE);
my $small_rate = int($small_fee * 1024 / SMALL_SIZE);
my @small = map { send_tx($small_fee, shift @coins) } 1 .. 3;
is(scalar(QBitcoin::Transaction->mempool_list), @queue + @small, "All transactions are in the mempool");
cmp_ok($small_rate, '>', $queue_rate, "Small transactions pay more than the queue");
cmp_ok(3 * LARGE_SIZE, '>', MIN_NORM, "Three large transactions are above the norm");
cmp_ok(2 * LARGE_SIZE + 4 * SMALL_SIZE, '<=', MIN_NORM, "...two of them with the small ones are within it");

{
    my @chosen = next_block_txs();
    my %queued = map { $_->hash => 1 } @queue;
    is(scalar(grep { $queued{$_->hash} } @chosen), 2, "Two transactions of the queue enter the next block");
    is(scalar(@chosen), 2 + @small, "...with all the small ones");
    is(next_block_min_fee(@chosen), MIN_FEE, "...and min_fee of this block is the floor rate");
}

# Without the transaction size the estimate is for the size which depends on the target
{
    my @targets = (1 .. 6, 25, 1008);
    my @tx_size = (32768, 8192, 2048, 512);
    is_deeply([ map { target_tx_size($_) } @targets ], [ @tx_size, (512) x 4 ], "Transaction size by the target");
    foreach my $economical (0, 1) {
        my $mode = $economical ? "economical" : "conservative";
        my ($estimate) = estimate_fee(undef, $economical, @targets);
        my %by_size = map { $_ => (estimate_fee(target_tx_size($_), $economical, $_))[0]->{$_} } @targets;
        is_deeply($estimate, \%by_size, "$mode: the estimate without the size is the estimate for the size of the target");
        is(scalar(grep { $estimate->{$targets[$_]} > $estimate->{$targets[$_ - 1]} } 1 .. $#targets), 0,
            "$mode: the estimate without the size does not grow with the target");
        is($estimate->{1}, $queue_rate + 1, "$mode: the next block needs more than the queue pays");
        is($estimate->{1008}, MIN_FEE, "$mode: the floor rate after the queue");
    }
}

my $small_estimate = check_estimate("small transaction", SMALL_SIZE, SMALL_SIZE);
my $large_estimate = check_estimate("large transaction", LARGE_SIZE, LARGE_SIZE);
is($small_estimate, $queue_rate + 1, "The estimate is just above the rate of the queue");
is($large_estimate, $small_estimate, "...the same for a large transaction: it is chosen before the queue too");
check_estimate("large transaction by the default estimate", undef, LARGE_SIZE);
check_estimate("small transaction by the default estimate", undef, SMALL_SIZE);
cmp_ok(check_estimate("two large transactions size", 2 * LARGE_SIZE, 2 * LARGE_SIZE), '<', SURGE_FEE,
    "A transaction within the norm does not need the surge rate with a queue behind it");

# The queue leaves the mempool two per block; a transaction fits the norm with what remains
# of it when the queue is over (a large one) or two of it are left (a small one)
{
    my $blocks = QUEUE_LEN / 2;
    foreach my $economical (0, 1) {
        my $mode = $economical ? "economical" : "conservative";
        my ($large) = estimate_fee(LARGE_SIZE, $economical, 1 .. $blocks + 2);
        my ($small) = estimate_fee(SMALL_SIZE, $economical, 1 .. $blocks + 2);
        is_deeply([ map { $large->{$_} } 1 .. $blocks + 2 ], [ ($queue_rate + 1) x $blocks, (MIN_FEE) x 2 ],
            "$mode: above the queue for $blocks blocks and the floor rate after it, large transaction");
        is_deeply([ map { $small->{$_} } 1 .. $blocks + 2 ], [ ($queue_rate + 1) x ($blocks - 1), (MIN_FEE) x 3 ],
            "$mode: one block less for a small transaction");
    }
}

# Pay for a large transaction by the estimate for $target blocks and generate the blocks:
# the transaction must be confirmed within $target blocks as a paying one
sub check_target {
    my ($name, $target, $economical, $coin) = @_;
    my ($fee_per_kb, $error) = estimate(LARGE_SIZE, $target, $economical);
    is($error, undef, "$name: no error");
    my $fee = fee_by_rate($fee_per_kb, LARGE_SIZE);
    my $tx = send_sized_tx(LARGE_SIZE, $fee, $coin // shift @coins);
    my $blocks = 0;
    while ($blocks < $target) {
        generate_block();
        $blocks++;
        last if defined(QBitcoin::Transaction->get($tx->hash)->block_height);
    }
    ok(defined(QBitcoin::Transaction->get($tx->hash)->block_height),
        "$name: confirmed in $blocks blocks of $target with fee rate $fee_per_kb");
    cmp_ok(int($fee * 1024 / LARGE_SIZE), '>=', $block_min_fee, "$name: pays min_fee of its block");
    return $blocks;
}

is(check_target("estimate for the next block with the queue", 1, 0), 1, "Confirmed in the next block, before the queue");

# Transactions which pay much and are above the norm together: the block of them needs the
# surge rate, and so does a transaction to be in it. They raise the norm and leave the
# mempool, the next block is as before them
{
    my $surge = min_fee($best_block, PAYING_LEN * LARGE_SIZE + SMALL_SIZE);
    cmp_ok($surge, '>=', SURGE_FEE, "A block of the paying transactions needs the surge rate");
    my $paying_rate = $surge + 50;
    send_sized_tx(LARGE_SIZE, fee_by_rate($paying_rate, LARGE_SIZE), shift @rich) foreach 1 .. PAYING_LEN;
    is(next_block_min_fee(next_block_txs()), min_fee($best_block, PAYING_LEN * LARGE_SIZE), "They are chosen for the next block without the others");
    foreach my $economical (0, 1) {
        my $mode = $economical ? "economical" : "conservative";
        my ($estimate) = estimate_fee(SMALL_SIZE, $economical, 1, 2);
        is($estimate->{1}, $surge, "$mode: the surge rate of the block with them for the next block");
        is($estimate->{2}, $queue_rate + 1, "$mode: above the queue for the block after it");
    }
    is(check_estimate("small transaction with the paying ones", SMALL_SIZE, SMALL_SIZE), $surge, "The estimate is min_fee of the block with them");
    my ($large) = estimate(LARGE_SIZE);
    is($large, $paying_rate + 1, "A large transaction does not fit their block at their rate: it must be before them");
    check_estimate("large transaction with the paying ones", LARGE_SIZE, LARGE_SIZE, shift @rich);
    my $norm = $best_block->norm;
    is(check_target("estimate for two blocks with the paying ones", 2, 0), 2, "Confirmed in the block after them");
    cmp_ok($best_block->norm, '>', $norm, "The norm has grown with their block");
}

# Generate blocks until the mempool is empty, $blocks at most
sub generate_mempool {
    my ($blocks) = @_;
    generate_block() while QBitcoin::Transaction->mempool_list && $blocks-- > 0;
    is(scalar(QBitcoin::Transaction->mempool_list), 0, "The mempool is empty");
}

# The estimate is by the norm of the best block, not by the lowest one
{
    generate_mempool(QUEUE_LEN);
    my $norm = $best_block->norm;
    cmp_ok($norm, '>', MIN_NORM, "The norm is above the lowest one");
    my $size = $norm - 100;
    cmp_ok($size, '>', MIN_NORM, "A transaction within the norm is above the lowest one");
    my ($estimate) = estimate_fee($size, 0, 1, 2, 1008);
    is_deeply($estimate, { 1 => MIN_FEE, 2 => MIN_FEE, 1008 => MIN_FEE }, "The floor rate for it");
    ($estimate) = estimate_fee($norm + 100, 0, 1, 2);
    is($estimate->{1}, min_fee($best_block, $norm + 100), "The surge rate for a transaction above the norm");
    is($estimate->{2}, $estimate->{1}, "...the same for the second block");
    check_estimate("transaction within the grown norm", $size, $size);
}

done_testing();
