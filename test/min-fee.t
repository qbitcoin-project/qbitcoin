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
use QBitcoin::MinFee qw(min_fee block_norm MIN_FEE MIN_NORM SURGE_FEE);
use QBitcoin::Block;
use QBitcoin::Transaction;
use QBitcoin::Mempool;

# min_fee of a block by the size of its standard transactions and the norm of this size,
# see QBitcoin::MinFee. A block within the norm needs the floor rate and may have one
# transaction below it; a block above the norm needs the surge rate from every transaction.
# The norm is a field of the block: it grows with a block above it and with nothing else.

use constant {
    STAKE_SIZE => 176,
    SMALL_SIZE => 207,
    THIRD_SIZE => 30000, # two of them are within the lowest norm, three are above it
    HALF_SIZE  => 33000, # two of them are above the lowest norm
    HUGE_SIZE  => 1000000,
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

sub hashes {
    return [ sort map { unpack("H*", $_->hash) } @_ ];
}

send_block(0, "a0", undef, 50, send_tx(0, undef));
# Confirmed coins for the transactions of the test; the output value grows with each
# transaction made, the first ones are enough for the floor rate only
make_tx(undef, 0) foreach 1 .. 30;
my @coins = map { send_tx(0, undef) } 1 .. 40;
# ...and these are enough for the surge rate of a third of the norm
make_tx(undef, 0) foreach 1 .. 150;
my @rich = map { send_tx(0, undef) } 1 .. 8;
send_block(1, "a1", "a0", 52, @coins, @rich);
is(QBitcoin::Block->blockchain_height, 1, "Block with coins accepted");

my $height = 1;
my $weight = 52;
my $best_block = QBitcoin::Block->best_block;
is($best_block->norm, MIN_NORM, "...its norm is the lowest one: coinbase transactions are not counted");

# The next block of the given transactions and a stake, as a peer sends it
sub next_block {
    my (@tx) = @_;
    my $time = GENESIS_TIME + ($height + 1) * BLOCK_INTERVAL * FORCE_BLOCKS;
    my $reward = QBitcoin::Block->block_reward($best_block, sum0(map { $_->fee } @tx), $time);
    my $stake = send_tx(-$reward, shift @coins);
    send_block($height + 1, "a" . ($height + 1), "a$height", $weight + 2, $stake, @tx);
    my $prev_block = $best_block;
    $best_block = QBitcoin::Block->best_block;
    if ($best_block->height == $height + 1) {
        $height++;
        $weight += 2;
        my $fee_size = sum0(map { $_->size } grep { $_->is_standard } @tx);
        is($best_block->min_fee, min_fee($prev_block, $fee_size), "block $height: min_fee by the size of its standard transactions");
        is($best_block->norm, block_norm($prev_block, $fee_size), "block $height: the norm by this size");
        return 1;
    }
    # the stake of a rejected block is not left for the next ones
    my $left = QBitcoin::Transaction->get($stake->hash);
    $left->drop if $left;
    return 0;
}

sub chosen {
    return QBitcoin::Mempool->choose_for_block(STAKE_SIZE, $best_block->time + BLOCK_INTERVAL * FORCE_BLOCKS, $best_block, 1);
}

# The transactions left on the floor rate would be chosen with the ones of the next case
sub clear_mempool {
    $_->drop foreach QBitcoin::Transaction->mempool_list;
}

my $floor_fee = fee_by_rate(MIN_FEE, THIRD_SIZE);

# Within the norm: the floor rate, the norm does not move
{
    my @tx = map { send_sized_tx(THIRD_SIZE, $floor_fee, shift @coins) } 1 .. 3;
    cmp_ok(3 * THIRD_SIZE, '>', MIN_NORM, "Three transactions are above the norm");
    my @chosen = chosen();
    is(scalar(@chosen), 2, "...two of them are chosen for the next block");
    ok(!next_block(@tx), "...and the block of three is rejected");
    ok(next_block(@chosen), "The block of two is accepted");
    is($best_block->min_fee, MIN_FEE, "...its min_fee is the floor rate");
    is($best_block->norm, MIN_NORM, "...and the norm is the lowest one");
    is(scalar(chosen()), 1, "The third one is chosen for the next block");
}

# Above the norm: the surge rate from every transaction
{
    my $surge = min_fee($best_block, 3 * THIRD_SIZE + SMALL_SIZE);
    cmp_ok($surge, '>=', SURGE_FEE, "A block above the norm needs the surge rate");
    my @tx = map { send_sized_tx(THIRD_SIZE, fee_by_rate($surge, THIRD_SIZE), shift @rich) } 1 .. 3;
    my $cheap = send_tx(fee_by_rate(MIN_FEE, SMALL_SIZE), shift @coins);
    # the third transaction of the block before waits for a block within the norm
    is_deeply(hashes(chosen()), hashes(@tx), "The transactions which pay the surge rate are chosen, the ones on the floor rate are not");
    ok(!next_block(@tx, $cheap), "The block above the norm with a transaction on the floor rate is rejected");
    my $prev_norm = $best_block->norm;
    ok(next_block(@tx), "The block above the norm of the ones which pay the surge rate is accepted");
    is($best_block->min_fee, int(SURGE_FEE * 3 * THIRD_SIZE / $prev_norm), "...its min_fee is the surge rate in proportion to its size");
    is($best_block->norm, $prev_norm + int((6 * THIRD_SIZE - $prev_norm) / 100), "...and the norm has grown");
}

# The norm of the best block is the one for the next block
{
    my $norm = $best_block->norm;
    cmp_ok(2 * HALF_SIZE, '>', MIN_NORM, "Two halves are above the lowest norm");
    cmp_ok(2 * HALF_SIZE, '<=', $norm, "...and within the norm now");
    clear_mempool();
    my @tx = map { send_sized_tx(HALF_SIZE, fee_by_rate(MIN_FEE, HALF_SIZE), shift @coins) } 1 .. 2;
    is_deeply(hashes(chosen()), hashes(@tx), "Both are chosen on the floor rate");
    ok(next_block(@tx), "...and the block of them is accepted");
    is($best_block->min_fee, MIN_FEE, "...its min_fee is the floor rate");
    is($best_block->norm, $norm, "...and the norm is the same: the block is not above it");
}

# A transaction of the other types does not pay for a place and is not counted
{
    my $norm = $best_block->norm;
    my $coinbase = make_tx(undef, 0);
    $size{$coinbase->hash} = HUGE_SIZE;
    send_raw_tx($coinbase);
    my $tx = send_tx(fee_by_rate(MIN_FEE, SMALL_SIZE), shift @coins);
    ok(next_block($coinbase, $tx), "The block with a huge coinbase transaction and a standard one on the floor rate is accepted");
    cmp_ok($best_block->size, '>', HUGE_SIZE, "...the block is large");
    is($best_block->min_fee, 0, "...and its min_fee is as for the standard transaction alone");
    cmp_ok($best_block->norm, '<=', $norm, "...and the norm has not grown");
}

# One transaction below min_fee in a block within the norm
{
    my @free = map { send_tx(0, shift @coins) } 1 .. 2;
    my @paid = map { send_tx(fee_by_rate(MIN_FEE, SMALL_SIZE), shift @coins) } 1 .. 2;
    is(scalar(chosen()), 3, "One of two free transactions is chosen with the paid ones");
    ok(!next_block(@paid, @free), "The block with two free transactions is rejected");
    ok(next_block(@paid, $free[0]), "...and with one of them is accepted");
    QBitcoin::Transaction->get($free[1]->hash)->drop;
}

# The norm is stored with the block
{
    my $norm = $best_block->norm;
    cmp_ok($norm, '>', MIN_NORM, "The norm is above the lowest one");
    QBitcoin::Block->store_blocks();
    my ($stored) = QBitcoin::Block->find(height => $height);
    ok($stored, "The best block is stored");
    is($stored && $stored->norm, $norm, "...with its norm");
    my ($first) = QBitcoin::Block->find(height => 1);
    is($first && $first->norm, MIN_NORM, "...and the block of the coins with the lowest one");
}

done_testing();
