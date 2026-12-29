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
use QBitcoin::MinFee qw(min_fee MIN_FEE);
use QBitcoin::Block;
use QBitcoin::Transaction;
use QBitcoin::Mempool;

# min_fee of a block grows with its size and applies to all its transactions but one:
# a block may have one transaction below it. This one was limited by MAX_EMPTY_TX_SIZE
# only when it paid nothing at all, so a transaction of any size up to MAX_TX_SIZE went
# into a block without other paid transactions for a fee of one satoshi, whatever min_fee
# of a block of this size was. The transaction below min_fee is not larger than
# MAX_EMPTY_TX_SIZE now, and a larger one which pays less than the floor rate is not
# accepted at all, as no block can have it.

use constant {
    STAKE_SIZE => 176,
    SMALL_SIZE => 207,
    MID_SIZE   => 8192,
    SLOT_SIZE  => MAX_EMPTY_TX_SIZE,
    LARGE_SIZE => MAX_EMPTY_TX_SIZE + 1,
    HUGE_SIZE  => MAX_TX_SIZE,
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

sub sized_tx {
    my ($size, $fee, $prev_tx) = @_;
    my $tx = make_tx($prev_tx, $fee);
    $size{$tx->hash} = $size;
    return $tx;
}

sub fee_by_rate {
    my ($fee_per_kb, $size) = @_;
    return int(($fee_per_kb * $size + 1023) / 1024);
}

sub rate {
    my ($tx) = @_;
    return int($tx->fee * 1024 / $tx->size);
}

sub in_mempool {
    my ($tx) = @_;
    return scalar(grep { $_->hash eq $tx->hash } QBitcoin::Transaction->mempool_list);
}

send_block(0, "a0", undef, 50, send_tx(0, undef));
# Confirmed coins for the transactions of the test; the output value grows with each
# transaction made, the first ones are not enough for the fee of a large transaction
make_tx(undef, 0) foreach 1 .. 30;
my @coins = map { send_tx(0, undef) } 1 .. 30;
# ...and three which are enough for the floor rate of the largest transaction
make_tx(undef, 0) foreach 1 .. 180;
my @rich = map { send_tx(0, undef) } 1 .. 3;
send_block(1, "a1", "a0", 52, @coins, @rich);
is(QBitcoin::Block->blockchain_height, 1, "Block with coins accepted");

my $height = 1;
my $weight = 52;
my $best_block;

# The next block of the given transactions and a stake, as a peer sends it
sub next_block {
    my (@tx) = @_;
    my $prev_hash = "a$height";
    my $time = GENESIS_TIME + ($height + 1) * BLOCK_INTERVAL * FORCE_BLOCKS;
    my $reward = QBitcoin::Block->block_reward(QBitcoin::Block->best_block, sum0(map { $_->fee } @tx), $time);
    my $stake = send_tx(-$reward, shift @coins);
    send_block($height + 1, "a" . ($height + 1), $prev_hash, $weight + 2, $stake, @tx);
    $best_block = QBitcoin::Block->best_block;
    if ($best_block->height == $height + 1) {
        $height++;
        $weight += 2;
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

sub block_min_fee {
    return min_fee($best_block, STAKE_SIZE + sum0(map { $_->size } @_));
}

sub hashes {
    return [ sort map { unpack("H*", $_->hash) } @_ ];
}

# The best block is a small one with min_fee on the floor
ok(next_block(send_tx(fee_by_rate(MIN_FEE, SMALL_SIZE), shift @coins)), "Small block accepted");
is($best_block->min_fee, MIN_FEE, "...its min_fee is on the floor");
cmp_ok(block_min_fee(sized_tx(LARGE_SIZE, 0, undef)), '>', MIN_FEE, "A block with a large transaction needs more than the floor rate");

# One satoshi for the largest transaction
{
    my $tx = sized_tx(HUGE_SIZE, 1, $rich[0]);
    send_raw_tx($tx);
    ok(!in_mempool($tx), "Transaction of the maximal size with a fee of one satoshi is not accepted");
    $tx = sized_tx(LARGE_SIZE, fee_by_rate(MIN_FEE, LARGE_SIZE) - 1, $coins[0]);
    send_raw_tx($tx);
    ok(!in_mempool($tx), "Transaction above the limit which pays less than the floor rate is not accepted");
    $tx = sized_tx(SLOT_SIZE, 1, shift @coins);
    send_raw_tx($tx);
    ok(in_mempool($tx), "Transaction of the limit size with a fee of one satoshi is accepted");
    is_deeply(hashes(chosen()), hashes($tx), "...and chosen for the next block");
    ok(next_block($tx), "...and the block with it is accepted");
}

# The floor rate for the largest transaction: it may be valid for a block which follows
# large ones, but not for the block after a small one
ok(next_block(send_tx(fee_by_rate(MIN_FEE, SMALL_SIZE), shift @coins)), "Small block accepted");
ok(next_block(send_tx(fee_by_rate(MIN_FEE, SMALL_SIZE), shift @coins)), "...and one more, for min_fee on the floor");
{
    my $tx = sized_tx(HUGE_SIZE, fee_by_rate(MIN_FEE, HUGE_SIZE), shift @rich);
    send_raw_tx($tx);
    ok(in_mempool($tx), "Transaction of the maximal size which pays the floor rate is accepted");
    cmp_ok(rate($tx), '<', block_min_fee($tx), "...it is below min_fee of the block with it");
    is_deeply(hashes(chosen()), [], "...and is not chosen for the next block");
    ok(!next_block($tx), "...and the block with it is rejected");
    QBitcoin::Transaction->get($tx->hash)->drop;
}

# A large transaction which pays min_fee of its block is a paying one, as before
{
    my $probe = sized_tx(LARGE_SIZE, 0, undef);
    my $tx = sized_tx(LARGE_SIZE, fee_by_rate(block_min_fee($probe), LARGE_SIZE), shift @coins);
    send_raw_tx($tx);
    cmp_ok(rate($tx), '>=', block_min_fee($tx), "Large transaction pays min_fee of the block with it");
    is_deeply(hashes(chosen()), hashes($tx), "...and is chosen for the next block");
    # One more transaction raises min_fee above the rate of the large one: they do not
    # go into the same block, whichever of them pays more
    my $other = sized_tx(MID_SIZE, fee_by_rate(block_min_fee($tx) * 2, MID_SIZE), shift @coins);
    send_raw_tx($other);
    cmp_ok(rate($tx), "<", block_min_fee($tx, $other), "With one more transaction the large one is below min_fee");
    cmp_ok(rate($other), ">=", block_min_fee($tx, $other), "...and this one pays it");
    is_deeply(hashes(chosen()), hashes($other), "...only the one which pays more is chosen");
    ok(!next_block($tx, $other), "...and the block with both is rejected");
    ok(next_block($other), "...the block with the other one is accepted");
    QBitcoin::Transaction->get($tx->hash)->drop;
}

done_testing();
