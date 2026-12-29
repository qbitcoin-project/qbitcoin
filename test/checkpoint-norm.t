#! /usr/bin/env perl
use warnings;
use strict;

# The rule of min_fee may have changed since the blocks below the last checkpoint were
# built: a block above the norm of the size was paid by the rule of its time, and a large
# transaction could pay less than the floor rate. The chain there is settled by the
# checkpoint hash, so min_fee is not checked while the best branch is below the last
# checkpoint (partial validation), and such blocks do not stop the sync. The norm is
# counted on them as on any other block: the blocks after the checkpoint depend on it.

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
use QBitcoin::ProtocolState qw(blockchain_synced skip_scripts);
use QBitcoin::MinFee qw(min_fee block_norm MIN_FEE MIN_NORM);
use QBitcoin::Block;
use QBitcoin::Transaction;

use constant {
    STAKE_SIZE => 176,
    SMALL_SIZE => 207,
    THIRD_SIZE => 30000, # three of them are above the lowest norm
    LARGE_SIZE => MAX_EMPTY_TX_SIZE + 1,
    CHECKPOINT => 4,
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

# The checkpoint list is a compile-time constant; the receive path reads only its last height
my $receive_module = Test::MockModule->new('QBitcoin::Block::Receive');
$receive_module->mock('max_checkpoint_height', sub { CHECKPOINT });

blockchain_synced(1);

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

sub in_mempool {
    my ($tx) = @_;
    return scalar(grep { $_->hash eq $tx->hash } QBitcoin::Transaction->mempool_list);
}

send_block(0, "a0", undef, 50, send_tx(0, undef));
make_tx(undef, 0) foreach 1 .. 30;
my @coins = map { send_tx(0, undef) } 1 .. 30;
send_block(1, "a1", "a0", 52, @coins);
is(QBitcoin::Block->blockchain_height, 1, "Block with coins accepted");
ok(skip_scripts(), "Partial validation while the best branch is below the checkpoint");

my $height = 1;
my $weight = 52;
my $best_block = QBitcoin::Block->best_block;

# The next block of the given transactions and a stake, as a peer sends it
sub next_block {
    my (@tx) = @_;
    my $time = GENESIS_TIME + ($height + 1) * BLOCK_INTERVAL * FORCE_BLOCKS;
    my $reward = QBitcoin::Block->block_reward($best_block, sum0(map { $_->fee } @tx), $time);
    my $stake = send_tx(-$reward, shift @coins);
    send_block($height + 1, "a" . ($height + 1), "a$height", $weight + 2, $stake, @tx);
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

# The transactions of a block which the current rule does not allow: three on the floor
# rate above the norm together, two free ones, and a large one for a satoshi
sub old_rule_txs {
    my @third = map { sized_tx(THIRD_SIZE, fee_by_rate(MIN_FEE, THIRD_SIZE), shift @coins) } 1 .. 3;
    my @free = map { make_tx(shift @coins, 0) } 1 .. 2;
    my $large = sized_tx(LARGE_SIZE, 1, shift @coins);
    return (\@third, \@free, $large);
}

my $fee_size = 3 * THIRD_SIZE + 2 * SMALL_SIZE + LARGE_SIZE;
cmp_ok($fee_size, '>', MIN_NORM, "The block is above the norm");

# Below the checkpoint
{
    my ($third, $free, $large) = old_rule_txs();
    ok(send_raw_tx($_), "Transaction is accepted") foreach @$third, @$free;
    send_raw_tx($large);
    ok(in_mempool($large), "Large transaction which pays less than the floor rate is accepted below the checkpoint");
    my $prev_block = $best_block;
    ok(next_block(@$third, @$free, $large), "The block of them is accepted below the checkpoint");
    is($best_block->min_fee, min_fee($prev_block, $fee_size), "...min_fee of the block is counted");
    cmp_ok($best_block->min_fee, '>', MIN_FEE, "...and is above what its transactions pay");
    is($best_block->norm, block_norm($prev_block, $fee_size), "...the norm is counted by its size");
    cmp_ok($best_block->norm, '>', MIN_NORM, "...and has grown");
}

# The checkpoint block and the full validation after it
ok(next_block(), "The block before the checkpoint is accepted") foreach $height + 1 .. CHECKPOINT - 1;
ok(skip_scripts(), "The validation is still partial");
ok(next_block(), "The checkpoint block is accepted");
is($height, CHECKPOINT, "...at the checkpoint height");
ok(!skip_scripts(), "Full validation once the checkpoint is reached");

{
    my ($third, $free, $large) = old_rule_txs();
    ok(send_raw_tx($_), "Transaction is accepted") foreach @$third, @$free;
    send_raw_tx($large);
    ok(!in_mempool($large), "Large transaction which pays less than the floor rate is not accepted above the checkpoint");
    cmp_ok(3 * THIRD_SIZE, '>', $best_block->norm, "Three transactions are above the norm");
    ok(!next_block(@$third), "The block above the norm on the floor rate is rejected above the checkpoint");
    ok(!next_block(@$free), "The block with two free transactions is rejected");
    ok(next_block(@$third[0, 1], $free->[0]), "The block within the norm with one free transaction is accepted");
    is($best_block->min_fee, MIN_FEE, "...its min_fee is the floor rate");
}

done_testing();
