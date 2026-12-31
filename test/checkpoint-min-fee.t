#! /usr/bin/env perl
use warnings;
use strict;

# The rule of min_fee may have changed since the blocks below the last checkpoint were
# built, and a block there was paid by the rule of its time. The chain is settled by the
# checkpoint hash, so the transactions below min_fee are not limited while the best branch
# is below the last checkpoint (partial validation), and such blocks do not stop the sync.
# min_fee itself is counted on them as on any other block: the next blocks depend on it.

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
use QBitcoin::MinFee qw(min_fee MIN_FEE);
use QBitcoin::Block;
use QBitcoin::Transaction;

use constant {
    TX_SIZE    => 1000,
    CHECKPOINT => 4,
    CHEAP_FEE  => 1,    # much less than the floor rate
    PAID_FEE   => 1000, # much more than min_fee of a small block by any rule
};

#$config->{debug} = 1;

my $protocol_module = Test::MockModule->new('QBitcoin::Protocol');
$protocol_module->mock('send_message', sub { 1 });
$config->{regtest} = 1;

my $transaction_module = Test::MockModule->new('QBitcoin::Transaction');
$transaction_module->mock('validate_coinbase', sub { 0 });
$transaction_module->mock('coins_created', sub { $_[0]->{coins_created} //= @{$_[0]->in} ? 0 : sum0(map { $_->value } @{$_[0]->out}) });
$transaction_module->mock('serialize_coinbase', sub { "\x00" });
$transaction_module->mock('deserialize_coinbase', sub { unpack("C", shift->get(1)) });
$transaction_module->mock('size', sub : lvalue { $_[0]->{size} = TX_SIZE; $_[0]->{size} });

my $block_module = Test::MockModule->new('QBitcoin::Block');
$block_module->mock('static_reward', sub { 0 });

# The checkpoint list is a compile-time constant; the receive path reads only its last height
my $receive_module = Test::MockModule->new('QBitcoin::Block::Receive');
$receive_module->mock('max_checkpoint_height', sub { CHECKPOINT });

blockchain_synced(1);

send_block(0, "a0", undef, 50, send_tx(0, undef));
make_tx(undef, 0) foreach 1 .. 30;
my @coins = map { send_tx(0, undef) } 1 .. 40;
send_block(1, "a1", "a0", 52, @coins);
is(QBitcoin::Block->blockchain_height, 1, "Block with coins accepted");
ok(skip_scripts(), "Partial validation while the best branch is below the checkpoint");
cmp_ok(int(CHEAP_FEE * 1024 / TX_SIZE), '<', MIN_FEE, "A cheap transaction pays less than the floor rate");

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

# Below the checkpoint: any number of transactions below min_fee
{
    my @cheap = map { send_tx(CHEAP_FEE, shift @coins) } 1 .. 3;
    my @free = map { send_tx(0, shift @coins) } 1 .. 2;
    cmp_ok(int(CHEAP_FEE * 1024 / TX_SIZE), '<', min_fee($best_block, 5 * TX_SIZE), "Cheap transactions are below min_fee of the block of them");
    ok(next_block(@cheap, @free), "The block of cheap and free transactions is accepted below the checkpoint");
}

# The checkpoint block and the full validation after it
ok(next_block(), "The block before the checkpoint is accepted") foreach $height + 1 .. CHECKPOINT - 1;
ok(skip_scripts(), "The validation is still partial");
ok(next_block(), "The checkpoint block is accepted");
is($height, CHECKPOINT, "...at the checkpoint height");
ok(!skip_scripts(), "Full validation once the checkpoint is reached");

{
    my @cheap = map { send_tx(CHEAP_FEE, shift @coins) } 1 .. 3;
    my @free = map { send_tx(0, shift @coins) } 1 .. 2;
    my @paid = map { send_tx(PAID_FEE, shift @coins) } 1 .. 2;
    ok(!next_block(@cheap, @free), "The block of cheap and free transactions is rejected above the checkpoint");
    ok(!next_block(@paid, @free), "The block with two free transactions is rejected");
    ok(!next_block(@paid, @cheap[0, 1]), "...and with two cheap ones");
    ok(next_block(@paid, $free[0]), "The block of the paid transactions with one free is accepted");
}

done_testing();
