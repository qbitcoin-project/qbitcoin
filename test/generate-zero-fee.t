#! /usr/bin/env perl
use warnings;
use strict;

use FindBin '$Bin';
use lib ("$Bin/../lib", "$Bin/lib");

use Test::More;
use Test::MockModule;
use QBitcoin::Test::ORM;
use QBitcoin::Test::BlockSerialize qw(block_hash);
use QBitcoin::Test::MakeTx;
use QBitcoin::Test::Send qw(send_tx $connection);
use QBitcoin::Const;
use QBitcoin::Config;
use QBitcoin::BlockchainParams;
use QBitcoin::Transaction;
use QBitcoin::Block;
use QBitcoin::Generate;
use QBitcoin::Generate::Control;

# A block has no reward when its transactions pay no fee and its slot is not a forced
# one, and a block without a reward needs no stake. The generator counted it by the sum
# of the fees, the validator by the number of the free standard transactions: of two
# free transactions of another type the generator built a block without a stake, the
# validator expected a reward there, and the node died on its own block.

#$config->{debug} = 1;
$config->{regtest} = 1;

my $protocol_module = Test::MockModule->new('QBitcoin::Protocol');
$protocol_module->mock('send_message', sub { 1 });
my $transaction_module = Test::MockModule->new('QBitcoin::Transaction');
$transaction_module->mock('validate_coinbase', sub { 0 });
# The reward does not depend on the reward fund here: each block after the genesis one has it
my $block_module = Test::MockModule->new('QBitcoin::Block');
$block_module->mock('static_reward', sub { $_[1] ? 5 : 0 });

sub send_block_at {
    my ($time, $hash, $prev_hash, $weight, @tx) = @_;
    my $block = QBitcoin::Block->new(
        time         => $time,
        hash         => $hash,
        prev_hash    => $prev_hash,
        transactions => \@tx,
        weight       => $weight,
    );
    $block->add_tx($_) foreach @tx;
    $block->merkle_root = $block->calculate_merkle_root();
    block_hash($hash);
    $connection->protocol->command("block");
    $connection->protocol->cmd_block($block->serialize);
    return $block;
}

sub generate_at {
    my ($time, $hash) = @_;
    QBitcoin::Generate::Control->generate_new();
    block_hash($hash);
    my $block = eval { QBitcoin::Generate->generate($time) };
    diag($@) if $@;
    return $block;
}

my $coins1 = send_tx(0, undef);
my $coins2 = send_tx(0, undef);
send_block_at(GENESIS_TIME, "a0", undef, 50, $coins1, $coins2);
is(QBitcoin::Block->blockchain_height, 0, "Block a0 received");

# One free transaction which is not a standard one: both rules agree
my $free1 = send_tx(0, undef);
my $block1 = generate_at(GENESIS_TIME + BLOCK_INTERVAL, "b1");
ok($block1, "Block of one free transaction is built");
is(QBitcoin::Block->best_block->hash, "b1", "...and it is the best block");
is_deeply([ map { unpack("H*", $_) } @{$block1 ? $block1->tx_hashes : []} ], [ unpack("H*", $free1->hash) ], "...with no stake transaction");

# Two of them
my $free2 = send_tx(0, undef);
my $free3 = send_tx(0, undef);
my $block2 = generate_at(GENESIS_TIME + 2 * BLOCK_INTERVAL, "b2");
ok($block2, "Block of two free transactions is built");
is(QBitcoin::Block->best_block->hash, "b2", "...and it is the best block");
is_deeply([ sort map { unpack("H*", $_) } @{$block2 ? $block2->tx_hashes : []} ], [ sort map { unpack("H*", $_->hash) } $free2, $free3 ], "...with no stake transaction");
is(QBitcoin::Block->best_block->reward_fund, $block1 ? $block1->reward_fund : undef, "...and the reward fund is the same");

# The same rule for a block of a peer: with a fee there is a reward, and it needs a stake
my $best = QBitcoin::Block->best_block;
my $paid = send_tx(10, $coins1);
send_block_at(GENESIS_TIME + 3 * BLOCK_INTERVAL, "c3", $best->hash, $best->weight + 10, $paid);
is(QBitcoin::Block->best_block->hash, $best->hash, "Block with a paid transaction and no stake is rejected");
my $free = send_tx(0, $coins2);
send_block_at(GENESIS_TIME + 3 * BLOCK_INTERVAL, "d3", $best->hash, $best->weight + 10, $free);
is(QBitcoin::Block->best_block->hash, "d3", "Block with a free transaction and no stake is accepted");

done_testing();
