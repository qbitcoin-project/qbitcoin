#! /usr/bin/env perl
use warnings;
use strict;

# A transaction with an unknown input which came from a peer we are loading blocks from does
# not make a request of the input: the transactions of the blocks are requested with the blocks,
# a transaction of the mempool has its input announced by itself, and on a node which has no
# history below the branch such requests go down the history parent by parent with no end.
# The transaction waits for the input as before and is processed when the input comes.

use FindBin '$Bin';
use lib ("$Bin/../lib", "$Bin/lib");

use Test::More;
use Test::MockModule;
use QBitcoin::Test::ORM;
use QBitcoin::Test::BlockSerialize;
use QBitcoin::Test::MakeTx;
use QBitcoin::Test::Send qw(send_block $connection);
use QBitcoin::Config;
use QBitcoin::Protocol;
use QBitcoin::Block;
use QBitcoin::Transaction;

$config->{regtest} = 1;

my @sent;
my $protocol_module = Test::MockModule->new('QBitcoin::Protocol');
$protocol_module->mock('send_message', sub { push @sent, [ $_[1], $_[2] ]; 1 }); # [ command, data ]
my $block_module = Test::MockModule->new('QBitcoin::Block');
$block_module->mock('static_reward', sub { 0 });

my $protocol = $connection->protocol;

sub requested_tx {
    return map { $_->[1] } grep { $_->[0] eq "sendtx" } @sent;
}

sub recv_tx {
    my ($tx) = @_;
    $protocol->command("tx");
    return $protocol->cmd_tx($tx->serialize . "\x00"x16);
}

my $coinbase = make_tx(undef, 0);
ok(send_block(0, "a0", undef, 50, $coinbase), "block received");
is(recv_tx($coinbase), 0, "its transaction received");
is(QBitcoin::Block->blockchain_height, 0, "the block is in the best branch");

my $parent = make_tx($coinbase, 0);
my $child  = make_tx($parent, 0);
@sent = ();
$protocol->syncing(1);
is(recv_tx($child), 0, "transaction with an unknown input from a syncing peer");
ok(QBitcoin::Transaction->has_pending($child->hash), "it waits for its input");
is(scalar(requested_tx()), 0, "the input is not requested from a syncing peer");
is(recv_tx($parent), 0, "the input transaction received");
ok(QBitcoin::Transaction->get($parent->hash), "the input transaction is in the mempool");
ok(QBitcoin::Transaction->get($child->hash), "the waiting transaction is in the mempool");
ok(!QBitcoin::Transaction->has_pending($child->hash), "and waits no more");

my $parent2 = make_tx($child, 0);
my $child2  = make_tx($parent2, 0);
@sent = ();
$protocol->syncing(0);
is(recv_tx($child2), 0, "transaction with an unknown input from a peer which is not syncing");
is_deeply([ requested_tx() ], [ $parent2->hash ], "the input is requested");
is(recv_tx($parent2), 0, "the input transaction received");
ok(QBitcoin::Transaction->get($child2->hash), "the waiting transaction is in the mempool");

done_testing();
