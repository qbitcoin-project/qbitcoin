#! /usr/bin/env perl
use warnings;
use strict;

# A transaction completes the pending blocks which wait for it. If such a block was incorrect,
# the error went to the peer which delivered the transaction: its connection was closed, the
# transaction was not announced, and the other blocks which waited for it were left. So a peer
# could send an incorrect block which names a transaction of the mempool and have every honest
# neighbour which relays that transaction disconnected.
# The sender of the block is the one punished for it; the transaction and its sender are not.
# A peer which delivers the last transaction of its own incorrect block still gets the error,
# as for an incorrect block sent with all its transactions known.

use FindBin '$Bin';
use lib ("$Bin/../lib", "$Bin/lib");

use Test::More;
use Test::MockModule;
use List::Util qw(sum0);
use QBitcoin::Test::ORM;
use QBitcoin::Test::BlockSerialize;
use QBitcoin::Test::MakeTx;
use QBitcoin::Test::Send qw(make_block send_block send_tx $connection);
use QBitcoin::Const;
use QBitcoin::Config;
use QBitcoin::BlockchainParams;
use QBitcoin::Protocol;
use QBitcoin::Connection;
use QBitcoin::Peer;
use QBitcoin::Block;
use QBitcoin::Transaction;
use QBitcoin::ProtocolState qw(blockchain_synced mempool_synced);

#$config->{debug} = 1;
$config->{regtest} = 1;

my @sent; # [ protocol, command, data ]
my $protocol_module = Test::MockModule->new('QBitcoin::Protocol');
$protocol_module->mock('send_message', sub { push @sent, [ @_ ]; 1 });

my $transaction_module = Test::MockModule->new('QBitcoin::Transaction');
$transaction_module->mock('validate_coinbase', sub { 0 });
$transaction_module->mock('coins_created', sub { $_[0]->{coins_created} //= @{$_[0]->in} ? 0 : sum0(map { $_->value } @{$_[0]->out}) });
$transaction_module->mock('serialize_coinbase', sub { "\x00" });
$transaction_module->mock('deserialize_coinbase', sub { unpack("C", shift->get(1)) });

my $block_module = Test::MockModule->new('QBitcoin::Block');
$block_module->mock('static_reward', sub { 0 });

sub new_peer {
    my $peer = QBitcoin::Peer->new(type_id => PROTOCOL_QBITCOIN, ip => IPV6_V4_PREFIX . pack("C4", 127, 0, 0, $_[0]));
    my $connection = QBitcoin::Connection->new(state => STATE_CONNECTED, peer => $peer);
    $connection->protocol->greeted(1);
    return $connection;
}
my $honest   = new_peer(2);
my $listener = new_peer(3);

sub block_msg {
    my ($from, @block) = @_;
    my $block = make_block(@block);
    block_hash($block->hash);
    $from->protocol->command("block");
    return $from->protocol->cmd_block($block->serialize);
}

sub tx_msg {
    my ($from, $tx) = @_;
    $from->protocol->command("tx");
    return $from->protocol->cmd_tx($tx->serialize . "\x00" x 16);
}

blockchain_synced(1);
mempool_synced(1);

# height, hash, prev_hash, weight, $tx
my $coin  = send_tx(0, undef);
my $funds = send_tx(0, undef);
send_block(0, "a0", undef, 100, $coin, $funds);
my $stake  = make_tx($coin, -1);
my $fee_tx = make_tx($funds, 1); # a transaction the node does not have yet

# Incorrect: a transaction with a fee and no stake transaction to take the reward
block_msg($connection, 1, "b1", "a0", 300, $fee_tx);
ok(QBitcoin::Block->pending_block("b1"), "a block of the first peer waits for a transaction");
# The same transaction in a correct block of an honest peer
block_msg($honest, 1, "g1", "a0", 200, $stake, $fee_tx);
tx_msg($honest, $stake);
ok(QBitcoin::Block->pending_block("g1"), "a block of the second peer waits for the same transaction");

my $reputation = $connection->peer->reputation;
my $honest_reputation = $honest->peer->reputation;
@sent = ();
is(tx_msg($honest, $fee_tx), 0, "the peer which delivers the transaction is not answered with an error");
ok(!QBitcoin::Block->block_pool("b1") && !QBitcoin::Block->pending_block("b1"), "the incorrect block is dropped");
ok(QBitcoin::Block->block_pool("g1"), "the correct block which waited for the transaction is received");
ok(QBitcoin::Transaction->get($fee_tx->hash), "the transaction is taken");
ok(scalar(grep { $_->[0] == $listener->protocol && $_->[1] eq "ihavetx" && $_->[2] eq $fee_tx->hash } @sent),
    "and is announced to the other peers");
cmp_ok($connection->peer->reputation, '<', $reputation, "the sender of the incorrect block loses reputation");
cmp_ok($honest->peer->reputation, '>=', $honest_reputation, "the peer which delivered the transaction does not");

# The block and its last transaction are from the same peer
my $funds2 = make_tx($fee_tx, 0);
tx_msg($honest, $funds2);
my $fee_tx2 = make_tx($funds2, 1);
block_msg($connection, 2, "b2", "g1", 400, $fee_tx2);
ok(QBitcoin::Block->pending_block("b2"), "one more incorrect block waits for a transaction");
@sent = ();
is(tx_msg($connection, $fee_tx2), -1, "its sender gets the error when it delivers the transaction itself");
ok(!QBitcoin::Block->block_pool("b2") && !QBitcoin::Block->pending_block("b2"), "the block is dropped");
ok(scalar(grep { $_->[0] == $listener->protocol && $_->[1] eq "ihavetx" && $_->[2] eq $fee_tx2->hash } @sent),
    "the transaction is correct and is announced");

done_testing();
