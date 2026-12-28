#! /usr/bin/env perl
use warnings;
use strict;

# A block is known by the hash of its header, and the header has the merkle root of the
# transaction hashes, not their list. A peer could send the header of an honest block with
# a list of its own: the block was kept as pending under the hash of the honest one, waited
# for transactions which do not exist, and the block of the honest peers with all its
# descendants was not taken. The same with the true list from a peer which never delivers
# the stake transaction.
# Now the list is checked by the header when the block is received; the only other list
# which passes is made of inner nodes of the merkle tree and is shorter, so the longer list
# takes the place of the shorter one. A peer which announces a block we have as pending from
# another peer is asked for the block, and becomes one more source of its transactions.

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
use QBitcoin::Crypto qw(hash256);
use QBitcoin::ProtocolState qw(blockchain_synced);

#$config->{debug} = 1;
$config->{regtest} = 1;

my @sent; # [ protocol, command, data ]
my $protocol_module = Test::MockModule->new('QBitcoin::Protocol');
$protocol_module->mock('send_message', sub { push @sent, [ @_ ]; 1 });

my $fetches = 0; # database queries for transactions
my $fetch = QBitcoin::Transaction->can('fetch');
my $transaction_module = Test::MockModule->new('QBitcoin::Transaction');
$transaction_module->mock('validate_coinbase', sub { 0 });
$transaction_module->mock('coins_created', sub { $_[0]->{coins_created} //= @{$_[0]->in} ? 0 : sum0(map { $_->value } @{$_[0]->out}) });
$transaction_module->mock('serialize_coinbase', sub { "\x00" });
$transaction_module->mock('deserialize_coinbase', sub { unpack("C", shift->get(1)) });
$transaction_module->mock('fetch', sub { $fetches++; $fetch->(@_) });

my $block_module = Test::MockModule->new('QBitcoin::Block');
$block_module->mock('static_reward', sub { 0 });

my $peer2 = QBitcoin::Peer->new(type_id => PROTOCOL_QBITCOIN, ip => IPV6_V4_PREFIX . pack("C4", 127, 0, 0, 2));
my $connection2 = QBitcoin::Connection->new(state => STATE_CONNECTED, peer => $peer2);

sub H { $_[0] . "0" x (32 - length($_[0])) } # 32 bytes, as "ihave" has

sub block_msg {
    my ($from, $block) = @_;
    $from->protocol->command("block");
    return $from->protocol->cmd_block($block->serialize);
}

# The header of the block with another list of transaction hashes
sub list_msg {
    my ($from, $block, @tx_hashes) = @_;
    my $copy = QBitcoin::Block->new(
        ( map { $_ => $block->$_ } qw(time hash prev_hash weight merkle_root) ),
        tx_hashes => \@tx_hashes,
    );
    return block_msg($from, $copy);
}

sub tx_msg {
    my ($from, $tx) = @_;
    $from->protocol->command("tx");
    return $from->protocol->cmd_tx($tx->serialize . "\x00" x 16);
}

sub ihave_msg {
    my ($from, $block) = @_;
    $from->protocol->command("ihave");
    return $from->protocol->cmd_ihave(pack("VQ<a32", $block->time, $block->weight, $block->hash));
}

sub sent_to {
    my ($to, $command, $data) = @_;
    return scalar grep { $_->[0] == $to->protocol && $_->[1] eq $command && $_->[2] eq $data } @sent;
}

sub pending  { QBitcoin::Block->pending_block($_[0]->hash) }
sub received { QBitcoin::Block->block_pool($_[0]->hash) }

blockchain_synced(1);

my @coin  = map { send_tx(0, undef) } 1 .. 5;
my @funds = map { send_tx(0, undef) } 1 .. 5;
send_block(0, H("a0"), undef, 100, @coin, @funds);

# height, name, name of the previous block, weight, transactions
sub new_block { make_block($_[0], H($_[1]), H($_[2]), @_[3 .. $#_]) }
# A block with a stake transaction which is not known to the node and a known one which pays its reward
sub stake_block {
    my ($num, @block) = @_;
    my $fee_tx = send_tx(1, $funds[$num]);
    my $stake = make_tx($coin[$num], -1);
    return (new_block(@block, $stake, $fee_tx), $stake);
}

# A list made of the merkle root alone has the merkle root of the block
my ($h1, $stake1) = stake_block(0, 1, "h1", "a0", 200);
is(list_msg($connection, $h1, $h1->merkle_root), 0, "a list of one inner node of the merkle tree passes the check");
ok(pending($h1), "the block is pending with it");
my $h2 = new_block(2, "h2", "h1", 300, send_tx(0, undef));
block_msg($connection2, $h2);
ok(pending($h2), "the next block from an honest peer waits for it");
@sent = ();
ihave_msg($connection2, $h1);
ok(sent_to($connection2, "sendblock", $h1->hash), "the peer which announces the pending block is asked for it");
@sent = ();
is(block_msg($connection2, $h1), 0, "the block with its true list is taken");
is(scalar @{pending($h1)->tx_hashes}, 2, "the longer list takes the place of the shorter one");
ok(pending($h2), "the next block still waits");
ok(sent_to($connection2, "sendtx", $stake1->hash), "the stake transaction is requested from the honest peer");
tx_msg($connection2, $stake1);
ok(received($h1), "the block is received");
ok(received($h2), "and the next block after it");
is(QBitcoin::Block->best_block->hash, $h2->hash, "the best branch goes on");

# The true list from a peer which does not deliver the stake transaction
my ($i3, $stake3) = stake_block(1, 3, "i3", "h2", 400);
$connection->protocol->syncing(1);
block_msg($connection, $i3);
ok(pending($i3), "the block waits for its stake transaction from the first peer");
@sent = ();
ihave_msg($connection2, $i3);
ok(sent_to($connection2, "sendblock", $i3->hash), "the peer which announces it is asked for the block");
@sent = ();
block_msg($connection2, $i3);
ok(sent_to($connection2, "sendtx", $stake3->hash), "and for its stake transaction, though the first peer is in the syncing state");
ok(!$connection2->protocol->syncing, "the second source does not stay in the syncing state");
tx_msg($connection2, $stake3);
ok(received($i3), "the block is received by the delivery of the second peer");
$connection->protocol->syncing(0);

# The first peer delivers after the second one was asked
my ($i4, $stake4) = stake_block(2, 4, "i4", "i3", 500);
$connection->protocol->syncing(1);
block_msg($connection, $i4);
block_msg($connection2, $i4);
tx_msg($connection, $stake4);
ok(received($i4), "the block is received by the delivery of the peer it came from");
is(tx_msg($connection2, $stake4), 0, "the delivery of the other peer is for no block");
ok(!$connection2->protocol->syncing, "and that peer is not left in the syncing state");
$connection->protocol->syncing(0);

# A hash repeated at the end of the list gives the same merkle root
my @tx = map { send_tx(0, undef) } 1 .. 3;
my $j5 = new_block(5, "j5", "i4", 600, @tx);
my $j6 = new_block(6, "j6", "j5", 700, send_tx(0, undef));
block_msg($connection2, $j6);
ok(pending($j6), "a block waits for its ancestor");
is(list_msg($connection, $j5, (map { $_->hash } @tx), $tx[2]->hash), -1, "the ancestor with a transaction hash repeated in its list is refused");
ok(pending($j6), "the block which waits for it is not dropped");

my $z5 = QBitcoin::Block->new(
    time        => $j5->time,
    hash        => H("z5"),
    prev_hash   => $j5->prev_hash,
    weight      => 600,
    merkle_root => "\x11" x 32,
    tx_hashes   => [ hash256("no such transaction") ],
);
$fetches = 0;
is(block_msg($connection, $z5), -1, "a block with a list which has not the merkle root of the header is refused");
ok(!pending($z5), "it is not pending");
is($fetches, 0, "nothing is looked up in the database for it");

block_msg($connection2, $j5);
ok(received($j5) && received($j6), "the true ancestor is received with the block which waited for it");

# A shorter list does not replace the list of the block
my ($k7, $stake7) = stake_block(3, 7, "k7", "j6", 800);
block_msg($connection2, $k7);
is(list_msg($connection, $k7, $k7->merkle_root), 0, "a list of inner nodes for a pending block is ignored");
is(scalar @{pending($k7)->tx_hashes}, 2, "the block keeps its list");
tx_msg($connection2, $stake7);
ok(received($k7), "and is received");

done_testing();
