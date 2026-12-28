#! /usr/bin/env perl
use warnings;
use strict;

# A pending block is not verified and costs its sender a message. The pool of pending blocks
# had one limit for all the peers, 256 blocks, and the oldest block was dropped for a new one:
# a peer which sent more than that had the blocks of the other peers dropped, and each block
# could list 65535 transaction hashes, with a database query for each of them.
# Now each peer has its own room in the pool, limited by the number of the blocks and by the
# number of the transaction hashes in their lists, and gives place only to its own blocks;
# the blocks left after their sender is gone are held in common within the same limits;
# and the transactions of a block are looked up by one query for many hashes.

use FindBin '$Bin';
use lib ("$Bin/../lib", "$Bin/lib");

use QBitcoin::Const;
use constant TX_LIMIT => 2000;
BEGIN {
    # before the modules which use the limit are compiled
    no warnings 'redefine';
    *QBitcoin::Const::MAX_PENDING_BLOCK_TX = sub () { TX_LIMIT };
}

use Test::More;
use Test::MockModule;
use POSIX qw(ceil);
use QBitcoin::Test::ORM;
use QBitcoin::Test::BlockSerialize;
use QBitcoin::Test::Send qw(send_block send_tx);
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

my $protocol_module = Test::MockModule->new('QBitcoin::Protocol');
$protocol_module->mock('send_message', sub { 1 });

my $fetches = 0; # database queries for transactions
my $fetch = QBitcoin::Transaction->can('fetch');
my $transaction_module = Test::MockModule->new('QBitcoin::Transaction');
$transaction_module->mock('validate_coinbase', sub { 0 });
$transaction_module->mock('serialize_coinbase', sub { "\x00" });
$transaction_module->mock('deserialize_coinbase', sub { unpack("C", shift->get(1)) });
$transaction_module->mock('fetch', sub { $fetches++; $fetch->(@_) });

my $block_module = Test::MockModule->new('QBitcoin::Block');
$block_module->mock('static_reward', sub { 0 });

my $peers = 1; # 127.0.0.1 is the peer of QBitcoin::Test::Send
sub new_peer {
    my $peer = QBitcoin::Peer->new(type_id => PROTOCOL_QBITCOIN, ip => IPV6_V4_PREFIX . pack("C4", 127, 0, 0, ++$peers));
    return QBitcoin::Connection->new(state => STATE_CONNECTED, peer => $peer);
}

# A block nobody can verify: its ancestor and its transactions are not known.
# Returns the hash of the block
my $blocks = 0;
sub junk_block {
    my ($from, $prev_hash, $tx_count) = @_;
    my $num = ++$blocks;
    my $block = QBitcoin::Block->new(
        time      => GENESIS_TIME + BLOCK_INTERVAL * FORCE_BLOCKS,
        hash      => hash256("block $num"),
        prev_hash => $prev_hash // hash256("ancestor of $num"),
        weight    => 1000 + $num,
        tx_hashes => [ map { hash256("tx $num $_") } 1 .. $tx_count // 1 ],
    );
    $block->merkle_root = $block->calculate_merkle_root;
    $from->protocol->command("block");
    $from->protocol->cmd_block($block->serialize) == 0
        or die "block $num is refused\n";
    return $block->hash;
}

sub pending { scalar grep { QBitcoin::Block->pending_block($_) } @_ }

blockchain_synced(1);
my $genesis = send_block(0, "a0", undef, 100, send_tx(0, undef));

# The blocks of one peer do not push out the block of another one
my $honest = new_peer();
my $honest_block = junk_block($honest);
my $flood = new_peer();
my @flood = map { junk_block($flood) } 1 .. MAX_PENDING_BLOCKS + 5;
ok(pending($honest_block), "the pending block of a peer is kept when another peer sends more blocks than the pool has room for");
is(pending(@flood), MAX_PENDING_BLOCKS, "that peer has its own limit of pending blocks");
is(pending(@flood[0 .. 4]), 0, "and its oldest blocks give place to its new ones");

# The lists of transaction hashes are limited as well
my $lists = new_peer();
my $per_block = int(TX_LIMIT * 2 / 5);
my @lists = map { junk_block($lists, undef, $per_block) } 1 .. 3;
is(pending(@lists), 2, "the pending blocks of a peer are limited by the number of the transaction hashes in them");
ok(!pending($lists[0]), "the oldest block of the peer gives place");
ok(pending($honest_block), "the block of the other peer is still kept");

# One query for many hashes
my $tx_count = 2 * SQL_IN_LIMIT + 1;
my $large = new_peer();
$fetches = 0;
my $large_block = junk_block($large, $genesis->hash, $tx_count);
ok(pending($large_block), "a block with $tx_count unknown transactions on a known block is pending");
is($fetches, ceil($tx_count / SQL_IN_LIMIT), "its transactions are looked up by one database query for " . SQL_IN_LIMIT);

# What is left after its sender is gone is held in common
my $driver = new_peer();
my $branch = junk_block($driver);
my @left;
foreach (1 .. 3) {
    my $gone = new_peer();
    push @left, map { junk_block($gone, $branch) } 1 .. 100;
    $gone->protocol->drop_pending(); # as on disconnect
}
ok(pending($branch), "a pending block of a peer which is connected");
is(pending(@left), MAX_PENDING_BLOCKS, "the blocks which wait for it and are left after their senders are gone have one limit for all");
is(pending(@left[0 .. 299 - MAX_PENDING_BLOCKS]), 0, "the oldest of them give place");
my $next = new_peer();
my @next = map { junk_block($next, $branch) } 1 .. 100;
is(pending(@next), 100, "a new peer has its own room");
ok(pending($honest_block), "the block of the first peer is kept all the time");

done_testing();
