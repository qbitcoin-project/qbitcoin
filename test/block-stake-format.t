#! /usr/bin/env perl
use warnings;
use strict;

# The format of a block sent to a peer with FEATURE_BLOCK_STAKE, with the real serialization
# of the block: the block as before, then the size of its stake transaction as a varint and
# the transaction itself; the size is 0 for a block without a stake transaction.
# A peer without the feature gets the block alone.

use FindBin '$Bin';
use lib ("$Bin/../lib", "$Bin/lib");

use QBitcoin::BlockchainParams;
BEGIN {
    # the transactions of the test have no upgrade data, before the modules which use it are compiled
    no warnings "redefine";
    *QBitcoin::BlockchainParams::UPGRADE_POW = sub () { 0 };
}

use Test::More;
use QBitcoin::Test::ORM;
use QBitcoin::Test::MakeTx;
use QBitcoin::Const;
use QBitcoin::Config;
use QBitcoin::Protocol;
use QBitcoin::Connection;
use QBitcoin::Peer;
use QBitcoin::Block;
use QBitcoin::Transaction;
use Bitcoin::Serialized;

$config->{regtest} = 1;

sub new_protocol {
    my ($ip, $features) = @_;
    my $peer = QBitcoin::Peer->new(type_id => PROTOCOL_QBITCOIN, ip => IPV6_V4_PREFIX . pack("C4", 127, 0, 0, $ip));
    my $protocol = QBitcoin::Connection->new(state => STATE_CONNECTED, peer => $peer)->protocol;
    $protocol->protocol_features = $features;
    return $protocol;
}

my $with_stake = new_protocol(1, QBitcoin::Protocol::FEATURE_BLOCK_STAKE());
my $old_peer = new_protocol(2, 0);
ok(QBitcoin::Protocol::PROTOCOL_FEATURES() & QBitcoin::Protocol::FEATURE_BLOCK_STAKE(), "the node announces the feature");
ok($with_stake->block_stake && !$old_peer->block_stake, "the feature of a peer is known by its features");

sub new_block {
    my ($height, $prev_hash, @tx) = @_;
    my $block = QBitcoin::Block->new(
        time         => timeslot(time()) - (10 - $height) * BLOCK_INTERVAL,
        prev_hash    => $prev_hash,
        transactions => \@tx,
        weight       => $height * 100,
    );
    $block->merkle_root = $block->calculate_merkle_root();
    $block->hash = $block->calculate_hash();
    return $block;
}

my $coin = make_tx(undef, 0);
my $stake = make_tx($coin, -1);
my $tx = make_tx(make_tx(undef, 0), 1);
my $block = new_block(1, "\xaa" x 32, $stake, $tx);
my $next_block = new_block(2, $block->hash, $tx);

my $stake_data = $stake->serialize;
is($with_stake->block_data($block), $block->serialize . varint(length($stake_data)) . $stake_data,
    "the stake transaction goes after the block, with its size");
is($with_stake->block_data($next_block), $next_block->serialize . "\x00", "the size is 0 for a block without a stake transaction");
is($old_peer->block_data($block), $block->serialize, "a peer without the feature gets the block alone");

# The two blocks one after another, as in a "blocks" message
my $data = Bitcoin::Serialized->new($with_stake->block_data($block) . $with_stake->block_data($next_block));
my $received = $with_stake->deserialize_block($data);
is($received && $received->hash, $block->hash, "the block is read");
is_deeply($received->tx_hashes, [ $stake->hash, $tx->hash ], "...with its list of transactions");
my $received_stake = $received->attached_stake;
ok($received_stake && $received_stake->is_stake, "...and with its stake transaction");
is($received_stake->hash, $stake->hash, "the hash of the transaction is the same");
is($received_stake->size, length($stake_data), "its size is the same");
is($with_stake->check_block_header($received), 0, "the header of the block fits its list");
$received = $with_stake->deserialize_block($data);
is($received && $received->hash, $next_block->hash, "the next block is read after it");
ok(!$received->attached_stake, "it has no stake transaction");
is($data->length, 0, "nothing is left");

# From a peer without the feature the block is read alone
$data = Bitcoin::Serialized->new($block->serialize);
$received = $old_peer->deserialize_block($data);
ok($received && !$received->attached_stake && !$data->length, "a block of a peer without the feature is read as before");
ok(!$with_stake->deserialize_block(Bitcoin::Serialized->new($block->serialize)), "a block without the size is not one of a peer with the feature");

# Incorrect data
my $block_data = $block->serialize;
ok(!$with_stake->deserialize_block(Bitcoin::Serialized->new($block_data . varint(length($stake_data) + 1) . $stake_data)),
    "the size is more than the data left");
ok(!$with_stake->deserialize_block(Bitcoin::Serialized->new($block_data . varint(length($stake_data) + 1) . $stake_data . "\x00")),
    "the size is not the size of the transaction");
ok(!$with_stake->deserialize_block(Bitcoin::Serialized->new($block_data . varint(length($stake_data) - 1) . $stake_data)),
    "the size is less than the size of the transaction");
my $tx_data = $tx->serialize;
ok(!$with_stake->deserialize_block(Bitcoin::Serialized->new($block_data . varint(length($tx_data)) . $tx_data)),
    "the transaction is not a stake");
my $other_stake_data = make_tx(make_tx(undef, 0), -1)->serialize;
ok(!$with_stake->deserialize_block(Bitcoin::Serialized->new($block_data . varint(length($other_stake_data)) . $other_stake_data)),
    "the transaction is not the first one of the block");
ok(!$with_stake->deserialize_block(Bitcoin::Serialized->new($next_block->serialize . varint(length($stake_data)) . $stake_data)),
    "the first transaction of the block is not a stake");

done_testing();
