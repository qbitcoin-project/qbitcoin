#! /usr/bin/env perl
use warnings;
use strict;

# The origin address of a received block (the node the relaying peer says it got the block
# from) is not proved by anything:
# - it does not change the port of a known peer
# - it gives reputation only to a peer we have reached ourselves
# - an unknown public address becomes a candidate for a dial with no reputation,
#   a non-public one is ignored
# - nothing is learned from it in pinned-only mode
# The peer which delivered the block gets its reputation as before.

use FindBin '$Bin';
use lib ("$Bin/../lib", "$Bin/lib");

use Test::More;
use Test::MockModule;
use QBitcoin::Test::ORM;
use QBitcoin::Test::BlockSerialize;
use QBitcoin::Const;
use QBitcoin::Config;
use QBitcoin::BlockchainParams;
use QBitcoin::Peer;
use QBitcoin::Connection;
use QBitcoin::Block;

$config->{regtest} = 1;

my $block_module = Test::MockModule->new('QBitcoin::Block');
$block_module->mock('static_reward', sub { 0 });

sub ip4 { IPV6_V4_PREFIX . pack("C4", @_) }
sub find_peer { my ($ip) = @_; return (grep { $_->ip eq $ip } QBitcoin::Peer->get_all(PROTOCOL_QBITCOIN))[0] }

# The peer which delivers the blocks
my $relay = QBitcoin::Peer->get_or_create(ip => ip4(198, 18, 0, 1), type_id => PROTOCOL_QBITCOIN, port => 7001);
my $protocol = QBitcoin::Connection->new(peer => $relay, state => STATE_CONNECTED, direction => DIR_IN)->protocol;

# Empty blocks, each in a slot of a forced block
my $height = -1;
sub receive_block {
    my ($rcvd) = @_;
    QBitcoin::Block->store_blocks();
    $height++;
    my $block = QBitcoin::Block->new(
        height        => $height,
        time          => GENESIS_TIME + $height * BLOCK_INTERVAL * FORCE_BLOCKS,
        hash          => sprintf("a%031u", $height),
        prev_hash     => $height ? sprintf("a%031u", $height - 1) : undef,
        transactions  => [],
        weight        => ($height + 1) * 100,
        received_from => $protocol,
        rcvd          => $rcvd,
    );
    $block->merkle_root = $block->calculate_merkle_root();
    $block->receive() == 0
        or BAIL_OUT("Can't receive block $height");
    QBitcoin::Block->best_block->hash eq $block->hash
        or BAIL_OUT("Block $height is not the best one");
}

receive_block("\x00" x 16);
my $relay_reputation = $relay->reputation;
ok($relay_reputation > 0, "the peer which delivered a block gets reputation");

# A known peer on a non-default port, reached by us
my $known = QBitcoin::Peer->get_or_create(ip => ip4(198, 18, 0, 2), type_id => PROTOCOL_QBITCOIN, port => 7002, pinned => 1);
$known->connect_success();
my $known_reputation = $known->reputation;
receive_block($known->ip);
is($known->port, 7002, "origin of a block does not change the port of a known peer");
ok($known->reputation > $known_reputation, "origin we have reached gets reputation");
ok($relay->reputation > $relay_reputation, "the peer which delivered the block gets reputation too");

# An unknown address
my $unknown_ip = ip4(198, 18, 0, 3);
receive_block($unknown_ip);
my $unknown = find_peer($unknown_ip);
ok($unknown && !$unknown->in_db, "unknown origin of a block is a candidate in memory");
is($unknown->reputation, 0, "unknown origin gets no reputation");
receive_block($unknown_ip);
is($unknown->reputation, 0, "origin we have not reached gets no reputation");

# A non-public address
my $private_ip = ip4(10, 0, 0, 5);
receive_block($private_ip);
ok(!find_peer($private_ip), "non-public origin of a block is not learned");

# Pinned-only mode: no addresses of other nodes are kept
$config->{pinned_only} = 1;
my $hidden_mode_ip = ip4(198, 18, 0, 4);
receive_block($hidden_mode_ip);
ok(!find_peer($hidden_mode_ip), "origin of a block is not learned in pinned-only mode");
receive_block($known->ip);
is($known->port, 7002, "origin of a block does not change the port of a pinned peer in pinned-only mode");
delete $config->{pinned_only};

done_testing();
