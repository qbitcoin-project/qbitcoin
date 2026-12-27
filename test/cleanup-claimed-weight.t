#! /usr/bin/env perl
use warnings;
use strict;

# A branch which is being received from a peer is kept in memory though it has less weight than
# ours: the peer is asked for its next blocks and has announced more weight than we have. Both
# are held by the words of the peer: it announces a weight and a block it never sends, and our
# request for this block is repeated after each "pong". Its blocks were never freed then, and
# neither were the blocks of the best branch above them: the old levels are freed in order.
# The branch is kept only while the peer does deliver: for the time a peer has to answer a ping
# after the last block we did not have (or a transaction we requested) came from it.

use FindBin '$Bin';
use lib ("$Bin/../lib", "$Bin/lib");

my $time_shift;
BEGIN {
    # installed before the modules of the node are compiled
    $time_shift = 0;
    *CORE::GLOBAL::time = sub () { CORE::time() + $time_shift };
}

use Test::More;
use Test::MockModule;
use QBitcoin::Test::ORM;
use QBitcoin::Test::BlockSerialize;
use QBitcoin::Test::Send qw(send_block $connection);
use QBitcoin::Const;
use QBitcoin::Config;
use QBitcoin::BlockchainParams;
use QBitcoin::ProtocolState qw(blockchain_synced);
use QBitcoin::Protocol;
use QBitcoin::Block;

#$config->{debug} = 1;
$config->{regtest} = 1;

my @sent; # commands sent to the peer
my $protocol_module = Test::MockModule->new('QBitcoin::Protocol');
$protocol_module->mock('send_message', sub { push @sent, $_[1]; 1 });
my $block_module = Test::MockModule->new('QBitcoin::Block');
$block_module->mock('static_reward', sub { 0 });

my $protocol = $connection->protocol;
use constant ANSWER_TIME => PEER_PING_PERIOD + PEER_RECV_TIMEOUT;

sub block_time { GENESIS_TIME + $_[0] * BLOCK_INTERVAL * FORCE_BLOCKS }
sub our_hash   { sprintf("a%031u", $_[0]) } # 32 bytes, as "ihave" has

# Our branch: empty blocks which are not received from a peer, every block adds 100 to the weight
my $our_height = -1;
sub generate_block {
    QBitcoin::Block->store_blocks(); # as the main loop does: old levels are freed only when stored
    my $height = ++$our_height;
    my $block = QBitcoin::Block->new(
        height       => $height,
        time         => block_time($height),
        hash         => our_hash($height),
        prev_hash    => $height ? our_hash($height - 1) : undef,
        transactions => [],
        weight       => ($height + 1) * 100,
    );
    $block->merkle_root = $block->calculate_merkle_root();
    $block->receive() == 0
        or die "Can't receive our block $height\n";
    QBitcoin::Block->best_block->hash eq $block->hash
        or die "Our block $height is not the best one\n";
}

# The peer announces a block we can not have, with the largest weight
my $announced = 0;
sub announce {
    $protocol->command("ihave");
    $protocol->cmd_ihave(pack("VQ<a32", block_time($our_height), MAX_INT64, sprintf("f%031u", ++$announced)));
}

sub idle_pong { # "pong" for our "ping" with nothing received between them
    $protocol->last_cmd_ping = 1;
    $protocol->cmd_pong(pack("Q", 1));
}

sub in_memory { scalar grep { QBitcoin::Block->block_pool($_) } @_ }

generate_block() foreach 0 .. 10;
blockchain_synced(1);

# The peer delivers a branch which has less weight than ours, then only announces
send_block(1, "b1", our_hash(0), 101);
send_block(2, "b2", "b1", 102);
is(in_memory("b1", "b2"), 2, "blocks of the peer are received");
is(QBitcoin::Block->best_block->hash, our_hash(10), "they have less weight than our branch");
announce();
ok($protocol->syncing, "the announced block is requested");

generate_block() foreach 11 .. 13;
is(in_memory("b1", "b2"), 2, "the branch is kept while the peer delivers it");

# The peer goes on delivering: one more block after a pause
$time_shift += ANSWER_TIME - 20;
generate_block();
is(in_memory("b1", "b2"), 2, "the branch is kept during a pause in the delivery");
send_block(3, "b3", "b2", 103);
$time_shift += ANSWER_TIME - 20;
announce();
idle_pong();
generate_block();
is(in_memory("b1", "b2", "b3"), 3, "the branch is kept after the next block of the peer");

# No more blocks from the peer: it announces, answers our pings and never sends what it announced
$time_shift += 30;
announce();
@sent = ();
idle_pong();
ok($protocol->syncing, "the best block of the peer is requested again after the pong");
ok((grep { $_ eq "sendblock" } @sent), "the request is sent");
cmp_ok($protocol->has_weight, ">", QBitcoin::Block->best_weight, "the peer still claims more weight than we have");
generate_block();
is(in_memory("b1", "b2", "b3"), 0, "the blocks of the peer are freed when it delivers nothing");
is(QBitcoin::Block->min_incore_height, $our_height - INCORE_LEVELS + 1, "the old levels of the best branch are freed");

# The same peer keeps announcing: the best branch does not stay in memory
foreach (1 .. 5) {
    $time_shift += 30;
    announce();
    idle_pong();
    generate_block();
}
is(QBitcoin::Block->min_incore_height, $our_height - INCORE_LEVELS + 1, "the levels are freed as our branch grows");

done_testing();
