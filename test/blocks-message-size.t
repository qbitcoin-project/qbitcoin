#! /usr/bin/env perl
use warnings;
use strict;

# The answer to "getblks" is one "blocks" message with up to BLOCKS_IN_BATCH blocks. A message
# longer than the read buffer of the peer is refused there (too_long_packet), and the blocks
# may be large: a block goes with its stake transaction to a peer with FEATURE_BLOCK_STAKE.
# So the batch is cut by its size as well: it has as many blocks as the message has room for,
# and the next request of the peer continues from the last one of them.

use FindBin '$Bin';
use lib ("$Bin/../lib", "$Bin/lib");

use QBitcoin::Const;
use constant BUFFER_SIZE => 2048;
BEGIN {
    # before the modules which use the limit are compiled
    no warnings 'redefine';
    *QBitcoin::Const::READ_BUFFER_SIZE = sub () { BUFFER_SIZE };
}

use Test::More;
use Test::MockModule;
use Cpanel::JSON::XS;
use QBitcoin::Test::ORM;
use QBitcoin::Test::BlockSerialize;
use QBitcoin::Config;
use QBitcoin::BlockchainParams;
use QBitcoin::Peer;
use QBitcoin::Connection;
use QBitcoin::Block;
use Bitcoin::Serialized;

$config->{regtest} = 1;

my @sent; # the "blocks" messages
my $protocol_module = Test::MockModule->new('QBitcoin::Protocol');
$protocol_module->mock('send_message', sub { push @sent, $_[2] if $_[1] eq "blocks"; 1 });

my $block_module = Test::MockModule->new('QBitcoin::Block');
$block_module->mock('static_reward', sub { 0 });

my $peer = QBitcoin::Peer->new(type_id => PROTOCOL_QBITCOIN, ip => '127.0.0.1');
my $connection = QBitcoin::Connection->new(peer => $peer, state => STATE_CONNECTED);
my $protocol = $connection->protocol;
$protocol->greeted = 1;

sub block_hash_by_height { sprintf("a%031u", $_[0]) } # 32 bytes, as locators are

my $top = 40;
my $prev;
foreach my $height (0 .. $top) {
    QBitcoin::Block->store_blocks(); # as the main loop does: old levels are freed only when stored
    my $block = QBitcoin::Block->new(
        height       => $height,
        time         => GENESIS_TIME + $height * BLOCK_INTERVAL * FORCE_BLOCKS,
        hash         => block_hash_by_height($height),
        prev_hash    => $prev ? $prev->hash : undef,
        transactions => [],
        weight       => ($height + 1) * 100,
    );
    $block->merkle_root = $block->calculate_merkle_root();
    $block->receive() == 0
        or die "Can't receive block $height\n";
    $prev = $block;
}
QBitcoin::Block->cleanup_old_blocks();
my $min_incore = QBitcoin::Block->min_incore_height;
ok($min_incore > 1 && $min_incore < $top, "the blocks are both stored and in memory");

# The serialized blocks of a "blocks" message
sub message_blocks {
    my ($message) = @_;
    my $data = Bitcoin::Serialized->new($message);
    my $count = unpack("C", $data->get(1));
    my @blocks;
    while ($data->length) {
        my $start = $data->index;
        $data->get_string;
        push @blocks, substr($message, $start, $data->index - $start);
    }
    @blocks == $count
        or die "The message has " . scalar(@blocks) . " blocks, $count declared\n";
    return @blocks;
}

my $room = BUFFER_SIZE - 24;
my (@heights, @batches);
my $last = 0;
while ($last < $top) {
    @sent = ();
    $protocol->command("getblks");
    $protocol->cmd_getblks(pack("Vv", 0, 1) . block_hash_by_height($last));
    @sent == 1
        or last;
    my @blocks = message_blocks($sent[0]);
    push @batches, { size => length($sent[0]), first_block_size => length($blocks[0]), from => $last + 1 };
    push @heights, map { $_->{hash} } map { decode_json(Bitcoin::Serialized->new($_)->get_string) } @blocks;
    $last += @blocks;
}

is_deeply(\@heights, [ map { block_hash_by_height($_) } 1 .. $top ], "all the blocks are sent in their order, each one once");
cmp_ok(scalar(@batches), '>', 2, "...by several batches");
is(scalar(grep { $_->{size} > $room } @batches), 0, "each message fits the read buffer of the peer");
is(scalar(grep { $batches[$_]->{size} + $batches[$_ + 1]->{first_block_size} <= $room } 0 .. $#batches - 1), 0,
    "and has no room for the next block");
ok(scalar(grep { $_->{from} < $min_incore && $_->{from} + 1 < $min_incore } @batches) > 1,
    "the stored blocks take more than one batch");

done_testing();
