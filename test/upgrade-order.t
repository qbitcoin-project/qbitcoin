#! /usr/bin/env perl
use warnings;
use strict;

use FindBin '$Bin';
use lib ("$Bin/../lib", "$Bin/lib");

use Test::More;
use QBitcoin::Test::ORM;
use QBitcoin::Const;
use QBitcoin::Config;
use QBitcoin::BlockchainParams;
use QBitcoin::Crypto qw(hash160);
use QBitcoin::Coinbase;
use QBitcoin::Transaction;
use QBitcoin::Mempool;
use QBitcoin::Block;
use QBitcoin::Generate;
use QBitcoin::Script::OpCodes qw(:OPCODES);
use Bitcoin::Block;
use Bitcoin::Protocol;
use Bitcoin::Serialized;
use Bitcoin::Transaction;

# The upgrades are confirmed strictly in the order of their btc outputs: a block with an upgrade is
# valid only when the previous upgrade is confirmed below it or stands before it in this block
# (Block::validate_chain). An upgrade may be confirmed since the time of the btc block 6 above its
# own plus 2 hours, and the time of btc blocks is not monotonic. With the upgrade A in the btc block
# 1 and B in the btc block 2, and the btc block 8 marked earlier than the block 7, B is ready before
# A. The node chose B alone for its block then, the block was invalid, and the node died on it.

#$config->{debug} = 1;
$config->{regtest} = 1;

# The slot when B is ready and A is not yet; our own block is built there, so it must not be a
# slot of a forced block, which is built with no transactions too
my $window = timeslot(time()) - 900;
$window -= BLOCK_INTERVAL if ($window - GENESIS_TIME) % (BLOCK_INTERVAL * FORCE_BLOCKS) == 0;
my $ready_b = $window - 300;
my $ready_a = $window + 300;
my $after   = $window + 600;

sub upgrade_tx {
    my ($value, $recipient) = @_;
    my $tx_data = pack("VC", 1, 1); # version, txin_count
    $tx_data .= "\x00" x 36 . "\x00" . "\x00" x 4; # prev output, script (var_str), sequence
    $tx_data .= pack("C", 2); # txout_count
    $tx_data .= pack("Q<", $value) . pack("C", length(QBT_BURN_SCRIPT)) . QBT_BURN_SCRIPT;
    $tx_data .= pack("Q<", 0) . pack("C", length($recipient) + 2) . OP_RETURN . pack("C", length($recipient)) . $recipient;
    $tx_data .= pack("V", 0); # lock_time
    return Bitcoin::Transaction->deserialize(Bitcoin::Serialized->new($tx_data));
}

my $btc_a = upgrade_tx(100000, hash160("a"));
my $btc_b = upgrade_tx(200000, hash160("b"));

my %btc_time = (
    COINBASE_CONFIRM_BLOCKS + 1 => $ready_a - COINBASE_CONFIRM_TIME,
    COINBASE_CONFIRM_BLOCKS + 2 => $ready_b - COINBASE_CONFIRM_TIME, # earlier than the block below it
);
my %btc_tx = ( 1 => $btc_a, 2 => $btc_b );
my $prev_hash = ZERO_HASH;
foreach my $height (1 .. COINBASE_CONFIRM_BLOCKS + 2) {
    my $blk = Bitcoin::Block->new(
        version      => 1,
        height       => $height,
        prev_hash    => $prev_hash,
        transactions => $btc_tx{$height} ? [ $btc_tx{$height} ] : [],
        time         => $btc_time{$height} // $ready_b - COINBASE_CONFIRM_TIME - 3600 + $height * 60,
        bits         => 1234,
        chainwork    => 11112222,
        nonce        => 0,
        scanned      => $btc_tx{$height} ? 0 : 1,
    );
    $blk->merkle_root = $blk->calculate_merkle_root;
    $prev_hash = $blk->hash = $blk->calculate_hash;
    $blk->create;
    if (my $tx = $btc_tx{$height}) {
        # the scan of the btc block finds the upgrade
        Bitcoin::Protocol::process_transactions(undef, $blk, Bitcoin::Serialized->new(pack("C", 1) . $tx->data));
    }
}
is(scalar(() = QBitcoin::Coinbase->fetch()), 2, "Two upgrades are found by the scan of the btc blocks");

# as QBitcoin::Generate does it before the choice of the transactions
QBitcoin::Transaction->new_coinbase($_, 0) foreach QBitcoin::Coinbase->get_new($window);
my ($tx_a, $tx_b) = map { my $hash = $_->hash; grep { $_->up->btc_tx_hash eq $hash } QBitcoin::Transaction->mempool_list() } $btc_a, $btc_b;
ok($tx_a && $tx_b, "Both upgrades have their transactions in the mempool");

sub chosen {
    my ($time, $prev_block) = @_;
    return join(",", map { $_->up->btc_block_height } QBitcoin::Mempool->choose_for_block(0, $time, $prev_block, 1));
}

is(chosen($window), "", "The later upgrade is not chosen while the earlier one is not ready");
is(chosen($after), "1,2", "Both upgrades are chosen in the order of btc when the earlier one is ready");

# A block is built instead of a block of the best branch (a contest of its slot, a sibling of our own
# block), and the earlier upgrade is confirmed in the block being replaced. It is taken with the other
# transactions of that block if it is ready by the time of the new block, and holds the later upgrade if not
{
    my $root = QBitcoin::Block->new(height => 0, time => $ready_b - BLOCK_INTERVAL, upgraded => 0);
    my $top  = QBitcoin::Block->new(height => 1, time => $after, transactions => [ $tx_a ], upgraded => 0);
    $root->next_block = $top;
    $tx_a->confirm($top, 0);
    is(chosen($window, $root), "", "The later upgrade is not chosen without the earlier one, confirmed in the block being replaced");
    is(chosen($after, $root), "1,2", "Both upgrades are chosen when the one of the block being replaced is ready");
    $tx_a->unconfirm($top);
}

# The block of our own
my $block = eval { QBitcoin::Generate->generate($window) };
is($@, "", "The node does not die on its own block while the earlier upgrade is not ready");
ok(!$block, "No block with the later upgrade alone");
ok(!defined(QBitcoin::Block->blockchain_height), "The blockchain is empty");

$block = eval { QBitcoin::Generate->generate($after) };
is($@, "", "The node does not die on its own block with both upgrades");
ok($block, "The block is generated when the earlier upgrade is ready");
is($block && join(",", map { $_->up ? $_->up->btc_block_height : "-" } @{$block->transactions}), "1,2",
    "It has both upgrades in the order of btc");
is(QBitcoin::Block->blockchain_height, 0, "The block is the best one");
is(scalar(grep { $_->{tx_out} } QBitcoin::Coinbase->fetch()) + scalar(grep { defined($_->block_height) } $tx_a, $tx_b), 2,
    "Both upgrades are confirmed");

done_testing();
