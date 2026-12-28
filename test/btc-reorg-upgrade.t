#! /usr/bin/env perl
use warnings;
use strict;

use FindBin '$Bin';
use lib ("$Bin/../lib", "$Bin/lib");

use Test::More;
use QBitcoin::Test::ORM;
use QBitcoin::Test::MakeTx;
use QBitcoin::Const;
use QBitcoin::Config;
use QBitcoin::BlockchainParams;
use QBitcoin::Crypto qw(hash160);
use QBitcoin::Peer;
use QBitcoin::Connection;
use QBitcoin::Coinbase;
use QBitcoin::TXO;
use QBitcoin::Transaction;
use QBitcoin::Mempool;
use QBitcoin::Block;
use QBitcoin::Script::OpCodes qw(:OPCODES);
use Bitcoin::Block;
use Bitcoin::Protocol;
use Bitcoin::Serialized;
use Bitcoin::Transaction;

# An upgrade is proven by a btc block: the block is named by its hash, and the transaction is accepted
# while this block is in the best btc branch. The upgrade may be confirmed since the time of the btc
# block 6 above its own plus 2 hours. A btc reorg takes the block of the upgrade, or the block which
# confirms it, out of the best branch. The node kept the transaction then and counted its time by the
# height alone, by the blocks of the other branch: it built a block with a deposit which is not in the
# btc blockchain, and the nodes which had no such transaction refused the block. The time of the
# confirming block was kept in the upgrade as well, so the weight of a block differed between the nodes.

#$config->{debug} = 1;
$config->{regtest} = 1;

plan skip_all => "No btc upgrade in this blockchain" if !UPGRADE_POW || UPGRADE_FINISHED;

# The script of a btc output which makes it an upgrade has its own name in each blockchain
my $upgrade_script = (__PACKAGE__->can('QBT_LOCK_SCRIPT') // __PACKAGE__->can('QBT_BURN_SCRIPT'))->();

my $now = timeslot(time());
my $btc_time = $now - COINBASE_CONFIRM_TIME - 7200; # all the btc blocks here are old enough to confirm

my $peer = QBitcoin::Peer->get_or_create(type_id => PROTOCOL_BITCOIN, state => STATE_CONNECTED, ip => 'btc-test-node');
my $connection = QBitcoin::Connection->new(peer => $peer, state => STATE_CONNECTED);

# A btc block on top of $prev received by the node. Each one has its own time
sub btc_block {
    my ($prev, $difficulty, @tx) = @_;
    my $block = Bitcoin::Block->new(
        version      => 1,
        prev_hash    => $prev ? $prev->hash : ZERO_HASH,
        transactions => \@tx,
        time         => $btc_time += 60,
        bits         => int((29 << 24) + 0xffff / $difficulty + 0.5),
        nonce        => 0,
        scanned      => 1,
    );
    $block->merkle_root = $block->calculate_merkle_root;
    $block->hash = $block->calculate_hash;
    $connection->protocol->process_btc_block($block)
        or die "btc block is not accepted\n";
    $block->create();
    return $block;
}

# $count btc blocks on top of $prev, returns the last one
sub btc_blocks {
    my ($prev, $count) = @_;
    $prev = btc_block($prev, 100) foreach 1 .. $count;
    return $prev;
}

sub btc_height {
    my ($block) = @_;
    my ($stored) = Bitcoin::Block->find(hash => $block->hash);
    return $stored->height;
}

sub best_btc_height {
    my ($best) = Bitcoin::Block->find(-sortby => 'height DESC', -limit => 1);
    return $best->height;
}

# The upgrade is found by the scan of its btc block
sub scan {
    my ($block) = @_;
    my $data = pack("C", scalar @{$block->transactions}) . join("", map { $_->data } @{$block->transactions});
    Bitcoin::Protocol::process_transactions(undef, $block, Bitcoin::Serialized->new($data));
}

# The recipient of an upgrade is a script which anyone can spend
my %redeem_script;
sub deposit {
    my ($value) = @_;
    my $script = QBitcoin::Script::op_pushdata(pack("v", $value)) . OP_DROP . OP_1;
    my $recipient = hash160($script);
    $redeem_script{$recipient} = $SCRIPT{$recipient} = $script;
    my $tx_data = pack("VC", 1, 1); # version, txin_count
    $tx_data .= "\x00" x 36 . "\x00" . "\x00" x 4; # prev output, script (var_str), sequence
    $tx_data .= pack("C", 2); # txout_count
    $tx_data .= pack("Q<", $value) . pack("C", length($upgrade_script)) . $upgrade_script;
    $tx_data .= pack("Q<", 0) . pack("C", length($recipient) + 2) . OP_RETURN . pack("C", length($recipient)) . $recipient;
    $tx_data .= pack("V", 0); # lock_time
    return Bitcoin::Transaction->deserialize(Bitcoin::Serialized->new($tx_data));
}

# The upgrade transaction of the only btc transaction of the btc block
sub upgrade_tx {
    my ($block) = @_;
    my $btc_tx = $block->transactions->[0];
    my $value = $btc_tx->out->[0]->{value};
    my $scripthash = QBitcoin::Coinbase->get_scripthash($btc_tx, 0);
    my $up = QBitcoin::Coinbase->new({
        btc_block_height => btc_height($block),
        btc_block_hash   => $block->hash,
        btc_tx_num       => 0,
        btc_out_num      => 0,
        btc_tx_hash      => $btc_tx->hash,
        btc_tx_data      => $btc_tx->data,
        merkle_path      => $block->merkle_path(0),
        value_btc        => $value,
        value            => $value,
        upgrade_level    => 0,
        scripthash       => $scripthash,
    });
    my $out = QBitcoin::TXO->new_txo({
        value      => QBitcoin::Transaction::coinbase_value($value),
        scripthash => $scripthash,
        data       => "",
    });
    my $tx = QBitcoin::Transaction->new({
        in            => [],
        out           => [ $out ],
        up            => $up,
        fee           => $value - $out->value,
        tx_type       => TX_TYPE_COINBASE,
        upgrade_level => 0,
    });
    $tx->calculate_hash;
    return $tx;
}

# The transaction as a node gets it from a peer; returns the hash of the accepted one
sub from_peer {
    my ($tx) = @_;
    my $peer_tx = QBitcoin::Transaction->deserialize(Bitcoin::Serialized->new($tx->serialize))
        or return undef;
    $peer_tx->load_txo
        or return undef;
    return $peer_tx->receive == 0 ? $peer_tx->hash : undef;
}

sub in_mempool {
    my ($hash) = @_;
    my $tx = QBitcoin::Transaction->get($hash);
    return $tx && !defined($tx->block_height) ? 1 : 0;
}

# The upgrades of the btc transaction chosen for a block at the time $now, by the height of their btc blocks
sub chosen {
    my ($btc_tx) = @_;
    return join(",", map { $_->up->btc_block_height }
        grep { $_->up && $_->up->btc_tx_hash eq $btc_tx->hash } QBitcoin::Mempool->choose_for_block(0, $now, undef, 1));
}

sub records {
    my ($btc_tx) = @_;
    return join(",", map { $_->{btc_block_height} } QBitcoin::Coinbase->fetch(btc_tx_hash => $btc_tx->hash));
}

my $block0 = btc_block(undef, 100);
my $block1 = btc_block($block0, 100);

# The btc block of a deposit leaves the best branch
my $deposit1 = deposit(100000);
my $orphan = btc_block($block1, 100, $deposit1);
is(btc_height($orphan), 2, "The block of the deposit is the best btc block");
my $upgrade_hash = from_peer(upgrade_tx($orphan));
ok($upgrade_hash, "The upgrade is accepted with its btc block in the best branch");
is(records($deposit1), "2", "The upgrade is stored");
my $spend_hash = from_peer(make_tx(QBitcoin::Transaction->get($upgrade_hash), 0));
ok($spend_hash && in_mempool($spend_hash), "A transaction which spends the coins of the upgrade is accepted");

# the deposit is in a block of the other branch too, one block higher
my $branch = btc_block($block1, 100);
my $moved = btc_block($branch, 100, $deposit1);
is(btc_height($orphan), undef, "The block of the deposit is not in the best btc branch");
is(btc_height($moved), 3, "The other branch is the best one");
is(records($deposit1), "", "The record of the upgrade is deleted");
ok(!in_mempool($upgrade_hash), "The upgrade proven by the block which left the best branch is dropped");
ok(!in_mempool($spend_hash), "The transaction which spends its coins is dropped with it");

my $tip = btc_blocks($moved, COINBASE_CONFIRM_BLOCKS - 1);
is(best_btc_height(), 2 + COINBASE_CONFIRM_BLOCKS, "The btc block 6 above the height of the dropped upgrade");
is(chosen($deposit1), "", "No upgrade by the block of the other branch at this height");

# the deposit of the best branch is upgraded: found by the scan, and proven by a peer
scan($moved);
is(records($deposit1), "3", "The scan of the best branch stores the upgrade at its new place");
$tip = btc_block($tip, 100);
my @new = QBitcoin::Coinbase->get_new($now);
is(join(",", map { $_->btc_block_height } @new), "3", "The upgrade of the best branch is ready for its transaction");
@new = ();
$upgrade_hash = from_peer(upgrade_tx($moved));
ok($upgrade_hash, "The upgrade proven by the block of the best branch is accepted from a peer");
is(chosen($deposit1), "3", "It is chosen for a block");

# A block holds the upgrade when its btc block leaves the best branch, so the transaction is not dropped
my $deposit2 = deposit(200000);
my $orphan2 = btc_block($tip, 100, $deposit2);
my $height2 = btc_height($orphan2);
my $held_hash = from_peer(upgrade_tx($orphan2));
ok($held_hash, "The second upgrade is accepted");
my $held = QBitcoin::Transaction->get($held_hash);
my $holder = QBitcoin::Block->new(hash => "\xb1" x 32, height => 1, time => $now);
$held->add_to_block($holder);
$tip = btc_blocks($tip, 2);
is(btc_height($orphan2), undef, "The block of the second deposit is not in the best btc branch");
ok(in_mempool($held_hash), "The upgrade held by a block is kept");
$tip = btc_blocks($tip, COINBASE_CONFIRM_BLOCKS - 1);
is(best_btc_height(), $height2 + COINBASE_CONFIRM_BLOCKS, "The btc block 6 above the height of the kept upgrade");
is($held->min_tx_time, undef, "The kept upgrade is not confirmed by the blocks of the other branch");
is(chosen($deposit2), "", "It is not chosen for a block");
isnt($held->valid_for_block(QBitcoin::Block->new(height => 1, time => $now)), 0, "A block with it is not valid");
$held->del_from_block($holder);
ok(in_mempool($held_hash), "The upgrade is still in the mempool when the block is gone");
QBitcoin::Transaction->cleanup_mempool();
ok(!in_mempool($held_hash), "The cleanup of the mempool drops it");
undef $held;

# The btc block of the upgrade stays, and the block which confirms it is replaced
my $deposit3 = deposit(300000);
my $block3 = btc_block($tip, 100, $deposit3);
my $height3 = btc_height($block3);
my $confirmed_hash = from_peer(upgrade_tx($block3));
ok($confirmed_hash, "The third upgrade is accepted");
my $confirmed = QBitcoin::Transaction->get($confirmed_hash);
is($confirmed->min_tx_time, undef, "It is not confirmed yet");
my $below = btc_blocks($block3, COINBASE_CONFIRM_BLOCKS - 2);
my $before = btc_block($below, 100);
my $confirm = btc_block($before, 100);
is(btc_height($confirm), $height3 + COINBASE_CONFIRM_BLOCKS, "The btc block 6 above the third upgrade");
is($confirmed->min_tx_time, $confirm->time + COINBASE_CONFIRM_TIME, "The upgrade is confirmed by the time of this block");
my $weight = $confirmed->coinbase_weight($now);
ok($weight > 0, "The upgrade has its weight in a block");

my $confirm2 = btc_block($before, 100);
btc_block($confirm2, 100);
is(btc_height($confirm), undef, "The confirming block is replaced");
is(btc_height($confirm2), $height3 + COINBASE_CONFIRM_BLOCKS, "by a block of the other branch");
ok(in_mempool($confirmed_hash), "The upgrade is kept: its own btc block is in the best branch");
is($confirmed->min_tx_time, $confirm2->time + COINBASE_CONFIRM_TIME, "The upgrade is confirmed by the time of the new block");
# as a node which has got the upgrade after the reorg counts it
my $fresh = upgrade_tx($block3);
is($confirmed->coinbase_weight($now), $fresh->coinbase_weight($now), "The weight of the upgrade is the same as for a new transaction");
isnt($confirmed->coinbase_weight($now), $weight, "It differs from the weight by the time of the replaced block");
undef $fresh;

# a heavier branch which is shorter: the upgrade has no confirming block
my $short = btc_block($below, 400);
is(best_btc_height(), $height3 + COINBASE_CONFIRM_BLOCKS - 1, "The best btc branch ends below the confirming block");
is(btc_height($block3), $height3, "The btc block of the upgrade is in the best branch");
is($confirmed->min_tx_time, undef, "The upgrade is not confirmed");
is(chosen($deposit3), "", "It is not chosen for a block");
my $confirm3 = btc_block($short, 100);
is($confirmed->min_tx_time, $confirm3->time + COINBASE_CONFIRM_TIME, "The upgrade is confirmed again by the next block of the branch");

done_testing();
