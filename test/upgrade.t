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
use QBitcoin::Address qw(script_by_pubkey);
use QBitcoin::Coinbase;
use QBitcoin::RedeemScript;
use QBitcoin::TXO;
use QBitcoin::Transaction;
use QBitcoin::Mempool;
use QBitcoin::Block;
use QBitcoin::Script::OpCodes qw(:OPCODES);
use Bitcoin::Block;
use Bitcoin::Protocol;
use Bitcoin::Serialized;
use Bitcoin::Transaction;

#$config->{debug} = 1;
$config->{regtest} = 1;

my $value = 100000; # random value
my $open_script = hash160("\x10\x11"); # random string

my $btc_tx_data = pack("VC", 1, 1); # version, txin_count
$btc_tx_data .= "\x00" x 36 . "\x00" . "\x00" x 4; # prev output, script (var_str), sequence
$btc_tx_data .= pack("C", 2); # txout_count
my $upgrade_script = QBT_BURN_SCRIPT;
$btc_tx_data .= pack("Q<", $value) . pack("C", length($upgrade_script)) . $upgrade_script;
$btc_tx_data .= pack("Q<", 0) . pack("C", length($open_script)+2) . OP_RETURN . pack("C", length($open_script)) . $open_script;
$btc_tx_data .= pack("V", 0); # lock_time

my $data_obj = Bitcoin::Serialized->new($btc_tx_data);
my $btc_tx = Bitcoin::Transaction->deserialize($data_obj);
my $prev_hash = ZERO_HASH;
my $time = time();
my @btc_block;
for (my $height = 1; $height <= COINBASE_CONFIRM_BLOCKS + 1; $height++) {
    my $blk = Bitcoin::Block->new(
        version      => 1,
        height       => $height,
        prev_hash    => $prev_hash,
        transactions => $height == 1 ? [ $btc_tx ] : [],
        time         => $time - COINBASE_CONFIRM_TIME - (COINBASE_CONFIRM_BLOCKS+2)*60 + $height*60,
        bits         => 1234,
        chainwork    => 11112222,
        nonce        => 0,
        scanned      => 1,
    );
    $blk->merkle_root = $blk->calculate_merkle_root;
    $prev_hash = $blk->hash = $blk->calculate_hash;
    $blk->create;
    $btc_block[$height] = $blk;
}

my $btc_tx_num = 0;
my $btc_out_num = 0;
my $up = QBitcoin::Coinbase->new({
    btc_block_height => $btc_block[1]->height,
    btc_tx_num       => $btc_tx_num,
    btc_out_num      => $btc_out_num,
    btc_tx_hash      => $btc_tx->hash,
    btc_tx_data      => $btc_tx->data,
    merkle_path      => $btc_block[1]->merkle_path($btc_tx_num),
    value_btc        => $value,
    value            => $value,
    upgrade_level    => 0,
    scripthash       => QBitcoin::Coinbase->get_scripthash($btc_tx, $btc_out_num),
});

my $out = QBitcoin::TXO->new_txo({
    value      => int($value * (1 - UPGRADE_FEE)),
    scripthash => $open_script,
    data       => "",
});

sub tx {
    my ($tx_up, $tx_out) = @_ ? @_ : ($up, $out);
    my $tx = QBitcoin::Transaction->new({
        in            => [],
        out           => [ $tx_out ],
        up            => $tx_up,
        fee           => 0,
        tx_type       => TX_TYPE_COINBASE,
        upgrade_level => 0,
    });
    $tx->calculate_hash;
    return $tx;
}

my $tx = tx();
$out->tx_out = $tx->hash;
$out->num = 0;

if (!$up->scripthash) {
    fail("No scripthash");
    done_testing();
    exit;
}

{
    local $out->{value} = $value + 1;
    isnt($tx->validate(), 0, "Too large value");
    $out->{value} = $value - 1;
    isnt($tx->validate(), 0, "Too small value");
}
{
    local $out->{scripthash} = hash160("\x10\x11\x12");
    isnt($tx->validate(), 0, "Incorrect scripthash");
}
{
    my $extra_out = QBitcoin::TXO->new_txo({ value => 10, scripthash => hash160("\x01\x02"), num => 1, data => "" });
    local $tx->{out} = [ $out, $extra_out ];
    local $tx->{hash};
    $tx->calculate_hash;
    local $out->{tx_out} = $extra_out->tx_out;
    isnt($tx->validate(), 0, "Extra output");
}
{
    my $extra_in = QBitcoin::TXO->new_txo({ value => 10, redeem_script => "\x01\x02", scripthash => hash160("\x01\x02"), tx_out => "\xaa" x 32, num => 1, data => "" });
    local $tx->{in} = [ { txo => $extra_in, siglist => [] } ];
    isnt($tx->validate(), 0, "Extra input");
}
{
    local $up->{merkle_path} = $up->{merkle_path};
    substr($up->{merkle_path}, 0, 4, "\x98\x76\x54\x32");
    isnt($tx->validate(), 0, "Extra input");
}
{
    local $up->{btc_block_height} = COINBASE_CONFIRM_BLOCKS + 8;
    delete local $up->{btc_block_hash};
    isnt($tx->validate(), 0, "Incorrect btc block");
}
{
    # The block is identified by its hash, the height stated with it must be the height of this block
    local $up->{btc_block_hash} = $btc_block[1]->hash;
    local $up->{btc_block_height} = 2;
    isnt($tx->validate(), 0, "Height of another btc block");
}
{
    # The only transaction of the block has the only position
    local $up->{btc_tx_num} = 2;
    isnt($tx->validate(), 0, "Position outside of the merkle path");
}

is($tx->validate(), 0, "Correct coinbase");

# valid_for_block() saves min_tx_time in the transaction object, so rebuild it
$tx = tx();
my $block = QBitcoin::Block->new( time => $btc_block[COINBASE_CONFIRM_BLOCKS + 1]->time + COINBASE_CONFIRM_TIME - 15, height => 1 );
isnt($tx->valid_for_block($block), 0, "Early block");
$tx = tx();
$block->time = $btc_block[COINBASE_CONFIRM_BLOCKS + 1]->time + COINBASE_CONFIRM_TIME + 15;
is($tx->valid_for_block($block), 0, "Valid for block");

$tx = tx();
$btc_block[COINBASE_CONFIRM_BLOCKS + 1]->delete;
delete $up->{btc_confirm_time};
isnt($tx->valid_for_block($block), 0, "Not enough confirmations");

# The same btc output with another position in its block, or with another height of the block, is not
# another upgrade: such a transaction from a peer is invalid. It must not reach the storage, where the
# record of our own btc scan is kept under the key of the btc output
QBitcoin::Coinbase->create(
    btc_block_height => $btc_block[1]->height,
    btc_block_hash   => $btc_block[1]->hash,
    btc_tx_num       => $btc_tx_num,
    btc_out_num      => $btc_out_num,
    btc_tx_hash      => $btc_tx->hash,
    btc_tx_data      => $btc_tx->data,
    merkle_path      => $btc_block[1]->merkle_path($btc_tx_num),
    value_btc        => $value,
    scripthash       => $up->scripthash,
);

sub from_peer {
    my $peer_tx = QBitcoin::Transaction->deserialize(Bitcoin::Serialized->new(tx(@_)->serialize))
        or return -1; # the connection with the peer is aborted for such data
    $peer_tx->load_txo;
    return $peer_tx->receive;
}

$up->{btc_block_hash} = $btc_block[1]->hash;
{
    local $up->{btc_tx_num} = 2;
    is(from_peer(), -1, "Another position of the stored upgrade from a peer");
}
{
    local $up->{btc_block_height} = 2;
    is(from_peer(), -1, "Another block height of the stored upgrade from a peer");
}
is(from_peer(), 0, "Stored upgrade from a peer");
my @stored = QBitcoin::Coinbase->fetch(btc_tx_hash => $btc_tx->hash);
is(scalar(@stored), 1, "One record of the upgrade");
is($stored[0]->{btc_block_height} . ":" . $stored[0]->{btc_tx_num}, $btc_block[1]->height . ":" . $btc_tx_num, "Position of the record is not changed");

# A btc output has the only number as well. The number comes from a peer as a 64-bit varint, and perl
# takes an array index from 2^63 on for a negative one, counted from the end: 2^64-1 would be the last
# output once more, under another key of the storage, and the same btc output would be upgraded twice.
# With such a number the next output (OP_RETURN with the recipient) is not looked at, the recipient is
# taken from the first input, so the btc transaction here is spent from P2PKH
my $btc_pubkey = "\x02" . "\x11" x 32;
my $btc_in_script = pack("C", 71) . "\x30" x 71 . pack("C", length($btc_pubkey)) . $btc_pubkey; # signature, pubkey
my @p2pkh_value = (150000, 250000);
my $p2pkh_tx_data = pack("VC", 1, 1); # version, txin_count
$p2pkh_tx_data .= "\x00" x 36 . pack("C", length($btc_in_script)) . $btc_in_script . "\x00" x 4; # prev output, script (var_str), sequence
$p2pkh_tx_data .= pack("C", scalar @p2pkh_value); # txout_count
$p2pkh_tx_data .= pack("Q<", $_) . pack("C", length($upgrade_script)) . $upgrade_script foreach @p2pkh_value;
$p2pkh_tx_data .= pack("V", 0); # lock_time
my $p2pkh_tx = Bitcoin::Transaction->deserialize(Bitcoin::Serialized->new($p2pkh_tx_data));
my $p2pkh_block = Bitcoin::Block->new(
    version      => 1,
    height       => COINBASE_CONFIRM_BLOCKS + 1,
    prev_hash    => $btc_block[COINBASE_CONFIRM_BLOCKS]->hash,
    transactions => [ $p2pkh_tx ],
    time         => $time - COINBASE_CONFIRM_TIME,
    bits         => 1234,
    chainwork    => 11112222,
    nonce        => 0,
    scanned      => 1,
);
$p2pkh_block->merkle_root = $p2pkh_block->calculate_merkle_root;
$p2pkh_block->hash = $p2pkh_block->calculate_hash;
$p2pkh_block->create;

# The upgrade of the btc output $out_num of the only transaction of the btc block, stated by a peer
# with the number $stated_num
sub upgrade_from_peer {
    my ($block, $out_num, $stated_num) = @_;
    my $block_tx = $block->transactions->[0];
    my $out_value = $block_tx->out->[$out_num]->{value};
    my $scripthash = QBitcoin::Coinbase->get_scripthash($block_tx, $out_num);
    my $peer_up = QBitcoin::Coinbase->new({
        btc_block_height => $block->height,
        btc_block_hash   => $block->hash,
        btc_tx_num       => 0,
        btc_out_num      => $stated_num,
        btc_tx_hash      => $block_tx->hash,
        btc_tx_data      => $block_tx->data,
        merkle_path      => $block->merkle_path(0),
        value_btc        => $out_value,
        value            => $out_value,
        upgrade_level    => 0,
        scripthash       => $scripthash,
    });
    my $peer_out = QBitcoin::TXO->new_txo({
        value      => int($out_value * (1 - UPGRADE_FEE)),
        scripthash => $scripthash,
        data       => "",
    });
    return from_peer($peer_up, $peer_out);
}

sub p2pkh_from_peer {
    my ($out_num, $stated_num) = @_;
    return upgrade_from_peer($p2pkh_block, $out_num, $stated_num);
}

is(p2pkh_from_peer(0, 0), 0, "Upgrade of the first btc output from a peer");
is(p2pkh_from_peer(1, 1), 0, "Upgrade of the last btc output from a peer");
is(p2pkh_from_peer(0, MAX_UINT64 - 1), -1, "First of two btc outputs stated as the output 2^64-2");
is(p2pkh_from_peer(1, MAX_UINT64), -1, "Last btc output stated as the output 2^64-1");
is(p2pkh_from_peer(0, scalar @p2pkh_value), -1, "Count of the btc outputs as the number of an output");
@stored = QBitcoin::Coinbase->fetch(btc_tx_hash => $p2pkh_tx->hash);
is(scalar(@stored), scalar(@p2pkh_value), "One record for each btc output");

# The number of a btc output does not fit 16 bits: a btc block has room for a transaction with about
# 111 thousand outputs of 9 bytes. The outputs 0 and 65536 of one btc transaction are two upgrades,
# for the storage as well as for the choice of the transactions for a block
my $far_out_num = 65536;
my @far_value = (350000, 450000);
my $far_tx_data = pack("VC", 1, 1); # version, txin_count
$far_tx_data .= "\x00" x 36 . pack("C", length($btc_in_script)) . $btc_in_script . "\x00" x 4; # prev output, script (var_str), sequence
$far_tx_data .= pack("CV", 0xFE, $far_out_num + 1); # txout_count
$far_tx_data .= pack("Q<", $far_value[0]) . pack("C", length($upgrade_script)) . $upgrade_script;
$far_tx_data .= (pack("Q<", 0) . pack("C", 0)) x ($far_out_num - 1); # no value, empty script
$far_tx_data .= pack("Q<", $far_value[1]) . pack("C", length($upgrade_script)) . $upgrade_script;
$far_tx_data .= pack("V", 0); # lock_time
my $far_tx = Bitcoin::Transaction->deserialize(Bitcoin::Serialized->new($far_tx_data));
# The upgrades are chosen strictly in the order of btc (see upgrade-order.t): the upgrades of the
# p2pkh block are before these, so that block needs its confirmation block here as well
my ($far_block, $p2pkh_confirm_block, $far_confirm_block) = map { Bitcoin::Block->new(
    version      => 1,
    height       => $_->[0],
    prev_hash    => $p2pkh_block->hash,
    transactions => $_->[1],
    time         => $time - COINBASE_CONFIRM_TIME - $_->[2],
    bits         => 1234,
    chainwork    => 11112222,
    nonce        => 0,
    scanned      => 1,
) } [ COINBASE_CONFIRM_BLOCKS + 2, [ $far_tx ], 60 ], [ COINBASE_CONFIRM_BLOCKS * 2 + 1, [], 45 ], [ COINBASE_CONFIRM_BLOCKS * 2 + 2, [], 30 ];
foreach my $blk ($far_block, $p2pkh_confirm_block, $far_confirm_block) {
    $blk->merkle_root = $blk->calculate_merkle_root;
    $blk->hash = $blk->calculate_hash;
    $blk->create;
}
is(upgrade_from_peer($far_block, 0, 0), 0, "Upgrade of the btc output 0 from a peer");
is(upgrade_from_peer($far_block, $far_out_num, $far_out_num), 0, "Upgrade of the btc output 65536 of the same transaction from a peer");
@stored = sort { $a->{btc_out_num} <=> $b->{btc_out_num} } QBitcoin::Coinbase->fetch(btc_tx_hash => $far_tx->hash);
is(join(",", map { $_->{btc_out_num} } @stored), "0,$far_out_num", "Records of the btc outputs 0 and 65536");
my @chosen = grep { $_->up && $_->up->btc_tx_hash eq $far_tx->hash } QBitcoin::Mempool->choose_for_block(0, $time, undef, 1);
is(join(",", map { $_->up->btc_out_num } @chosen), "0,$far_out_num", "Both upgrades are chosen for a block");

# The recipient stated in OP_RETURN is the scripthash of an output: 20 bytes of hash160 or 32 bytes of
# hash256. Data of another length is not a recipient, it is ignored as any incorrect OP_RETURN and the
# recipient is taken from the first input. Such data must reach neither the output of the upgrade nor
# the storage, where the scripthash has room for 32 bytes
my $sender_scripthash = hash160(script_by_pubkey($btc_pubkey));

# A btc transaction spent from P2PKH with an upgrade output followed by OP_RETURN with the recipient
sub upgrade_to {
    my ($recipient, $upgrade_value) = @_;
    my $tx_data = pack("VC", 1, 1); # version, txin_count
    $tx_data .= "\x00" x 36 . pack("C", length($btc_in_script)) . $btc_in_script . "\x00" x 4; # prev output, script (var_str), sequence
    $tx_data .= pack("C", 2); # txout_count
    $tx_data .= pack("Q<", $upgrade_value) . pack("C", length($upgrade_script)) . $upgrade_script;
    $tx_data .= pack("Q<", 0) . pack("C", length($recipient) + 2) . OP_RETURN . pack("C", length($recipient)) . $recipient;
    $tx_data .= pack("V", 0); # lock_time
    return Bitcoin::Transaction->deserialize(Bitcoin::Serialized->new($tx_data));
}

foreach my $len (20, 32) {
    my $recipient = pack("C", $len) x $len;
    is(unpack("H*", QBitcoin::Coinbase->get_scripthash(upgrade_to($recipient, 550000), 0)), unpack("H*", $recipient),
        "Recipient of $len bytes in OP_RETURN");
}
foreach my $len (19, 21, 31, 33, 40, 75) {
    my $recipient = pack("C", $len) x $len;
    is(unpack("H*", QBitcoin::Coinbase->get_scripthash(upgrade_to($recipient, 550000), 0)), unpack("H*", $sender_scripthash),
        "OP_RETURN with $len bytes is not a recipient");
}

# The block of the only btc transaction, after the last btc block created above
my $next_height = COINBASE_CONFIRM_BLOCKS * 2 + 3;
my $next_prev_hash = $far_confirm_block->hash;
sub next_btc_block {
    my ($block_tx, $scanned) = @_;
    my $blk = Bitcoin::Block->new(
        version      => 1,
        height       => $next_height++,
        prev_hash    => $next_prev_hash,
        transactions => [ $block_tx ],
        time         => $time - COINBASE_CONFIRM_TIME,
        bits         => 1234,
        chainwork    => 11112222,
        nonce        => 0,
        scanned      => $scanned,
    );
    $blk->merkle_root = $blk->calculate_merkle_root;
    $next_prev_hash = $blk->hash = $blk->calculate_hash;
    $blk->create;
    return $blk;
}

# From a peer: the output of the upgrade pays to the 40 bytes stated in OP_RETURN
my $long_recipient = "\x40" x 40;
my $long_block = next_btc_block(upgrade_to($long_recipient, 650000), 1);

sub long_from_peer {
    my ($out_scripthash) = @_;
    my $block_tx = $long_block->transactions->[0];
    my $out_value = $block_tx->out->[0]->{value};
    my $peer_up = QBitcoin::Coinbase->new({
        btc_block_height => $long_block->height,
        btc_block_hash   => $long_block->hash,
        btc_tx_num       => 0,
        btc_out_num      => 0,
        btc_tx_hash      => $block_tx->hash,
        btc_tx_data      => $block_tx->data,
        merkle_path      => $long_block->merkle_path(0),
        value_btc        => $out_value,
        value            => $out_value,
        upgrade_level    => 0,
        scripthash       => $out_scripthash,
    });
    my $peer_out = QBitcoin::TXO->new_txo({
        value      => int($out_value * (1 - UPGRADE_FEE)),
        scripthash => $out_scripthash,
        data       => "",
    });
    return from_peer($peer_up, $peer_out);
}

is(long_from_peer($long_recipient), -1, "Upgrade to the 40 bytes of OP_RETURN from a peer");
ok(!QBitcoin::RedeemScript->find(hash => $long_recipient), "The 40 bytes are not stored as a scripthash");
is(long_from_peer($sender_scripthash), 0, "Upgrade with 40 bytes in OP_RETURN to the first input from a peer");

# From the scan of a btc block
my $scan_recipient = "\x75" x 75;
my $scan_tx = upgrade_to($scan_recipient, 750000);
my $scan_block = next_btc_block($scan_tx, 0);
Bitcoin::Protocol::process_transactions(undef, $scan_block, Bitcoin::Serialized->new(pack("C", 1) . $scan_tx->data));
@stored = QBitcoin::Coinbase->fetch(btc_tx_hash => $scan_tx->hash);
is(scalar(@stored), 1, "Upgrade with 75 bytes in OP_RETURN is found by the scan");
my ($scan_script) = @stored ? QBitcoin::RedeemScript->find(id => $stored[0]->{scripthash}) : ();
is($scan_script && unpack("H*", $scan_script->hash), unpack("H*", $sender_scripthash), "Its recipient is the first input");
ok(!QBitcoin::RedeemScript->find(hash => $scan_recipient), "The 75 bytes are not stored as a scripthash");
my ($scanned_block) = Bitcoin::Block->find(hash => $scan_block->hash);
is($scanned_block->scanned, 1, "The btc block is scanned");

done_testing();
