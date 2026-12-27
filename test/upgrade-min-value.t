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
use QBitcoin::ValueUpgraded qw(upgrade_value upgradable level_by_total);
use QBitcoin::ValueUpgraded::PriceByLevel qw(@price_by_level);
use QBitcoin::Coinbase;
use QBitcoin::TXO;
use QBitcoin::Transaction;
use QBitcoin::Block;
use QBitcoin::Generate;
use Bitcoin::Block;
use Bitcoin::Protocol;
use Bitcoin::Serialized;
use Bitcoin::Transaction;

# The price of an upgrade is below one from the level 1, and a small btc value is upgraded to
# nothing: one satoshi at the level 1 already. The transaction of such an upgrade creates no coins,
# and a block with it is invalid (a transaction without inputs). The scan of btc blocks ignored only
# an output of no value and the transaction of an upgrade was valid with any, so the node chose such
# a transaction for its block and died on it, and no later upgrade could be confirmed before this one.
# A btc output is an upgrade only if its value is upgraded to a positive one at any level.

#$config->{debug} = 1;
$config->{regtest} = 1;

# The price of a blockchain may not fall with each level: the least value is the one of the lowest price
my ($lowest_price_level) = sort { $price_by_level[$a] <=> $price_by_level[$b] } 0 .. $#price_by_level;
my $min_value = 1;
$min_value++ until upgrade_value($min_value, $lowest_price_level) > 0;
cmp_ok($min_value, '>', 1, "One satoshi is upgraded to nothing at the level of the lowest price");
ok(upgradable($min_value), "The least btc value upgraded to a positive one at that level is an upgrade");
ok(!(grep { upgrade_value($min_value, $_) <= 0 } 0 .. $#price_by_level), "It is upgraded to a positive one at each level");
ok(!upgradable($min_value - 1), "A smaller btc value is not");
ok(!upgradable(0), "No btc value is not");

# The upgrade which brings the level 1, then one satoshi (nothing at this level), then a usual one
my $level_value = int(MAX_VALUE / 5000);
is(level_by_total($level_value), 1, "The first upgrade brings the level 1");
is(upgrade_value(1, 1), 0, "One satoshi is upgraded to nothing at the level 1");

my $slot = timeslot(time()) - 60;

# A btc transaction spent from P2PKH (the recipient is its sender) with the upgrade outputs of these values
my $btc_in_script = pack("C", 71) . "\x30" x 71 . pack("C", 33) . "\x02" . "\x11" x 32; # signature, pubkey
sub upgrade_tx {
    my @value = @_;
    my $tx_data = pack("VC", 1, 1); # version, txin_count
    $tx_data .= "\x00" x 36 . pack("C", length($btc_in_script)) . $btc_in_script . "\x00" x 4; # prev output, script (var_str), sequence
    $tx_data .= pack("C", scalar @value); # txout_count
    $tx_data .= pack("Q<", $_) . pack("C", length(QBT_BURN_SCRIPT)) . QBT_BURN_SCRIPT foreach @value;
    $tx_data .= pack("V", 0); # lock_time
    return Bitcoin::Transaction->deserialize(Bitcoin::Serialized->new($tx_data));
}

my %btc_tx = (
    1 => upgrade_tx($level_value, 1, 100000),
    2 => upgrade_tx($min_value - 1, $min_value),
);
my @btc_block;
my $prev_hash = ZERO_HASH;
foreach my $height (1 .. COINBASE_CONFIRM_BLOCKS + 2) {
    my $blk = Bitcoin::Block->new(
        version      => 1,
        height       => $height,
        prev_hash    => $prev_hash,
        transactions => $btc_tx{$height} ? [ $btc_tx{$height} ] : [],
        time         => $slot - COINBASE_CONFIRM_TIME - 600 + $height,
        bits         => 1234,
        chainwork    => 11112222,
        nonce        => 0,
        scanned      => $btc_tx{$height} ? 0 : 1,
    );
    $blk->merkle_root = $blk->calculate_merkle_root;
    $prev_hash = $blk->hash = $blk->calculate_hash;
    $blk->create;
    if (my $tx = $btc_tx{$height}) {
        # the scan of the btc block finds the upgrades
        Bitcoin::Protocol::process_transactions(undef, $blk, Bitcoin::Serialized->new(pack("C", 1) . $tx->data));
    }
    $btc_block[$height] = $blk;
}

sub found {
    return join(",", map { "$_->{btc_block_height}:$_->{btc_out_num}" }
        sort { $a->{btc_block_height} <=> $b->{btc_block_height} || $a->{btc_out_num} <=> $b->{btc_out_num} }
        QBitcoin::Coinbase->fetch());
}
is(found(), "1:0,1:2,2:1", "The scan of the btc blocks takes no output of a value below the least one for an upgrade");

# The transaction of the upgrade of a btc output, as a peer would send it
sub from_peer {
    my ($height, $out_num) = @_;
    my $block = $btc_block[$height];
    my $block_tx = $block->transactions->[0];
    my $value = $block_tx->out->[$out_num]->{value};
    my $scripthash = QBitcoin::Coinbase->get_scripthash($block_tx, $out_num);
    my $up = QBitcoin::Coinbase->new({
        btc_block_height => $block->height,
        btc_block_hash   => $block->hash,
        btc_tx_num       => 0,
        btc_out_num      => $out_num,
        btc_tx_hash      => $block_tx->hash,
        btc_tx_data      => $block_tx->data,
        merkle_path      => $block->merkle_path(0),
        value_btc        => $value,
        value            => $value,
        upgrade_level    => 0,
        scripthash       => $scripthash,
    });
    my $out = QBitcoin::TXO->new_txo({
        value      => int($value * (1 - UPGRADE_FEE)),
        scripthash => $scripthash,
        data       => "",
    });
    my $tx = QBitcoin::Transaction->new({
        in            => [],
        out           => [ $out ],
        up            => $up,
        fee           => 0,
        tx_type       => TX_TYPE_COINBASE,
        upgrade_level => 0,
    });
    $tx->calculate_hash;
    my $peer_tx = QBitcoin::Transaction->deserialize(Bitcoin::Serialized->new($tx->serialize))
        or return -1; # the connection with the peer is aborted for such data
    $peer_tx->load_txo;
    return $peer_tx->receive;
}

is(from_peer(1, 1), -1, "Upgrade of one satoshi from a peer");
is(from_peer(2, 0), -1, "Upgrade of a btc value below the least one from a peer");
is(from_peer(2, 1), 0, "Upgrade of the least btc value from a peer");
is(found(), "1:0,1:2,2:1", "No record of an upgrade refused from a peer");

# The block of our own: the upgrade after the output of one satoshi does not wait for it
my $block = eval { QBitcoin::Generate->generate($slot) };
is($@, "", "The node does not die on its own block");
ok($block, "The block is generated");
my @upgrades = $block ? grep { $_->up } @{$block->transactions} : ();
is(join(",", map { $_->up->btc_block_height . ":" . $_->up->btc_out_num } @upgrades), "1:0,1:2,2:1",
    "It has the upgrades of all the outputs found by the scan");
is(scalar(grep { $_->coins_created <= 0 } @upgrades), 0, "Each of them creates coins");
is(join(",", map { $_->upgrade_level } @upgrades), "1,1,1", "They are of the level 1");
is(QBitcoin::Block->blockchain_height, 0, "The block is the best one");

done_testing();
