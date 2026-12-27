#! /usr/bin/env perl
use warnings;
use strict;

# Rollback to the previous checkpoint (a wrong block at a checkpoint height on top of our best
# branch) when the blocks to roll back are stored. The last of them are still in memory as well:
# all of them are unwound in memory with their transactions (a block which is only in the database
# is loaded for that), and only the records are deleted from the database.
# Each transaction must be unconfirmed once, the stake transaction goes with its block and its
# static reward, and the node goes on from the checkpoint.

use FindBin '$Bin';
use lib ("$Bin/../lib", "$Bin/lib");

use Test::More;
use Test::MockModule;
use QBitcoin::Test::ORM;
# The upgrades here are real ones, with their btc records, if the blockchain has the upgrade
BEGIN { $QBitcoin::Test::BlockSerialize::KEEP_UPGRADE_POW = 1 }
use QBitcoin::Test::BlockSerialize;
use QBitcoin::Test::MakeTx;
use QBitcoin::Test::Send qw(send_block send_raw_tx);
use QBitcoin::Const;
use QBitcoin::Config;
use QBitcoin::BlockchainParams;
use QBitcoin::ProtocolState qw(btc_synced);
use QBitcoin::Crypto qw(hash160);
use QBitcoin::Script::OpCodes qw(:OPCODES);
use QBitcoin::Coinbase;
use QBitcoin::Coins;
use QBitcoin::TXO;
use Bitcoin::Block;
use Bitcoin::Serialized;
use Bitcoin::Transaction;

#$config->{debug} = 1;

my $protocol_module = Test::MockModule->new('QBitcoin::Protocol');
$protocol_module->mock('send_message', sub { 1 });
my $connection_module = Test::MockModule->new('QBitcoin::Connection');
$connection_module->mock('disconnect', sub { 1 });
$config->{regtest} = 1;
btc_synced(1); # a node with the upgrade takes no blocks and transactions before that

# Btc transaction with an output for each upgrade
my $btc_value = 100000;
my $btc_tx_data = pack("VC", 1, 1); # version, txin_count
$btc_tx_data .= "\x00" x 36 . "\x00" . "\x00" x 4; # prev output, script (var_str), sequence
$btc_tx_data .= pack("C", 3); # txout_count
$btc_tx_data .= pack("Q<", $btc_value) . pack("C", 1) . OP_RETURN foreach 1 .. 3;
$btc_tx_data .= pack("V", 0); # lock_time
my $btc_tx = Bitcoin::Transaction->deserialize(Bitcoin::Serialized->new($btc_tx_data));
my $btc_block_hash = "\xab" x 32;
my $upgrade_script = OP_1;

sub upgrade {
    my ($btc_out_num) = @_;
    return QBitcoin::Coinbase->new({
        btc_block_height => 1,
        btc_block_hash   => $btc_block_hash,
        btc_tx_num       => 0,
        btc_out_num      => $btc_out_num,
        btc_tx_hash      => $btc_tx->hash,
        btc_tx_data      => $btc_tx->data,
        merkle_path      => "\xcd" x 32,
        value_btc        => $btc_value,
        value            => $btc_value,
        upgrade_level    => 0,
        scripthash       => hash160($upgrade_script),
    });
}

# Upgrade transaction; on a blockchain without the upgrade it is a plain coinbase
sub make_upgrade {
    my ($btc_out_num) = @_;
    UPGRADE_POW or return make_tx(undef, 0);
    $SCRIPT{hash160($upgrade_script)} = $upgrade_script;
    my $out = QBitcoin::TXO->new_txo(
        value      => QBitcoin::Transaction::coinbase_value($btc_value),
        scripthash => hash160($upgrade_script),
        num        => 0,
        data       => "",
    );
    my $tx = QBitcoin::Transaction->new(
        in            => [],
        out           => [ $out ],
        up            => upgrade($btc_out_num),
        tx_type       => TX_TYPE_COINBASE,
        upgrade_level => 0,
    );
    $tx->calculate_fee;
    $tx->calculate_hash;
    $out->tx_in = $tx->hash;
    return $tx;
}

# Count the calls for each transaction
my (%unconfirmed, %mempool);
my $transaction_module = Test::MockModule->new('QBitcoin::Transaction');
$transaction_module->mock('validate_coinbase', sub { 0 });
# The upgrade is stated in the transaction by the number of its btc output only
$transaction_module->mock('serialize_coinbase', sub { pack("C", $_[0]->btc_out_num) });
$transaction_module->mock('deserialize_coinbase', sub { upgrade(unpack("C", shift->get(1))) });
my $unconfirm = QBitcoin::Transaction->can('unconfirm');
$transaction_module->mock('unconfirm', sub { $unconfirmed{$_[0]->hash}++; goto &$unconfirm; });
my $mempool_insert = QBitcoin::Transaction->can('_mempool_insert');
$transaction_module->mock('_mempool_insert', sub { $mempool{$_[0]->hash}++ if $_[0]->is_mempool_limited; goto &$mempool_insert; });
my $mempool_remove = QBitcoin::Transaction->can('_mempool_remove');
$transaction_module->mock('_mempool_remove', sub { $mempool{$_[0]->hash}-- if $_[0]->is_mempool_limited; goto &$mempool_remove; });

# The checkpoint list is a compile-time constant: checkpoints at heights 0 and 10
my %checkpoint = (0 => "a0", 10 => "a10");
my $block_module = Test::MockModule->new('QBitcoin::Block');
my $static_reward = 1000;
$block_module->mock('static_reward', sub { $_[1] ? $static_reward : 0 });
$block_module->mock('max_checkpoint_height', sub { 10 });
my $receive_module = Test::MockModule->new('QBitcoin::Block::Receive');
$receive_module->mock('max_checkpoint_height', sub { 10 });
$receive_module->mock('checkpoint_hash', sub { $checkpoint{$_[0]} });
$receive_module->mock('prev_checkpoint_height', sub { $_[0] > 10 ? 10 : $_[0] > 0 ? 0 : -1 });
my $validate_module = Test::MockModule->new('QBitcoin::Block::Validate');
$validate_module->mock('checkpoint_hash', sub { $checkpoint{$_[0]} });

# the btc block of the upgrades, so that their records can be stored
Bitcoin::Block->new(
    version     => 1,
    height      => 1,
    hash        => $btc_block_hash,
    prev_hash   => ZERO_HASH,
    merkle_root => "\x11" x 32,
    time        => time(),
    bits        => 1234,
    chainwork   => 1,
    nonce       => 0,
    scanned     => 1,
)->create;

sub store {
    QBitcoin::Block->store_blocks();
    QBitcoin::Block->cleanup_old_blocks();
}

sub upgrade_records { scalar(() = QBitcoin::Coinbase->fetch(btc_block_height => 1)) }

my $warnings = 0;
local $SIG{__WARN__} = sub { $warnings++; warn @_ };

QBitcoin::Coins->init();
my $coins = UPGRADE_POW ? $btc_value : 0; # emitted by an upgrade

my $up0 = send_raw_tx(make_upgrade(0));
ok(send_block(0, "a0", undef, 50, $up0), "block 0 accepted");
# The coins of the blockchain with the block 0 only: its upgrade and the genesis coins, if the blockchain counts them
my $coins0 = QBitcoin::Coins->total;
# Blocks 1 and 2 will be only in the database
my $up1 = send_raw_tx(make_upgrade(1));
my $std1 = send_raw_tx(make_tx($up0, 0));
ok(send_block(1, "a1", "a0", 60, $up1, $std1), "block 1 accepted");
store();
my $stake2 = make_tx($std1, -1);
ok(send_block(2, "a2", "a1", 70, $stake2), "block 2 with a stake transaction accepted");
foreach my $height (3 .. 7) {
    store();
    send_block($height, "a$height", "a" . ($height - 1), 50 + $height * 10);
}
# Blocks 8 and 9 will be both in the database and in memory
my $up8 = send_raw_tx(make_upgrade(2));
my $std8 = send_raw_tx(make_tx($up1, 0));
ok(send_block(8, "a8", "a7", 130, $up8, $std8), "block 8 accepted");
store();
my $stake = make_tx($stake2, -1);
my $paid9 = send_raw_tx(make_tx($up8, 1));
ok(send_block(9, "a9", "a8", 140, $stake, $paid9), "block 9 with a stake transaction accepted");
store();

is(QBitcoin::Block->blockchain_height, 9, "best height is 9");
is(QBitcoin::Block->max_db_height, 9, "all blocks are stored");
ok(!QBitcoin::Block->best_block($_), "block $_ is not in memory") foreach 1, 2;
ok(QBitcoin::Block->best_block($_), "block $_ is in memory") foreach 8, 9;
is(QBitcoin::Coins->total, $coins0 + 2 * $coins + 2 * $static_reward, "coins of the upgrades and of the two stakes are counted");
is(upgrade_records(), 3, "upgrade records are stored") if UPGRADE_POW;

%unconfirmed = %mempool = ();
my $accepted = eval { send_block(10, "x10", "a9", 150) };
is($@, "", "rollback is completed");
ok(!$accepted, "wrong checkpoint block rejected");
is(QBitcoin::Block->blockchain_height, 0, "rolled back to the previous checkpoint");
ok(QBitcoin::Block->best_block(0), "the best block is in memory");
is(QBitcoin::Coins->total, $coins0, "coins of the rolled back blocks are not counted");

foreach ([ "upgrade of block 1", $up1 ], [ "transaction of block 1", $std1 ], [ "upgrade of block 8", $up8 ],
         [ "transaction of block 8", $std8 ], [ "transaction of block 9", $paid9 ]) {
    my ($name, $tx) = @$_;
    is($unconfirmed{$tx->hash}, 1, "$name unconfirmed once");
    my $cached = QBitcoin::Transaction->get($tx->hash);
    ok($cached && !defined($cached->block_height) && !$cached->id, "$name is in the mempool");
    is($mempool{$tx->hash}, 1, "$name counted in the mempool once") if $tx->is_mempool_limited;
}
foreach ([ "stake transaction of block 2", $stake2 ], [ "stake transaction of block 9", $stake ]) {
    my ($name, $tx) = @$_;
    is($unconfirmed{$tx->hash}, 1, "$name unconfirmed once");
    is(QBitcoin::Transaction->get($tx->hash), undef, "$name dropped with its block");
}

is(scalar(() = QBitcoin::Block->find(height => { '>' => 0 })), 0, "no blocks above the checkpoint in the database");
is(scalar(() = QBitcoin::Transaction->fetch(block_height => { '>' => 0 })), 0, "no transactions above the checkpoint in the database");
is(upgrade_records(), 1, "upgrade records of the rolled back blocks are deleted") if UPGRADE_POW;

# The node goes on: the same chain is accepted again, up to the checkpoint and above
my $again = eval {
    ok(send_block(1, "a1", "a0", 60, $up1, $std1), "block 1 accepted again");
    ok(send_block(2, "a2", "a1", 70, $stake2), "block 2 accepted again");
    send_block($_, "a$_", "a" . ($_ - 1), 50 + $_ * 10) foreach 3 .. 7;
    ok(send_block(8, "a8", "a7", 130, $up8, $std8), "block 8 accepted again");
    ok(send_block(9, "a9", "a8", 140, $stake, $paid9), "block 9 accepted again");
    ok(send_block(10, "a10", "a9", 150), "checkpoint block accepted");
    store();
    1;
};
ok($again, "the chain is received again") or diag($@);
is(QBitcoin::Block->blockchain_height, 10, "best height is the checkpoint");
is(QBitcoin::Block->max_db_height, 10, "all blocks are stored again");
is(QBitcoin::Coins->total, $coins0 + 2 * $coins + 2 * $static_reward, "coins of the upgrades and of the stakes are counted again");
is(upgrade_records(), 3, "upgrade records are stored again") if UPGRADE_POW;
is($warnings, 0, "no perl warnings");

done_testing();
