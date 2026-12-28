#! /usr/bin/env perl
use warnings;
use strict;

use FindBin '$Bin';
use lib ("$Bin/../lib", "$Bin/lib");

use Test::More;
use Test::MockModule;
use QBitcoin::Test::ORM;
# The upgrade stop is a transaction of a blockchain with upgrades
BEGIN { $QBitcoin::Test::BlockSerialize::KEEP_UPGRADE_POW = 1 }
use QBitcoin::Test::BlockSerialize qw(block_hash);
use QBitcoin::Test::Send qw($connection);
use QBitcoin::Const;
use QBitcoin::Config;
use QBitcoin::BlockchainParams;
use QBitcoin::ProtocolState qw(btc_synced);
use QBitcoin::Crypto qw(hash160);
use QBitcoin::Script::OpCodes qw(:OPCODES);
use QBitcoin::Coinbase;
use QBitcoin::TXO;
use QBitcoin::Transaction;
use QBitcoin::Block;
use QBitcoin::Generate;
use QBitcoin::Generate::Control;

# Burn, downgrade and upgrade stop transactions pay no fee. Two of them in the mempool
# with no paid transaction made a block without a stake, as a block without a fee has no
# reward; the validator counted only the free standard transactions as such and expected
# a reward there: the node died on its own block, and again after each restart, as the
# burn transactions are made by the node itself.

#$config->{debug} = 1;
$config->{regtest} = 1;
btc_synced(1); # a node with the upgrade takes no blocks and transactions before that

my $protocol_module = Test::MockModule->new('QBitcoin::Protocol');
$protocol_module->mock('send_message', sub { 1 });
# The reward does not depend on the reward fund here: each block after the genesis one has it
my $block_module = Test::MockModule->new('QBitcoin::Block');
$block_module->mock('static_reward', sub { $_[1] ? 5 : 0 });

my $script = OP_1;

sub send_block_at {
    my ($time, $hash, $prev_hash, $weight, @tx) = @_;
    my $block = QBitcoin::Block->new(
        time         => $time,
        hash         => $hash,
        prev_hash    => $prev_hash,
        transactions => \@tx,
        weight       => $weight,
    );
    $block->add_tx($_) foreach @tx;
    $block->merkle_root = $block->calculate_merkle_root();
    block_hash($hash);
    $connection->protocol->command("block");
    $connection->protocol->cmd_block($block->serialize);
    # The node takes a stake transaction only when it is delivered for a block which waits for it
    if (QBitcoin::Block->pending_block($hash)) {
        foreach my $stake (grep { $_->is_stake } @tx) {
            $connection->protocol->command("tx");
            $connection->protocol->cmd_tx($stake->serialize . "\x00"x16);
        }
    }
    return $block;
}

sub generate_at {
    my ($time, $hash) = @_;
    QBitcoin::Generate::Control->generate_new();
    block_hash($hash);
    my $block = eval { QBitcoin::Generate->generate($time) };
    diag($@) if $@;
    return $block;
}

# A transaction of the type which spends the coins and takes the reward (pays no fee without it)
sub make_tx {
    my ($tx_type, $txo, $reward) = @_;
    $txo->{redeem_script} = $script;
    my @out = $tx_type == TX_TYPE_BURN ? () :
        QBitcoin::TXO->new_txo( value => $txo->value + ( $reward // 0 ), scripthash => hash160($script), data => "" );
    my $tx = QBitcoin::Transaction->new(
        in      => [ { txo => $txo, siglist => [] } ],
        out     => \@out,
        fee     => -( $reward // 0 ),
        tx_type => $tx_type,
    );
    $tx->calculate_hash;
    return $tx;
}

sub free_tx {
    my $tx = make_tx(@_);
    QBitcoin::TXO->save_all($tx->hash, $tx->out);
    $tx->add_to_cache();
    return $tx;
}

sub hashes_hex { [ sort map { unpack("H*", ref($_) ? $_->hash : $_) } @_ ] }

# Coins: the test coinbase has no upgrade record to be sent with, so it goes with its
# hash only; it creates no coins by the rules of the blockchain, and takes the first place
my $coins = QBitcoin::Transaction->new(
    in      => [],
    out     => [ map { QBitcoin::TXO->new_txo( value => 100 * $_, scripthash => hash160($script), data => "" ) } 1 .. 6 ],
    fee     => 0,
    tx_type => TX_TYPE_COINBASE,
    hash    => "\xc0" x 32,
    size    => 100,
);
QBitcoin::TXO->save_all($coins->hash, $coins->out);
$coins->add_to_cache();
my @coins = @{$coins->out};
send_block_at(GENESIS_TIME, "a0", undef, 50, $coins);
is(QBitcoin::Block->best_block && QBitcoin::Block->best_block->hash, "a0", "Block with the coins received");
my $slot = 1;

# Two burn transactions
my @burn = map { free_tx(TX_TYPE_BURN, shift @coins) } 1 .. 2;
my $block1 = generate_at(GENESIS_TIME + $slot++ * BLOCK_INTERVAL, "b1");
ok($block1, "Block of two burn transactions is built");
is(QBitcoin::Block->best_block->hash, "b1", "...and it is the best block");
is_deeply(hashes_hex(@{$block1 ? $block1->tx_hashes : []}), hashes_hex(@burn), "...with no stake transaction");

# Downgrade and burn
my @down = ( free_tx(TX_TYPE_DOWNGRADE, shift @coins), free_tx(TX_TYPE_BURN, shift @coins) );
my $block2 = generate_at(GENESIS_TIME + $slot++ * BLOCK_INTERVAL, "b2");
ok($block2, "Block of a downgrade and a burn transaction is built");
is(QBitcoin::Block->best_block->hash, "b2", "...and it is the best block");
is_deeply(hashes_hex(@{$block2 ? $block2->tx_hashes : []}), hashes_hex(@down), "...with no stake transaction");
is(QBitcoin::Block->best_block->reward_fund, $block1 ? $block1->reward_fund : undef, "...and the reward fund is the same");

# A reward for a block without a fee is not accepted from a peer either
my $best = QBitcoin::Block->best_block;
my $last_burn = free_tx(TX_TYPE_BURN, shift @coins);
my $stake = make_tx(TX_TYPE_STAKE, shift @coins, 5);
send_block_at(GENESIS_TIME + $slot * BLOCK_INTERVAL, "c3", $best->hash, $best->weight + 10, $stake, $last_burn);
is(QBitcoin::Block->best_block->hash, $best->hash, "Block with a reward for a burn transaction is rejected");

# Upgrade stop and burn
SKIP: {
    skip "No upgrade in the blockchain", 5 unless UPGRADE_POW;
    my $stop = QBitcoin::Coinbase->new({
        btc_block_height => 10,
        btc_tx_num       => 1,
        btc_out_num      => 0,
        btc_block_hash   => "\xaa" x 32,
        btc_tx_hash      => "\xbb" x 32,
        btc_tx_data      => "\xcc" x 80,
        merkle_path      => "\xdd" x 32,
        value_btc        => 0,
        value            => 0,
        upgrade_level    => 0,
        upgrade_stop     => 1,
    });
    $stop->{btc_confirm_time} = GENESIS_TIME - COINBASE_CONFIRM_TIME;
    my $stop_tx = QBitcoin::Transaction->new_upgrade_stop($stop);
    ok($stop_tx && $stop_tx->is_upgrade_stop, "Upgrade stop transaction is in the mempool");
    my $block3 = generate_at(GENESIS_TIME + $slot++ * BLOCK_INTERVAL, "b3");
    ok($block3, "Block of an upgrade stop and a burn transaction is built");
    is(QBitcoin::Block->best_block->hash, "b3", "...and it is the best block");
    is_deeply(hashes_hex(@{$block3 ? $block3->tx_hashes : []}), hashes_hex($stop_tx, $last_burn), "...with no stake transaction");
    ok(QBitcoin::Block->best_block->upgrade_stopped, "...and the upgrade is stopped in the branch");
}

done_testing();
