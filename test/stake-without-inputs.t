#! /usr/bin/env perl
use warnings;
use strict;

# A stake transaction without inputs is valid in the genesis block only: in any other block
# it would take the reward with no coins at stake

use FindBin '$Bin';
use lib ("$Bin/../lib", "$Bin/lib");

use Test::More;
use Test::MockModule;
use QBitcoin::Test::ORM;
use QBitcoin::Test::MakeTx;
use QBitcoin::Const;
use QBitcoin::Config;
use QBitcoin::BlockchainParams;
use QBitcoin::Block;
use QBitcoin::Generate;
use QBitcoin::Crypto qw(generate_keypair);
use QBitcoin::Address qw(wallet_import_format addresses_by_pubkey);
use QBitcoin::MyAddress;
use QBitcoin::Transaction;
use QBitcoin::TXO;

$config->{regtest} = 1;
$config->{genesis} = 1;
$config->{genesis_reward} = GENESIS_REWARD;

my $static_reward = 200000000;
my $block_module = Test::MockModule->new('QBitcoin::Block');
$block_module->mock('static_reward', sub { $static_reward });

my $pk = generate_keypair(CRYPT_ALGO_ECDSA);
my ($address) = addresses_by_pubkey($pk->pubkey_by_privkey, CRYPT_ALGO_ECDSA);
QBitcoin::MyAddress->create({
    private_key => wallet_import_format($pk->pk_serialize),
    address     => $address,
    staked      => 1,
});

sub make_block {
    my ($prev, $time, @tx) = @_;
    my $block = QBitcoin::Block->new(
        height       => $prev->height + 1,
        time         => $time,
        prev_hash    => $prev->hash,
        prev_block   => $prev,
        transactions => \@tx,
    );
    $block->weight = $prev->weight + $block->self_weight;
    $block->merkle_root = $block->calculate_merkle_root();
    $block->hash = $block->calculate_hash();
    return $block;
}

my $genesis = QBitcoin::Generate->generate(GENESIS_TIME);
ok($genesis, "genesis block generated");
my $genesis_stake = $genesis->transactions->[0];
ok($genesis_stake->is_stake && !@{$genesis_stake->in}, "its stake has no inputs");
is($genesis->validate, "", "genesis block is valid");

# The next forced slot: a block with nothing but the stake
my $time = GENESIS_TIME + BLOCK_INTERVAL * FORCE_BLOCKS;
my $reward = QBitcoin::Block->block_reward($genesis, 0, $time);
ok($reward > 0, "the forced block is paid a reward");
my $stake = make_tx(undef, -$reward);
ok($stake->is_stake && !@{$stake->in}, "stake without inputs");
like(make_block($genesis, $time, $stake)->validate, qr/has no inputs/, "block with it is rejected");

# We have no coins confirmed: the genesis node does not build such a block either
my $txo_module = Test::MockModule->new('QBitcoin::TXO');
$txo_module->mock('staked_utxo', sub { () });
ok(!QBitcoin::Generate->generate($time) && QBitcoin::Block->best_block->hash eq $genesis->hash,
    "no block is generated without coins to stake");
$txo_module->unmock('staked_utxo');

my $block = QBitcoin::Generate->generate($time);
ok($block && @{$block->transactions->[0]->in}, "block with the coins at stake is generated");
is(QBitcoin::Block->best_block->hash, $block && $block->hash, "it is the best block");

done_testing();
