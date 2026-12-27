#! /usr/bin/env perl
use warnings;
use strict;

# Outputs of zero value sent to the staking addresses of a node. Such an output is a
# valid one and anybody can send any number of them, but it adds nothing to the stake
# weight (value * age), so it must not be a stake input:
# - with zero-value outputs on two scripthashes and nothing else to stake, the reward
#   split between the addresses divided by the zero total weight, and the node died at
#   each generation, the size probe included;
# - next to a funded output they were looked up in the database and signed in each
#   stake, so their number was the work of the node per block.

use FindBin '$Bin';
use lib ("$Bin/../lib", "$Bin/lib");

use Test::More;
use Test::MockModule;
use QBitcoin::Test::ORM;
use QBitcoin::Const;
use QBitcoin::Config;
use QBitcoin::BlockchainParams;
use QBitcoin::Crypto qw(generate_keypair);
use QBitcoin::Address qw(wallet_import_format addresses_by_pubkey);
use QBitcoin::MyAddress;
use QBitcoin::TXO;
use QBitcoin::Transaction;
use QBitcoin::Generate;

$config->{regtest}   = 1;
$config->{reward_to} = "union";

sub make_address {
    my $pk = generate_keypair(CRYPT_ALGO_ECDSA);
    my ($addr) = addresses_by_pubkey($pk->pubkey_by_privkey, CRYPT_ALGO_ECDSA);
    return QBitcoin::MyAddress->create({
        private_key => wallet_import_format($pk->pk_serialize),
        address     => $addr,
        staked      => 1,
    });
}
my $addrA = make_address();
my $addrB = make_address();

sub confirmed_tx {
    my ($hash_byte, $height, $time) = @_;
    my $tx = QBitcoin::Transaction->new(
        in => [], out => [], tx_type => TX_TYPE_COINBASE, fee => 0,
        hash => pack("H*", $hash_byte x 32),
    );
    $tx->block_height($height);
    $tx->block_time($time);
    $tx->add_to_cache;
    return $tx;
}

sub staked_coin {
    my ($src, $num, $addr, $value) = @_;
    my $txo = QBitcoin::TXO->new_saved({
        tx_in => $src->hash, num => $num, value => $value,
        scripthash => scalar($addr->scripthash), data => "",
    });
    $txo->set_redeem_script($addr->redeem_script) == 0 or die "set_redeem_script\n";
    $txo->add_my_utxo;
    return $txo;
}

my $slot = timeslot(GENESIS_TIME + 1000);

# The dust: zero-value outputs of one confirmed transaction on both addresses
my $dust_tx = confirmed_tx("ee", 0, GENESIS_TIME);
my @dust = map { staked_coin($dust_tx, $_, $_ % 2 ? $addrA : $addrB, 0) } 0 .. 9;

# Nothing but the dust: the size probe (as _generate calls it) and the stake itself
my $probe = eval { QBitcoin::Generate::make_stake_tx("0e0", "", $slot, 0) };
is($@, "", "size probe with zero-value outputs on two scripthashes does not die");
ok($probe && !@{$probe->in}, "size probe has no inputs");
my $stake = eval { QBitcoin::Generate::make_stake_tx(10, "block_sign_data", $slot, 0) };
is($@, "", "stake with zero-value outputs on two scripthashes does not die");
ok($stake && !@{$stake->in}, "nothing to stake with");

# A funded output on the address A: it is the only input, and the dust is not even looked up
my $coin_tx = confirmed_tx("cc", 0, GENESIS_TIME);
my $coin = staked_coin($coin_tx, 0, $addrA, 2000);

my %lookup; # hash of the transaction => number of lookups
my $transaction_module = Test::MockModule->new('QBitcoin::Transaction');
foreach my $method (qw(check_by_hash type_by_hash txo_height txo_time)) {
    my $original = QBitcoin::Transaction->can($method);
    $transaction_module->mock($method, sub { $lookup{ref($_[1]) ? $_[1]->tx_in : $_[1]}++; $original->(@_) });
}

$probe = QBitcoin::Generate::make_stake_tx("0e0", "", $slot, 0);
is_deeply([ map { $_->{txo}->key } @{$probe->in} ], [ $coin->key ], "size probe spends the funded output only");
$stake = QBitcoin::Generate::make_stake_tx(10, "block_sign_data", $slot, 0);
is_deeply([ map { $_->{txo}->key } @{$stake->in} ], [ $coin->key ], "stake spends the funded output only");
is(scalar(@{$stake->out}), 1, "one output");
is($stake->out->[0]->value, 2010, "the funded output and the whole reward");
ok($lookup{$coin_tx->hash}, "the funded output is looked up");
is($lookup{$dust_tx->hash} // 0, 0, "zero-value outputs are not looked up");
ok($stake->size <= $probe->size, "stake is not larger than the size probe");

done_testing();
