#! /usr/bin/env perl
use warnings;
use strict;

# The size probe of the stake transaction. _generate chooses the transactions of the
# block for the size of the probe and signs the stake only then (the stake signs them),
# so the signed stake must not be larger than the probe: a larger block may have a
# higher min_fee than the chosen transactions pay, and the node rejected its own block.
# A signature is of variable length (DER for ecdsa), so a signed probe was not the upper
# limit. The probe is not signed at all: it reserves the longest signature for each input.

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

my $src = QBitcoin::Transaction->new(
    in => [], out => [], tx_type => TX_TYPE_COINBASE, fee => 0,
    hash => pack("H*", "cc" x 32),
);
$src->block_height(0);
$src->block_time(GENESIS_TIME);
$src->add_to_cache;

my $num = 0;
sub staked_coin {
    my ($addr, $value) = @_;
    my $txo = QBitcoin::TXO->new_saved({
        tx_in => $src->hash, num => $num++, value => $value,
        scripthash => scalar($addr->scripthash), data => "",
    });
    $txo->set_redeem_script($addr->redeem_script) == 0 or die "set_redeem_script\n";
    $txo->add_my_utxo;
    return $txo;
}
sub input_keys { my @keys = sort map { $_->{txo}->key } @{$_[0]->in}; return @keys }

my $slot = timeslot(GENESIS_TIME + 1000);
staked_coin($addrA, 1000 + $_ * 100) foreach 0 .. 9;

# The shortest signature first and the longest ones after it: what a signed probe
# followed by the stake may get by chance
my @signed; # lengths of the signatures made
my $ecdsa_module = Test::MockModule->new('QBitcoin::Crypto::ECDSA');
$ecdsa_module->mock('signature', sub { push @signed, @signed ? 71 : 69; return "\x30" x $signed[-1] });

my $probe = QBitcoin::Generate::make_stake_tx("0e0", "", $slot, 0);
is(scalar(@{$probe->in}), 10, "size probe has all the inputs");
is(scalar(@signed), 0, "size probe is not signed");
my $stake = QBitcoin::Generate::make_stake_tx(10, "block_sign_data", $slot, 0);
is_deeply([ input_keys($stake) ], [ input_keys($probe) ], "stake has the inputs of the probe");
is(scalar(@signed), 10, "each input of the stake is signed once");
cmp_ok($stake->size, '<=', $probe->size, "stake with the longest signatures is not larger than the probe");
$ecdsa_module->unmock('signature');

# The same with the real signatures, whatever lengths they come with
my @larger = grep { $_->size > $probe->size }
    map { QBitcoin::Generate::make_stake_tx(10, "block_sign_data$_", $slot, 0) } 1 .. 20;
is(scalar(@larger), 0, "no signed stake is larger than the probe");

# The size limit works on the probe, so the stake has the inputs chosen for the probe
# and no other ones, also when it drops an address which gets no part of the reward
# (a tiny output on the address B) and so has room for more
staked_coin($addrB, 1);
my $full_size = QBitcoin::Generate::make_stake_tx("0e0", "", $slot, 0)->size;
my $generate_module = Test::MockModule->new('QBitcoin::Generate');
foreach my $part (60, 70, 80, 85, 90, 95) {
    my $size_limit = int($full_size * $part / 100);
    $generate_module->mock('max_stake_tx_size', sub { $size_limit });
    $probe = QBitcoin::Generate::make_stake_tx("0e0", "", $slot, 0);
    $stake = QBitcoin::Generate::make_stake_tx(10, "block_sign_data", $slot, 0);
    cmp_ok($probe->size, '<=', $size_limit, "limit $part%: probe is within the limit");
    my %in_probe = map { $_ => 1 } input_keys($probe);
    is(scalar(grep { !$in_probe{$_} } input_keys($stake)), 0, "limit $part%: stake has no input the probe has not");
    cmp_ok($stake->size, '<=', $probe->size, "limit $part%: stake is not larger than the probe");
}

done_testing();
