#! /usr/bin/env perl
use warnings;
use strict;

# Input selection of the stake transaction: UTXO ordered by weight
# (value * age), the max_stake_inputs config limit and its default, and the
# size guard that keeps the heaviest inputs when the transaction exceeds the
# limit. Both limits work before the signing: a stake is signed once.

use FindBin '$Bin';
use lib ("$Bin/../lib", "$Bin/lib");

use Test::More;
use Test::MockModule;
use List::Util qw(sum0);
use QBitcoin::Config;
use QBitcoin::Const;
use QBitcoin::Address qw( address_by_pubkey wallet_import_format );
use QBitcoin::MyAddress;
use QBitcoin::Crypto qw( generate_keypair );
use QBitcoin::TXO;
use QBitcoin::Transaction;
use QBitcoin::Generate;

$config->{regtest} = 1;

my $sh_deleg = "delegated_scripthash_1";

my $pk = generate_keypair(CRYPT_ALGO_ECDSA);
my $my_address = QBitcoin::MyAddress->new(
    private_key => wallet_import_format($pk->pk_serialize),
    address     => address_by_pubkey($pk->pubkey_by_privkey, CRYPT_ALGO_ECDSA),
    staked      => 1,
);
my $own_sh = scalar $my_address->scripthash;

my $generate_module = Test::MockModule->new('QBitcoin::Generate');
$generate_module->mock('stake_address', sub { ($my_address) });
$generate_module->mock('txo_confirmed', sub { 1 });
my $txo_module = Test::MockModule->new('QBitcoin::TXO');
$txo_module->mock('my_roles', sub {
    $_[0]->scripthash eq $sh_deleg
        ? QBitcoin::Wallet::UTXO::UTXO_DELEGATED
        : QBitcoin::Wallet::UTXO::UTXO_STAKED
});
my $delegation_module = Test::MockModule->new('QBitcoin::Delegation');
$delegation_module->mock('list', sub { () });
$delegation_module->mock('get_by_hash', sub { $_[1] eq $sh_deleg ? {} : undef });
my $timeslot = timeslot(time);
my $transaction_module = Test::MockModule->new('QBitcoin::Transaction');
$transaction_module->mock('txo_stakeable', sub { 1 });
# The tx_in name encodes the age in slots
$transaction_module->mock('txo_time', sub { $_[1]->tx_in =~ /^u\d+:(\d+)$/ ? $timeslot - $1 * BLOCK_INTERVAL : $timeslot });
my @sign_calls; # [ is it the size probe (nothing is signed), number of inputs ]
$transaction_module->mock('sign_transaction',
    sub {
        push @sign_calls, [ $_[1] ? 1 : 0, scalar @{$_[0]->in} ];
        foreach my $in (@{$_[0]->in}) {
            # A fixed-size fake signature so that the tx size grows with the inputs
            $in->{siglist} = [ "s" x 64 ];
            $in->{txo}->{redeem_script} = 'redeem_script';
        }
    }
);

# [ value, age, scripthash ] => weight value*age
my @specs = (
    [ 1000, 10, $own_sh   ], # 10000
    [ 5000,  1, $own_sh   ], #  5000
    [  100, 200, $own_sh  ], # 20000
    [ 3000,  2, $own_sh   ], #  6000
    [  700,  3, $sh_deleg ], #  2100
    [  900,  9, $sh_deleg ], #  8100
);
sub create_utxo {
    $_->del_my_utxo() foreach (QBitcoin::TXO->my_utxo, QBitcoin::TXO->staked_utxo);
    my $id = 0;
    foreach my $spec (@specs) {
        my ($value, $age, $scripthash) = @$spec;
        ++$id;
        QBitcoin::TXO->new_txo(
            value      => $value,
            num        => 0,
            tx_in      => "u$id:$age",
            tx_out     => undef,
            scripthash => $scripthash,
        )->add_my_utxo();
    }
}
# The transaction sorts its inputs canonically (tx_in, num), so compare the sets
sub input_values { [ sort { $a <=> $b } map { $_->{txo}->value } @{$_[0]->in} ] }
my @by_weight = map { $_->[0] } sort { $b->[1] <=> $a->[1] } map { [ $_->[0], $_->[0] * $_->[1] ] } @specs;
sub heaviest { [ sort { $a <=> $b } @by_weight[0 .. $_[0] - 1] ] }

$config->{reward_to} = "union";
create_utxo();

# No limit: everything is spent, heaviest first
my $tx = QBitcoin::Generate::make_stake_tx(100, "blocksign", $timeslot);
is(scalar(@{$tx->in}), 6, "no limit: all utxo spent");
is_deeply([ map { $_->value } QBitcoin::Generate::select_stake_inputs([ QBitcoin::TXO->staked_utxo ], $timeslot) ],
    \@by_weight, "selection ordered by weight");
my $full_size = $tx->size;

# max_stake_inputs: the heaviest ones
$config->{max_stake_inputs} = 3;
$tx = QBitcoin::Generate::make_stake_tx(100, "blocksign", $timeslot);
is_deeply(input_values($tx), heaviest(3), "max_stake_inputs: the three heaviest utxo");
# Chosen: 100 (20000), 1000 (10000), delegated 900 (8100); the reward 100 is split
# by weight: 30000 : 8100 => 79 : 21
my %out = map { $_->scripthash => $_->value } @{$tx->out};
is($out{$own_sh}, 100 + 1000 + 79, "own output: principal of the chosen inputs plus the reward part");
is($out{$sh_deleg}, 900 + 21, "delegated output: principal plus the reward part");

# Same choice on the probe and the real stake (the two calls per block)
my $probe = QBitcoin::Generate::make_stake_tx("0e0", "", $timeslot);
is_deeply(input_values($probe), input_values($tx), "deterministic selection");

# The next one in (3000, weight 6000) joins the own output
$config->{max_stake_inputs} = 4;
$tx = QBitcoin::Generate::make_stake_tx(100, "blocksign", $timeslot);
is_deeply(input_values($tx), heaviest(4), "four heaviest utxo");
%out = map { $_->scripthash => $_->value } @{$tx->out};
is($out{$own_sh} + $out{$sh_deleg}, 100 + 1000 + 3000 + 900 + 100, "principals of the four inputs plus the reward");
delete $config->{max_stake_inputs};

# Size guard: with the limit below the full size the heaviest inputs that fit are kept
my $size_limit = int($full_size * 0.6);
$generate_module->mock('max_stake_tx_size', sub { $size_limit });
$tx = QBitcoin::Generate::make_stake_tx(100, "blocksign", $timeslot);
ok($tx->size <= $size_limit, "size guard: tx size " . $tx->size . " within the limit $size_limit");
my $n = @{$tx->in};
ok($n >= 1 && $n < 6, "size guard: $n inputs kept");
is_deeply(input_values($tx), heaviest($n), "size guard: the heaviest inputs kept");

# The limit counts the data of the spent outputs as well (Transaction::stake_size): a
# stake which fits by its own size loses the inputs whose data does not fit
$_->data = "d" x $full_size foreach QBitcoin::TXO->staked_utxo;
$size_limit = 4 * $full_size;
$tx = QBitcoin::Generate::make_stake_tx(100, "blocksign", $timeslot);
ok($tx->stake_size <= $size_limit, "size guard: tx size with the data of its inputs " . $tx->stake_size . " within the limit $size_limit");
$n = @{$tx->in};
ok($n >= 1 && $n < 6, "size guard: $n inputs with data kept");
is_deeply(input_values($tx), heaviest($n), "size guard: the heaviest inputs with data kept");
$_->data = "" foreach QBitcoin::TXO->staked_utxo;

# A single input is never dropped even if it does not fit
$size_limit = 10;
$tx = QBitcoin::Generate::make_stake_tx(100, "blocksign", $timeslot);
is(scalar(@{$tx->in}), 1, "size guard: the last input stays");
is($tx->in->[0]{txo}->value, $by_weight[0], "size guard: it is the heaviest one");

# The size guard works on the size probe, so the stake is signed once, over the inputs already chosen
$size_limit = int($full_size * 0.6);
@sign_calls = ();
$tx = QBitcoin::Generate::make_stake_tx(100, "blocksign", $timeslot);
my @signed = grep { !$_->[0] } @sign_calls;
is(scalar(@signed), 1, "size guard: the stake is signed once");
is($signed[0]->[1], scalar(@{$tx->in}), "size guard: only the inputs of the stake are signed");
@sign_calls = ();
QBitcoin::Generate::make_stake_tx("0e0", "", $timeslot);
is(scalar(grep { !$_->[0] } @sign_calls), 0, "size guard: nothing is signed for the size probe");
$generate_module->unmock('max_stake_tx_size');

# No max_stake_inputs: the default limit. Anyone can send outputs to a staking address, and
# each input is a signature: the dust must not be the work of the node, nor push the coins out
my $default = QBitcoin::Generate::MAX_STAKE_INPUTS_DEFAULT;
push @specs, map { [ 1, 1, $_ % 2 ? $own_sh : $sh_deleg ] } 1 .. $default + 20;
create_utxo();
@sign_calls = ();
$tx = QBitcoin::Generate::make_stake_tx(100, "blocksign", $timeslot);
is(scalar(@{$tx->in}), $default, "default limit: $default inputs of " . scalar(@specs) . " utxo");
is_deeply([ grep { $_ > 1 } @{input_values($tx)} ], heaviest(6), "default limit: all the coins are staked");
is_deeply([ grep { !$_->[0] } @sign_calls ], [ [ 0, $default ] ], "default limit: the stake is signed once, the chosen inputs only");

# A transaction with more inputs than MAX_INPUTS_PER_TX is not accepted by a peer
$config->{max_stake_inputs} = MAX_INPUTS_PER_TX + 1000;
is(QBitcoin::Generate::max_stake_inputs(), MAX_INPUTS_PER_TX, "max_stake_inputs is limited by the inputs of a transaction");
delete $config->{max_stake_inputs};

done_testing();
