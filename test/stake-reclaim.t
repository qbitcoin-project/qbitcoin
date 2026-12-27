#! /usr/bin/env perl
use warnings;
use strict;

# Stake of a matured reclaim output (freeze / downgrade-output script). Such an
# output lives at a shared protocol scripthash and is owned by the reclaim id in
# its data, so the stake must pay its value to the address of the reclaim key:
# an output back at the shared scripthash without the reclaim id can be spent by
# nobody. Signatures and wallet roles are the real ones here.
# The refund of a slashed reclaim output is an output with the same data, a reclaim
# output of the same key again.

use FindBin '$Bin';
use lib ("$Bin/../lib", "$Bin/lib");

use Test::More;
use Test::MockModule;
use List::Util qw(sum0);
use QBitcoin::Config;
use QBitcoin::Const;
use QBitcoin::BlockchainParams;
use QBitcoin::Address qw( address_by_pubkey wallet_import_format );
use QBitcoin::MyAddress;
use QBitcoin::Crypto qw( generate_keypair hash256 );
use QBitcoin::TXO;
use QBitcoin::Transaction;
use QBitcoin::Coins;
use QBitcoin::Generate;
use QBitcoin::Slashing;

$config->{regtest} = 1;

sub new_address {
    my $pk = generate_keypair(CRYPT_ALGO_ECDSA);
    return QBitcoin::MyAddress->new(
        private_key => wallet_import_format($pk->pk_serialize),
        address     => address_by_pubkey($pk->pubkey_by_privkey, CRYPT_ALGO_ECDSA),
        staked      => 1,
    );
}

# All the keys are made before the first lookup: MyAddress caches its indexes
my ($addr_a, $addr_b, $addr_g) = map { new_address() } 1 .. 3;
my @address = ($addr_a, $addr_b, $addr_g);
my ($sh_a, $sh_b, $sh_g) = map { scalar $_->scripthash } @address;

my $myaddress_module = Test::MockModule->new('QBitcoin::MyAddress');
$myaddress_module->mock('my_address',      sub { wantarray ? @address : $address[0] });
$myaddress_module->mock('watched_address', sub { wantarray ? @address : $address[0] });
my $generate_module = Test::MockModule->new('QBitcoin::Generate');
$generate_module->mock('stake_address', sub { wantarray ? @address : $address[0] });
$generate_module->mock('txo_confirmed', sub { 1 });
$generate_module->mock('stake_split', sub { undef }); # stored in the database
my $delegation_module = Test::MockModule->new('QBitcoin::Delegation');
$delegation_module->mock('list', sub { () });
$delegation_module->mock('get_by_hash', sub { undef });
my $timeslot = timeslot(time);
my $transaction_module = Test::MockModule->new('QBitcoin::Transaction');
# The outputs made by create_utxo are confirmed "age" seconds ago by a standard
# transaction; any other output is the one of a stake just built
$transaction_module->mock('txo_time', sub { $_[1]->tx_in =~ /^age:(\d+):/ ? $timeslot - $1 : $timeslot });
my %tx_type; # the other transactions by hash
$transaction_module->mock('type_by_hash', sub { $tx_type{$_[1]} // ($_[1] =~ /^age:/ ? TX_TYPE_STANDARD : TX_TYPE_STAKE) });

my $utxo_id = 0;
sub clear_utxo {
    $_->del_my_utxo() foreach (QBitcoin::TXO->my_utxo, QBitcoin::TXO->staked_utxo);
}

sub create_utxo {
    my ($value, $age, $scripthash, $data) = @_;
    my $utxo = QBitcoin::TXO->new_txo(
        value      => $value,
        num        => 0,
        tx_in      => pack("a32", "age:$age:" . ++$utxo_id),
        tx_out     => undef,
        scripthash => $scripthash,
        data       => $data // "",
    );
    $utxo->add_my_utxo();
    return $utxo;
}

sub reclaim_data {
    my ($address, $tail) = @_;
    return hash256($address->pubkey) . ($tail // "");
}

sub out_by_scripthash {
    my ($tx) = @_;
    my %out;
    $out{$_->scripthash} += $_->value foreach @{$tx->out};
    return \%out;
}

my $btc_spk = "\x00\x14" . ("\x11" x 20);
my @script = (
    [ "freeze",    QBT_FREEZE_SCRIPTHASH,    $btc_spk, DOWNGRADE_FREEZE_SEC ],
    [ "downgrade", QBT_DOWNGRADE_SCRIPTHASH, "",       DOWNGRADE_OUTPUT_SEC ],
);

foreach my $reward_to (qw(union separate join)) {
    $config->{reward_to} = $reward_to;
    foreach my $script (@script) {
        my ($name, $scripthash, $tail, $csv_sec) = @$script;
        my $case = "$reward_to, $name";

        # Still inside the time lock: not a stake input
        clear_utxo();
        create_utxo(100000, $csv_sec - 600, $scripthash, reclaim_data($addr_a, $tail));
        my $tx = QBitcoin::Generate::make_stake_tx(50, "blocksign", $timeslot);
        is($tx ? scalar(@{$tx->in}) : 0, 0, "$case: immature reclaim output is not staked");

        # Matured: staked by the reclaim branch
        clear_utxo();
        create_utxo(100000, $csv_sec + 600, $scripthash, reclaim_data($addr_a, $tail));
        $tx = QBitcoin::Generate::make_stake_tx(50, "blocksign", $timeslot);
        is(scalar(@{$tx->in}), 1, "$case: matured reclaim output is a stake input");
        is($tx->validate, 0, "$case: stake is valid");
        is($tx->check_input_script, 0, "$case: stake input script passes");
        is($tx->in->[0]->{min_rel_time}, $csv_sec, "$case: stake input is spent by the time-locked reclaim branch");
        is_deeply(out_by_scripthash($tx), { $sh_a => 100050 },
            "$case: stake pays the value and the reward to the address of the reclaim key");

        # The output of the stake belongs to the wallet and can be spent
        my $out = $tx->out->[0];
        clear_utxo();
        my $staked = QBitcoin::TXO->new_txo(
            value      => $out->value,
            num        => 0,
            tx_in      => $tx->hash,
            tx_out     => undef,
            scripthash => $out->scripthash,
            data       => $out->data,
        );
        ok($staked->my_roles & QBitcoin::Wallet::UTXO::UTXO_STAKED, "$case: stake output is a staked output of the wallet");
        my $spend = QBitcoin::Transaction->new(
            in            => [ { txo => $staked } ],
            out           => [ QBitcoin::TXO->new_txo(value => $out->value - 10, scripthash => "\x22" x 20) ],
            fee           => 10,
            tx_type       => TX_TYPE_STANDARD,
            received_time => time(),
        );
        my $signed = eval { $spend->sign_transaction; 1 };
        ok($signed, "$case: wallet signs a spend of the stake output");
        is($signed ? $spend->check_input_script : -1, 0, "$case: spend of the stake output passes");

        # and can be staked again
        $staked->add_my_utxo();
        my $restake = QBitcoin::Generate::make_stake_tx(50, "blocksign2", $timeslot + 600);
        is($restake ? scalar(@{$restake->in}) : 0, 1, "$case: stake output is staked again");
        is($restake && @{$restake->in} ? $restake->check_input_script : -1, 0, "$case: second stake input script passes");
    }
}

# A reclaim output and an ordinary output of the same address: one output
$config->{reward_to} = "union";
clear_utxo();
create_utxo(100000, DOWNGRADE_OUTPUT_SEC + 600, QBT_DOWNGRADE_SCRIPTHASH, reclaim_data($addr_a));
create_utxo(50000, 1000, $sh_a);
my $tx = QBitcoin::Generate::make_stake_tx(50, "blocksign", $timeslot);
is(scalar(@{$tx->in}), 2, "union, same address: both outputs staked");
is($tx->check_input_script, 0, "union, same address: input scripts pass");
is_deeply(out_by_scripthash($tx), { $sh_a => 150050 }, "union, same address: single output to the address");
is(scalar(@{$tx->out}), 1, "union, same address: one output");

# Reclaim outputs of two keys share the scripthash but not the owner
clear_utxo();
create_utxo(100000, DOWNGRADE_OUTPUT_SEC + 600, QBT_DOWNGRADE_SCRIPTHASH, reclaim_data($addr_a));
create_utxo(60000,  DOWNGRADE_OUTPUT_SEC + 600, QBT_DOWNGRADE_SCRIPTHASH, reclaim_data($addr_b));
$tx = QBitcoin::Generate::make_stake_tx(50, "blocksign", $timeslot);
is(scalar(@{$tx->in}), 2, "union, two keys: both outputs staked");
is($tx->check_input_script, 0, "union, two keys: input scripts pass");
my $out = out_by_scripthash($tx);
is_deeply([ sort keys %$out ], [ sort $sh_a, $sh_b ], "union, two keys: each key gets its own output");
cmp_ok($out->{$sh_a} // 0, '>=', 100000, "union, two keys: first key keeps its value");
cmp_ok($out->{$sh_b} // 0, '>=', 60000, "union, two keys: second key keeps its value");
is(sum0(values %$out), 160050, "union, two keys: values and reward fully distributed");

$config->{reward_to} = "separate";
$tx = QBitcoin::Generate::make_stake_tx(50, "blocksign", $timeslot);
is(scalar(@{$tx->in}), 1, "separate, two keys: only the outputs of the best key staked");
is($tx->check_input_script, 0, "separate, two keys: input script passes");
is_deeply(out_by_scripthash($tx), { $sh_a => 100050 }, "separate, two keys: the best key gets its value and the reward");

# The address of the reclaim key holds the genesis reward: a value sent there
# could never leave it, so such a reclaim output stays out of the stake
{
    my $coins_module = Test::MockModule->new('QBitcoin::Coins');
    $coins_module->mock('genesis_scripthashes', sub { +{ $sh_g => 1 } });
    $config->{reward_to} = "union";
    clear_utxo();
    create_utxo(100000, DOWNGRADE_OUTPUT_SEC + 600, QBT_DOWNGRADE_SCRIPTHASH, reclaim_data($addr_g));
    $tx = QBitcoin::Generate::make_stake_tx(50, "blocksign", $timeslot);
    is($tx ? scalar(@{$tx->in}) : 0, 0, "genesis key: reclaim output is not staked");
    $out = $tx ? out_by_scripthash($tx) : {};
    ok(!exists $out->{$sh_g} && !exists $out->{QBT_DOWNGRADE_SCRIPTHASH()}, "genesis key: nothing paid to the genesis or the shared scripthash");
}

# Two stakes of the same reclaim outputs for different blocks: the slashing transaction
# returns each of them to its scripthash with its data, so the reclaim key spends the
# refund as it spent the slashed output. Outputs of one key at one script are one refund.
{
    $config->{reward_to} = "union";
    clear_utxo();
    my $freeze_data = reclaim_data($addr_a, $btc_spk);
    create_utxo(100000, DOWNGRADE_FREEZE_SEC + 600, QBT_FREEZE_SCRIPTHASH,    $freeze_data);
    create_utxo(60000,  DOWNGRADE_OUTPUT_SEC + 600, QBT_DOWNGRADE_SCRIPTHASH, reclaim_data($addr_a));
    create_utxo(30000,  DOWNGRADE_OUTPUT_SEC + 600, QBT_DOWNGRADE_SCRIPTHASH, reclaim_data($addr_b));
    create_utxo(10000,  DOWNGRADE_OUTPUT_SEC + 700, QBT_DOWNGRADE_SCRIPTHASH, reclaim_data($addr_b));
    my @stakes = map { QBitcoin::Generate::make_stake_tx(50, $_->[0] . pack("N", $timeslot) . $_->[1], $timeslot) }
        [ "\x11" x 32, "\xa1" x 32 ], [ "\x22" x 32, "\xb2" x 32 ];
    is(scalar(@{$_->in}), 4, "double stake: all the reclaim outputs staked") foreach @stakes;
    my $slash = QBitcoin::Slashing->new_tx(@stakes);
    ok($slash, "double stake: slashing tx built");
    my %want = (
        QBT_FREEZE_SCRIPTHASH    . $freeze_data           => 90000,
        QBT_DOWNGRADE_SCRIPTHASH . reclaim_data($addr_a) => 54000,
        QBT_DOWNGRADE_SCRIPTHASH . reclaim_data($addr_b) => 36000,
    );
    is_deeply({ map { unpack("H*", $_->scripthash . $_->data) => $_->value } @{$slash->out} },
        { map { unpack("H*", $_) => $want{$_} } keys %want },
        "double stake: each reclaim output is refunded to its scripthash with its data");
    $tx_type{$slash->hash} = TX_TYPE_SLASHING;
    clear_utxo();
    foreach my $num (0 .. $#{$slash->out}) {
        my $out = $slash->out->[$num];
        my $case = "refund at the " . ($out->scripthash eq QBT_FREEZE_SCRIPTHASH ? "freeze" : "downgrade") . " script, output $num";
        my $csv_sec = $out->scripthash eq QBT_FREEZE_SCRIPTHASH ? DOWNGRADE_FREEZE_SEC : DOWNGRADE_OUTPUT_SEC;
        my $refund = QBitcoin::TXO->new_txo(
            value      => $out->value,
            num        => $num,
            tx_in      => $slash->hash,
            tx_out     => undef,
            scripthash => $out->scripthash,
            data       => $out->data,
        );
        ok($refund->my_roles, "$case: belongs to the wallet");
        ok(!QBitcoin::Transaction->txo_stakeable($refund), "$case: is not staked again");
        my $spend = QBitcoin::Transaction->new(
            in            => [ { txo => $refund } ],
            out           => [ QBitcoin::TXO->new_txo(value => $out->value - 10, scripthash => "\x22" x 20) ],
            fee           => 10,
            tx_type       => TX_TYPE_STANDARD,
            received_time => time(),
        );
        my $signed = eval { $spend->sign_transaction; 1 };
        ok($signed, "$case: wallet signs its spend");
        is($signed ? $spend->check_input_script : -1, 0, "$case: the spend passes");
        cmp_ok($signed ? $spend->in->[0]->{min_rel_time} : 0, '>=', $csv_sec, "$case: by the reclaim branch, after its time lock");
    }
}

done_testing;
