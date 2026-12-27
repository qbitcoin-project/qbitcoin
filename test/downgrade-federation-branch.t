#! /usr/bin/env perl
use warnings;
use strict;

use FindBin '$Bin';
use lib ("$Bin/../lib", "$Bin/lib");

use Test::More;
use Test::MockModule;

use QBitcoin::Config;
use QBitcoin::Const;
use QBitcoin::BlockchainParams;
use QBitcoin::Script qw(script_eval);
use QBitcoin::Crypto qw(hash256 generate_keypair);
use QBitcoin::ValueUpgraded qw(downgrade_net);
use QBitcoin::Test::FederationKeys qw(FREEZE_KEYS);
use QBitcoin::Address qw(wallet_import_format);
use QBitcoin::MyAddress;
use QBitcoin::TXO;
use QBitcoin::Transaction;
use QBitcoin::Downgrade::Build;
use QBitcoin::Downgrade;
use Bitcoin::Block;

$config->{regtest} = 1;

# A downgrade is the commitment of the federation, and a burn is the proof of the btc payment.
# The freeze script and the script of the downgrade output let the owner of the output spend
# it after the time lock by a transaction of any type, so it is the downgrade and the burn
# themselves which must come through the system branch. The scripts and the keys are real.

sub addr_of { QBitcoin::MyAddress->new(private_key => wallet_import_format($_[0])) }

my @federation = map { addr_of(FREEZE_KEYS->{$_}) } qw(A B);
my $spk = "\x76\xa9\x14" . ("\xcc" x 20) . "\x88\xac";
my $V   = 100 * DENOMINATOR;
my %commitment = (btc_txid => "\xee" x 32, btc_vout => 0, btc_value => downgrade_net($V));

foreach my $algo (CRYPT_ALGO_ECDSA, CRYPT_ALGO_FALCON) {
    my $owner = addr_of(generate_keypair($algo)->pk_serialize);
    my $name  = "owner key of algorithm $algo";
    my $freeze_txo = sub {
        QBitcoin::TXO->new_txo(tx_in => "\xbb" x 32, num => 0, value => $V,
            scripthash => QBT_FREEZE_SCRIPTHASH, data => hash256($owner->pubkey) . $spk);
    };

    my $pin = QBitcoin::Downgrade::Build->build_downgrade_tx($freeze_txo->(),
        system_addresses => \@federation, %commitment);
    is($pin->validate_downgrade, 0, "$name: downgrade signed by two federation keys is valid");

    # The same downgrade signed by the owner alone, through the reclaim branch
    my $own = QBitcoin::Downgrade::Build->build_downgrade_unsigned($freeze_txo->(), %commitment);
    $own->make_sign_reclaim($own->in->[0], $owner, 0, QBT_FREEZE_SCRIPT);
    $own->calculate_hash;
    ok(script_eval($own->in->[0]{siglist}, QBT_FREEZE_SCRIPT, $own, 0),
        "$name: the freeze script itself passes the reclaim branch in a downgrade");
    is($own->in->[0]{min_rel_time}, DOWNGRADE_FREEZE_SEC, "$name: it is the time-locked branch");
    is($own->validate_downgrade, -1, "$name: downgrade signed through the reclaim branch is rejected");

    # The owner still takes the coins back by a standard transaction
    my $reclaim = QBitcoin::Transaction->new(
        tx_type => TX_TYPE_STANDARD,
        fee     => 0,
        in      => [ { txo => $freeze_txo->() } ],
        out     => [ QBitcoin::TXO->new_txo(value => $V, scripthash => "\x33" x 20, data => "") ],
    );
    $reclaim->make_sign_reclaim($reclaim->in->[0], $owner, 0, QBT_FREEZE_SCRIPT);
    $reclaim->calculate_hash;
    is($reclaim->check_input_script, 0, "$name: standard transaction reclaims the freeze output");
    is($reclaim->in->[0]{min_rel_time}, DOWNGRADE_FREEZE_SEC, "$name: after the freeze time lock");
}

# The federation signatures do not make another branch selector valid
{
    my $freeze_txo = QBitcoin::TXO->new_txo(tx_in => "\xbb" x 32, num => 0, value => $V,
        scripthash => QBT_FREEZE_SCRIPTHASH, data => ("\x11" x 32) . $spk);
    my $pin = QBitcoin::Downgrade::Build->build_downgrade_tx($freeze_txo,
        system_addresses => \@federation, %commitment);
    my @sig = @{$pin->in->[0]{siglist}};
    is($sig[-1], "\x01", "the pin selects the federation branch");
    foreach my $case ([ "selector FALSE", [ @sig[0, 1], "" ] ], [ "no selector", [ @sig[0, 1] ] ],
                      [ "empty siglist", [] ], [ "no siglist", undef ]) {
        $pin->in->[0]{siglist} = $case->[1];
        is($pin->validate_downgrade, -1, "federation signatures, $case->[0]: rejected");
    }
    $pin->in->[0]{siglist} = \@sig;
    is($pin->validate_downgrade, 0, "the pin as it was signed is valid again");
}

# The burn: the btc payment is confirmed, the proof is valid, only the branch differs.
# The btc block and the downgrade which the burn spends are given in place of their storage
{
    my ($freeze_txid, $freeze_vout) = ("\xaa" x 32, 0);
    my $marker = QBitcoin::Downgrade->downgrade_marker($freeze_txid, $freeze_vout);
    my $marker_script = "\x6a" . chr(length($marker)) . $marker;
    my $btc_tx =
        pack("V", 1) . "\x01" . ("\x00" x 32) . pack("V", 0) . "\x00" . "\xff\xff\xff\xff"
      . "\x02" . pack("Q<", $commitment{btc_value}) . chr(length($spk)) . $spk
      . pack("Q<", 0) . chr(length($marker_script)) . $marker_script . pack("V", 0);
    my $btc_txid  = hash256($btc_tx);
    my $blockhash = "\x77" x 32;
    my $block = Bitcoin::Block->new({ height => 100, time => time(), merkle_root => $btc_txid,   hash => $blockhash });
    my $best  = Bitcoin::Block->new({ height => 110, time => time(), merkle_root => "\x00" x 32, hash => "\x88" x 32 });
    my $block_module = Test::MockModule->new('Bitcoin::Block');
    $block_module->mock('find', sub {
        my $class = shift;
        my %args = @_;
        return ($args{hash} eq $blockhash ? $block : ()) if exists $args{hash};
        return ($best) if exists $args{'-sortby'};
        return ();
    });

    my $pin_hash = "\xde" x 32;
    my $pin = QBitcoin::Transaction->new(tx_type => TX_TYPE_DOWNGRADE, hash => $pin_hash,
        down => QBitcoin::Downgrade->new({
            freeze_txid => $freeze_txid, freeze_vout => $freeze_vout,
            btc_txid => $btc_txid, btc_vout => 0, btc_value => $commitment{btc_value}, scriptpubkey => $spk,
        }));
    my $tx_module = Test::MockModule->new('QBitcoin::Transaction');
    $tx_module->mock('get', sub { my ($class, $hash) = @_; return defined($hash) && $hash eq $pin_hash ? $pin : undef });

    foreach my $algo (CRYPT_ALGO_ECDSA, CRYPT_ALGO_FALCON) {
        my $owner = addr_of(generate_keypair($algo)->pk_serialize);
        my $name  = "owner key of algorithm $algo";
        my $downgrade_txo = sub {
            QBitcoin::TXO->new_txo(tx_in => $pin_hash, num => 0, value => $V,
                scripthash => QBT_DOWNGRADE_SCRIPTHASH, data => hash256($owner->pubkey));
        };
        my $burn_tx = sub {
            QBitcoin::Transaction->new(tx_type => TX_TYPE_BURN, fee => $V, out => [],
                in   => [ { txo => $downgrade_txo->() } ],
                down => QBitcoin::Downgrade->new({
                    btc_block_hash => $blockhash, btc_tx_num => 0, merkle_path => "", btc_tx_data => $btc_tx,
                }));
        };

        my $burn = $burn_tx->();
        $burn->in->[0]{txo}->set_redeem_script(QBT_DOWNGRADE_SCRIPT);
        $burn->in->[0]{siglist} = [ "\x01" ];
        $burn->calculate_hash;
        is($burn->validate_burn, 0, "$name: burn through the burn branch is valid");
        $burn->in->[0]{siglist} = [ "junk", "\x01" ];
        is($burn->validate_burn, -1, "$name: the burn branch takes no item but its selector");

        # The same burn signed by the owner of the downgrade output, through the reclaim branch
        my $own = $burn_tx->();
        $own->make_sign_reclaim($own->in->[0], $owner, 0, QBT_DOWNGRADE_SCRIPT);
        $own->calculate_hash;
        is($own->check_input_script, 0, "$name: the script itself passes the reclaim branch in a burn");
        is($own->in->[0]{min_rel_time}, DOWNGRADE_OUTPUT_SEC, "$name: it is the time-locked branch");
        is($own->validate_burn, -1, "$name: burn signed through the reclaim branch is rejected");

        # The owner still takes the coins back by a standard transaction
        my $reclaim = QBitcoin::Transaction->new(
            tx_type => TX_TYPE_STANDARD,
            fee     => 0,
            in      => [ { txo => $downgrade_txo->() } ],
            out     => [ QBitcoin::TXO->new_txo(value => $V, scripthash => "\x33" x 20, data => "") ],
        );
        $reclaim->make_sign_reclaim($reclaim->in->[0], $owner, 0, QBT_DOWNGRADE_SCRIPT);
        $reclaim->calculate_hash;
        is($reclaim->check_input_script, 0, "$name: standard transaction reclaims the downgrade output");
        is($reclaim->in->[0]{min_rel_time}, DOWNGRADE_OUTPUT_SEC, "$name: after the time lock of the downgrade output");
    }
}

done_testing();
