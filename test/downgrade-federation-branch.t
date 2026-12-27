#! /usr/bin/env perl
use warnings;
use strict;

use FindBin '$Bin';
use lib ("$Bin/../lib", "$Bin/lib");

use Test::More;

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

$config->{regtest} = 1;

# A downgrade is the commitment of the federation. The freeze script lets the owner of the
# output spend it after the time lock by a transaction of any type, so it is the downgrade
# itself which must come through the federation branch. Real scripts and keys, nothing mocked.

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

done_testing();
