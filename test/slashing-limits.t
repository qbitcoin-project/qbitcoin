#! /usr/bin/env perl
use warnings;
use strict;

# The stake transactions inside equivocation evidence are parsed and their input scripts
# are run, so they have the limits of a stake in a block: a proof carries a stake and
# nothing else (a slashing transaction there would carry proofs of its own, parsed in
# their turn), and each input of the stake has the size limits of any input, because
# the size of an input is the budget of its script.

use FindBin '$Bin';
use lib ("$Bin/../lib", "$Bin/lib");

use Test::More;
use QBitcoin::Test::ORM;
use QBitcoin::Const;
use QBitcoin::Config;
use QBitcoin::BlockchainParams;
use QBitcoin::Crypto qw(hash160);
use QBitcoin::Script qw(op_pushdata);
use QBitcoin::Script::OpCodes qw(:OPCODES);
use QBitcoin::TXO;
use QBitcoin::Transaction;
use QBitcoin::Slashing;
use Bitcoin::Serialized qw(varint varstr);

$config->{regtest} = 1;

my $timeslot = timeslot(GENESIS_TIME + 1000);
# Two different blocks of one timeslot
my @bsd = map { $_->[0] . pack("N", $timeslot) . $_->[1] } [ "\x11" x 32, "\xa1" x 32 ], [ "\x22" x 32, "\xb2" x 32 ];

# How many times the evidence was parsed and the input scripts were run
my ($parsed, $scripts_run);
{
    no warnings 'redefine';
    my $deserialize = \&QBitcoin::Slashing::deserialize;
    *QBitcoin::Slashing::deserialize = sub { $parsed++; goto &$deserialize };
    my $check_script = \&QBitcoin::TXO::check_script;
    *QBitcoin::TXO::check_script = sub { $scripts_run++; goto &$check_script };
}

my $coin_num = 0;
sub make_coin {
    my ($script) = @_;
    my $coin = QBitcoin::TXO->new_txo({
        tx_in      => pack("n", ++$coin_num) x 16,
        num        => 0,
        value      => 1000,
        scripthash => hash160($script),
    });
    $coin->set_redeem_script($script) == 0 or die "set_redeem_script failed\n";
    return $coin;
}

# A stake of the coins for the block, each coin is given with its siglist
sub stake {
    my ($bsd, @in) = @_;
    my $stake = QBitcoin::Transaction->new(
        in              => [ map +{ txo => $_->[0], siglist => $_->[1] }, @in ],
        out             => [ QBitcoin::TXO->new_txo({ value => 1000 * @in, scripthash => "\x00" x 20 }) ],
        fee             => 0,
        tx_type         => TX_TYPE_STAKE,
        block_sign_data => $bsd,
    );
    $stake->calculate_hash;
    return $stake;
}

sub deserialize {
    my ($tx) = @_;
    my $data = Bitcoin::Serialized->new(ref($tx) ? $tx->serialize : $tx);
    my $res = QBitcoin::Transaction->deserialize($data);
    return $res && $data->length == 0 ? $res : undef;
}

# The slashing transaction for the two stakes is accepted: from the wire, and as the one built by the node
sub accepted {
    my ($name, @stakes) = @_;
    my $slash = QBitcoin::Slashing->new_tx(@stakes);
    ok(deserialize($slash), "$name: accepted from the wire");
    is($slash->validate, 0, "$name: valid");
}

# ...is rejected, and no input script is run for it
sub rejected {
    my ($name, @stakes) = @_;
    my $slash = QBitcoin::Slashing->new_tx(@stakes);
    $scripts_run = 0;
    ok(!deserialize($slash), "$name: not accepted from the wire");
    isnt($slash->validate, 0, "$name: not valid");
    is($scripts_run, 0, "$name: no input script is run");
}

my $anyone = OP_1;           # a coin anyone can spend with no siglist
my $drop   = OP_DROP . OP_1; # ...with one element of the siglist

# --- a proof carries a stake transaction only
{
    my $coin = make_coin($anyone);
    my @stakes = map { stake($_, [ $coin, [] ]) } @bsd;
    my $slash = QBitcoin::Slashing->new_tx(@stakes);
    $parsed = 0;
    ok(deserialize($slash), "slashing transaction is accepted from the wire");
    is($parsed, 1, "...its evidence is parsed once");
    is($slash->validate, 0, "...and it is valid");

    # The same proofs with a valid slashing transaction in place of each stake
    my $nested = pack("c", TX_TYPE_SLASHING)
        . join("", map { substr($_, 0, 68) . varstr($slash->serialize) } @bsd)
        . varint(0) . varint(0);
    $parsed = 0;
    ok(!deserialize($nested), "evidence with a slashing transaction as a proof is not accepted");
    is($parsed, 1, "...and the evidence of that transaction is not parsed");

    # ...and so on: evidence in evidence, each level is a few bytes of the message
    my $levels = 50;
    my $deep = "";
    $deep = pack("c", TX_TYPE_SLASHING) . substr($bsd[0], 0, 68) . varstr($deep) . substr($bsd[1], 0, 68) . varstr("") for 1 .. $levels;
    $parsed = 0;
    ok(!deserialize($deep), "evidence nested $levels times is not accepted");
    is($parsed, 1, "...and only its first level is parsed");

    # A transaction of any other type is no proof either
    my $standard = QBitcoin::Transaction->new(
        in      => [ { txo => $coin, siglist => [] } ],
        out     => [ QBitcoin::TXO->new_txo({ value => 1000, scripthash => "\x00" x 20 }) ],
        fee     => 0,
        tx_type => TX_TYPE_STANDARD,
    );
    $standard->calculate_hash;
    my $not_stake = pack("c", TX_TYPE_SLASHING)
        . join("", map { substr($_, 0, 68) . varstr($standard->serialize) } @bsd)
        . varint(0) . varint(0);
    ok(!deserialize($not_stake), "evidence with a standard transaction as a proof is not accepted");
}

# --- the siglist of a stake input is limited as the siglist of any input, and so is the script budget
use constant SIGLIST_OVERHEAD => 1 + 3; # number of elements, length of the element
{
    my $coin = make_coin($drop);
    my $max = MAX_SIGLIST_SIZE - SIGLIST_OVERHEAD;
    is(length(QBitcoin::Transaction::serialize_siglist([ "x" x $max ])), MAX_SIGLIST_SIZE, "siglist of the maximum size");
    accepted("stakes with a siglist of the maximum size", map { stake($_, [ $coin, [ "x" x $max ] ]) } @bsd);
    rejected("stakes with a siglist over the limit", map { stake($_, [ $coin, [ "x" x ($max + 1) ] ]) } @bsd);
    rejected("stakes with a siglist of 1M bytes", map { stake($_, [ $coin, [ "\x00" x 1_000_000 ] ]) } @bsd);
    rejected("one of the stakes with a siglist over the limit",
        stake($bsd[0], [ $coin, [ "x" ] ]), stake($bsd[1], [ $coin, [ "x" x ($max + 1) ] ]));

    # The stake itself is limited the same way when it comes as the transaction of a block
    ok(deserialize(stake($bsd[0], [ $coin, [ "x" x $max ] ])), "stake with a siglist of the maximum size is accepted from the wire");
    ok(!deserialize(stake($bsd[0], [ $coin, [ "x" x ($max + 1) ] ])), "stake with a siglist over the limit is not");
}

# --- the limit holds for an input only one of the stakes spends: its script is not run,
# but a stake with such an input is never accepted in a block
{
    my $coin  = make_coin($anyone);
    my $other = make_coin($drop);
    my $max = MAX_SIGLIST_SIZE - SIGLIST_OVERHEAD;
    accepted("stake with a siglist of the maximum size for its own input",
        stake($bsd[0], [ $coin, [] ], [ $other, [ "x" x $max ] ]), stake($bsd[1], [ $coin, [] ]));
    rejected("stake with a siglist over the limit for its own input",
        stake($bsd[0], [ $coin, [] ], [ $other, [ "x" x ($max + 1) ] ]), stake($bsd[1], [ $coin, [] ]));
}

# --- the redeem script of a stake input is limited as well
{
    my $script = sub { op_pushdata("x" x ($_[0] - 5)) . OP_DROP . OP_1 }; # a script of the given size
    my $coin = make_coin($script->(MAX_REDEEM_SCRIPT_SIZE));
    is(length($coin->redeem_script), MAX_REDEEM_SCRIPT_SIZE, "redeem script of the maximum size");
    accepted("stakes with a redeem script of the maximum size", map { stake($_, [ $coin, [] ]) } @bsd);
    my $large = make_coin($script->(MAX_REDEEM_SCRIPT_SIZE) . OP_NOP);
    is(length($large->redeem_script), MAX_REDEEM_SCRIPT_SIZE + 1, "redeem script over the limit");
    rejected("stakes with a redeem script over the limit", map { stake($_, [ $large, [] ]) } @bsd);
    ok(deserialize(stake($bsd[0], [ $coin, [] ])), "stake with a redeem script of the maximum size is accepted from the wire");
    ok(!deserialize(stake($bsd[0], [ $large, [] ])), "stake with a redeem script over the limit is not");
}

done_testing();
