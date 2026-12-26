#! /usr/bin/env perl
use warnings;
use strict;

# The ban list of slashing: a stake is banned in a timeslot while the node holds a slashing
# transaction for it.
#   - the list does not keep the output itself: with the slashing transaction gone, the
#     output leaves the %TXO cache, and the transaction which created it is received again
#   - the ban is gone with a slashing transaction which is dropped unconfirmed
#   - evidence for another timeslot of the same output does not replace the ban
#   - the timeslot of evidence is any number: it does not stop the cleanup of the watch list

use FindBin '$Bin';
use lib ("$Bin/../lib", "$Bin/lib");

use Test::More;
use Test::MockModule;
use List::Util qw(sum0);
use QBitcoin::Test::ORM;
use QBitcoin::Test::BlockSerialize;
use QBitcoin::Test::MakeTx;
use QBitcoin::Test::Send qw(send_raw_tx send_block $connection);
use QBitcoin::Const;
use QBitcoin::Config;
use QBitcoin::BlockchainParams;
use QBitcoin::ProtocolState qw(blockchain_synced mempool_synced);
use QBitcoin::Block;
use QBitcoin::Transaction;
use QBitcoin::TXO;
use QBitcoin::Slashing;

#$config->{debug} = 1;
$config->{regtest} = 1;

my $protocol_module = Test::MockModule->new('QBitcoin::Protocol');
$protocol_module->mock('send_message', sub { 1 });

my $transaction_module = Test::MockModule->new('QBitcoin::Transaction');
$transaction_module->mock('validate_coinbase', sub { 0 });
$transaction_module->mock('coins_created', sub { $_[0]->{coins_created} //= @{$_[0]->in} ? 0 : sum0(map { $_->value } @{$_[0]->out}) });
$transaction_module->mock('serialize_coinbase', sub { "\x00" });
$transaction_module->mock('deserialize_coinbase', sub { unpack("C", shift->get(1)) });

blockchain_synced(1);
mempool_synced(1);

my $T = timeslot(GENESIS_TIME + 5 * BLOCK_INTERVAL);

# A stake of the output signing the block with this sign data
sub stake_of {
    my ($txo, $prev_hash, $timeslot, $digest) = @_;
    $txo->{redeem_script} = $SCRIPT{$txo->scripthash};
    my $stake = QBitcoin::Transaction->new(
        in              => [ { txo => $txo, siglist => [] } ],
        out             => [ QBitcoin::TXO->new_txo(value => $txo->value, scripthash => $txo->scripthash, data => "") ],
        fee             => 0,
        tx_type         => TX_TYPE_STAKE,
        block_sign_data => $prev_hash . pack("N", $timeslot) . $digest,
    );
    $stake->calculate_hash;
    return $stake;
}

# Slashing transaction of the output: the evidence is two stakes of it for the timeslot
sub slashing {
    my ($txo, $timeslot) = @_;
    return QBitcoin::Slashing->new_tx(
        stake_of($txo, "\x11" x 32, $timeslot, "\xa1" x 32),
        stake_of($txo, "\x22" x 32, $timeslot, "\xb2" x 32),
    );
}

# Another stake of the output in the timeslot: the one of a block we validate
sub block_stake {
    my ($txo, $timeslot) = @_;
    return stake_of($txo, "\x33" x 32, $timeslot, "\xc3" x 32);
}

# The slashing transaction comes from a peer; returns the accepted one
sub receive_slashing {
    my ($tx) = @_;
    $connection->protocol->command("tx");
    $connection->protocol->cmd_tx($tx->serialize . "\x00" x 16);
    return QBitcoin::Transaction->get($tx->hash);
}

# A new output in the mempool, the object of the %TXO cache
sub new_coin {
    my $tx = make_tx(undef, 0);
    send_raw_tx($tx);
    return QBitcoin::Transaction->get($tx->hash)->out->[0];
}

sub banned { scalar QBitcoin::Slashing->is_banned_stake(block_stake($_[0], $_[1]), $_[1]) }

# --- the list does not keep the output ------------------------------------------

{
    # Chain: coinbase C <- stake S1 in a pending block
    my $tx_c  = make_tx(undef, 0);
    my $tx_s1 = make_tx($tx_c, -1);
    send_raw_tx($tx_c);
    send_block(1, "b1", "b0", 100, $tx_s1);
    my $key = { tx_out => $tx_s1->hash, num => 0 };
    my $hash;
    {
        ok(QBitcoin::TXO->get($key), "stake S1 is received");
        my $slashing = slashing(QBitcoin::TXO->get($key), $T);
        $hash = $slashing->hash;
        ok(receive_slashing($slashing), "slashing tx of the output S1:0 is accepted");
        ok(banned(QBitcoin::TXO->get($key), $T), "the stake of S1:0 is banned");
    }
    # The block is dropped, its stake and the slashing transaction which spends its output with it
    QBitcoin::Block->pending_block("b1")->drop_pending();
    is(QBitcoin::Transaction->get($tx_s1->hash), undef, "S1 dropped with its block");
    is(QBitcoin::Transaction->get($hash), undef, "slashing tx dropped with S1");
    is(QBitcoin::TXO->get($key), undef, "txo S1:0 released from TXO cache");
    eval { send_block(1, "b1", "b0", 100, $tx_s1) };
    is($@, '', "re-receiving S1 does not crash");
    ok(QBitcoin::Transaction->get($tx_s1->hash), "S1 accepted again") if !$@;
}

# --- the ban is gone with the dropped slashing transaction -----------------------

{
    my $coin = new_coin();
    my $tx = receive_slashing(slashing($coin, $T));
    ok($tx, "slashing tx is accepted");
    ok(banned($coin, $T), "its stake is banned while we hold the slashing tx");
    ok(!banned($coin, $T + BLOCK_INTERVAL), "but not in another timeslot");
    ok($tx->drop, "slashing tx is dropped");
    ok(!banned($coin, $T), "the stake is not banned any more");
    is(QBitcoin::Slashing->banned_height_in_best(), undef, "nothing is to be dropped from the best branch");
}

# --- evidence for another timeslot ----------------------------------------------

{
    my $coin = new_coin();
    my $T2 = $T + 7 * BLOCK_INTERVAL;
    ok(receive_slashing(slashing($coin, $T)), "slashing tx is accepted");
    my $other = receive_slashing(slashing($coin, $T2));
    ok($other, "slashing tx of the same output for another timeslot is accepted");
    ok(banned($coin, $T), "the stake is still banned in the first timeslot");
    ok(banned($coin, $T2), "and in the other one");
    ok($other->drop, "the other slashing tx is dropped");
    ok(banned($coin, $T), "the first ban stays");
    ok(!banned($coin, $T2), "the other one is gone");
}

# --- the timeslot of evidence is any number --------------------------------------

{
    my $far = 0xFFFFFFFF;
    my $coin = new_coin();
    my $tx = receive_slashing(slashing($coin, $far));
    ok($tx, "slashing tx for a timeslot in the far future is accepted");
    ok(banned($coin, $far), "its stake is banned in that timeslot");

    # Stakes of the blocks we validate: the watch list keeps them for SLASHING_WINDOW timeslots
    my $watched = new_coin();
    my $late = $T + (SLASHING_WINDOW + 5) * BLOCK_INTERVAL;
    is(QBitcoin::Slashing->observe(stake_of($watched, "\x44" x 32, $T, "\xd4" x 32), $T), undef, "a stake is watched");
    is(QBitcoin::Slashing->observe(block_stake(new_coin(), $late), $late), undef, "a stake of a block after the window");
    is(QBitcoin::Slashing->observe(stake_of($watched, "\x55" x 32, $T, "\xe5" x 32), $T), undef,
        "the stake before the window is not watched any more");

    ok($tx->drop, "slashing tx is dropped");
    ok(!banned($coin, $far), "and its ban is gone");
}

done_testing();
