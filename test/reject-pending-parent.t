#! /usr/bin/env perl
use warnings;
use strict;

use FindBin '$Bin';
use lib ("$Bin/../lib", "$Bin/lib");

use Test::More;
use Test::MockModule;
use QBitcoin::Test::ORM;
use QBitcoin::Test::BlockSerialize;
use QBitcoin::Test::MakeTx;
use QBitcoin::Test::Send qw(send_block $connection);
use QBitcoin::Const;
use QBitcoin::Config;
use QBitcoin::Transaction;
use QBitcoin::Protocol;
use QBitcoin::TXO;
use QBitcoin::Script::OpCodes qw(:OPCODES);
use QBitcoin::Script qw(op_pushdata);

# A transaction which waited for its inputs is processed when they arrive, and may be refused then.
# The transactions received meanwhile hold its outputs (input_detached); if they stay in the pending
# pool, the outputs stay in the %TXO cache, and the same parent received again can not be loaded:
# "Attempt to override already loaded txo" ended the node process.
#
# X is not known to the node; P spends X:0 and is refused when X arrives; C spends P:0.

#$config->{debug} = 1;
$config->{regtest} = 1;

my $protocol_module = Test::MockModule->new('QBitcoin::Protocol');
$protocol_module->mock('send_message', sub { 1 });
my $aborted = 0;
$protocol_module->mock('abort', sub { $aborted++ });

sub send_tx {
    my ($tx) = @_;
    $connection->protocol->command("tx");
    return $connection->protocol->cmd_tx($tx->serialize . "\x00"x16);
}

# A standard transaction with the outputs larger than the inputs: the fee is negative, it is invalid
sub overspend {
    my ($prev_tx) = @_;
    my $tx = make_tx($prev_tx);
    $tx->out->[0]->{value}++;
    $tx->calculate_hash;
    $_->tx_in = $tx->hash foreach @{$tx->out};
    return $tx;
}

sub output_cached {
    my ($tx) = @_;
    return QBitcoin::TXO->get({ tx_out => $tx->hash, num => 0 });
}

sub is_released {
    my ($tx, $name) = @_;
    ok(!QBitcoin::Transaction->has_pending($tx->hash), "$name is not pending");
    ok(!QBitcoin::Transaction->get($tx->hash), "$name is not in the mempool");
    ok(!output_cached($tx), "output of $name is not cached");
}

sub resend_ok {
    my ($tx, $name) = @_;
    my $rc = eval { send_tx($tx) };
    ok(!$@, "$name is received again")
        or diag("Got exception: $@");
    return $rc;
}

subtest "invalid parent" => sub {
    my $x = make_tx(undef, 0);
    my $p = overspend($x);
    my $c = make_tx($p);
    send_tx($p);
    ok(QBitcoin::Transaction->has_pending($p->hash), "P waits for X");
    send_tx($c);
    ok(QBitcoin::Transaction->has_pending($c->hash), "C waits for P");
    $aborted = 0;
    send_tx($x);
    ok(QBitcoin::Transaction->get($x->hash), "X is accepted");
    is($aborted, 1, "P is rejected");
    is_released($p, "P");
    is_released($c, "C");
    resend_ok($p, "P");
    is_released($p, "P");
};

subtest "parent of a stake without inputs" => sub {
    # No coins are needed: X is a stake transaction without inputs, taken for a block which
    # waits for one more transaction and so is never validated
    my $x = make_tx(undef, -2);
    my $y = make_tx(undef, 0);
    my $p = overspend($x);
    my $c = make_tx($p);
    send_tx($p);
    send_tx($c);
    ok(QBitcoin::Transaction->has_pending($c->hash), "C waits for P");
    $aborted = 0;
    # height, hash, prev_hash, weight, $tx
    send_block(0, "a0", undef, 50, $x, $y);
    ok(QBitcoin::Transaction->get($x->hash), "X is accepted");
    is($aborted, 1, "P is rejected");
    is_released($p, "P");
    is_released($c, "C");
    resend_ok($p, "P");
};

subtest "chain of dependent" => sub {
    # P is refused by the script of its input; G spends C:0 and is dropped with C
    my $x = make_tx(undef, 0, op_pushdata(pack("v", 1)) . OP_DROP . OP_0);
    my $p = make_tx($x);
    my $c = make_tx($p);
    my $g = make_tx($c);
    send_tx($p);
    send_tx($c);
    send_tx($g);
    ok(QBitcoin::Transaction->has_pending($g->hash), "G waits for C");
    $aborted = 0;
    send_tx($x);
    ok(QBitcoin::Transaction->get($x->hash), "X is accepted");
    is($aborted, 1, "P is rejected");
    is_released($p, "P");
    is_released($c, "C");
    is_released($g, "G");
    resend_ok($p, "P");
    resend_ok($c, "C");
    ok(QBitcoin::Transaction->has_pending($c->hash), "C waits for P again");
};

subtest "parent refused by the mempool" => sub {
    # Not invalid, only not taken: its outputs are not to be kept as well
    my $x = make_tx(undef, 0);
    my $p = make_tx($x);
    my $c = make_tx($p);
    my $transaction_module = Test::MockModule->new('QBitcoin::Transaction');
    $transaction_module->mock('want_tx', sub { $_[0]->hash ne $p->hash });
    send_tx($p);
    send_tx($c);
    $aborted = 0;
    send_tx($x);
    ok(QBitcoin::Transaction->get($x->hash), "X is accepted");
    is($aborted, 0, "P is not rejected as invalid");
    is_released($p, "P");
    is_released($c, "C");
    resend_ok($p, "P");
    is_released($p, "P");
    $transaction_module->unmock('want_tx');
    resend_ok($p, "P");
    ok(QBitcoin::Transaction->get($p->hash), "P is accepted when the mempool takes it");
};

subtest "dependent which waits for the same input" => sub {
    # K waits both for X and for the pending P, so it is in the same list as P when X arrives.
    # In whatever order they are processed, K is dropped with P and is not processed by itself
    my $x = make_tx(undef, 0);
    my $p = overspend($x);
    send_tx($p);
    my @k;
    foreach (1 .. 8) {
        my $k = make_tx([ sort { $a->hash cmp $b->hash } $x, $p ]);
        send_tx($k);
        ok(QBitcoin::Transaction->has_pending($k->hash), "K$_ waits for X and P");
        push @k, $k;
    }
    $aborted = 0;
    send_tx($x);
    ok(QBitcoin::Transaction->get($x->hash), "X is accepted");
    is($aborted, 1, "Only P is rejected");
    is_released($p, "P");
    is_released($k[$_-1], "K$_") foreach 1 .. @k;
    resend_ok($p, "P");
};

done_testing();
