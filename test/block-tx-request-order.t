#! /usr/bin/env perl
use warnings;
use strict;

# The transactions of a block are requested in the order of the block, where a transaction
# goes after those which create its inputs: none of them comes before its input from the same
# block, so no input is requested once more.

use FindBin '$Bin';
use lib ("$Bin/../lib", "$Bin/lib");

use Test::More;
use Test::MockModule;
use QBitcoin::Test::ORM;
use QBitcoin::Test::BlockSerialize;
use QBitcoin::Test::MakeTx;
use QBitcoin::Test::Send qw(make_block $connection);
use QBitcoin::Config;
use QBitcoin::Protocol;
use QBitcoin::Block;
use QBitcoin::Transaction;

$config->{regtest} = 1;

my @sent;
my $protocol_module = Test::MockModule->new('QBitcoin::Protocol');
$protocol_module->mock('send_message', sub { push @sent, [ $_[1], $_[2] ]; 1 }); # [ command, data ]
my $block_module = Test::MockModule->new('QBitcoin::Block');
$block_module->mock('static_reward', sub { 0 });

my $protocol = $connection->protocol;

sub requested_tx {
    return map { $_->[1] } grep { $_->[0] eq "sendtx" } @sent;
}

sub recv_tx {
    my ($tx) = @_;
    $protocol->command("tx");
    return $protocol->cmd_tx($tx->serialize . "\x00"x16);
}

# A block of a chain of transactions, each one spends the output of the previous
my $chain_length = 8;
my @chain = (make_tx(undef, 0));
push @chain, make_tx($chain[-1], 1) foreach 2 .. $chain_length;
my %chain_tx = map { $_->hash => $_ } @chain;
my $block = make_block(0, "a0", undef, 50, @chain);
block_hash($block->hash);
$protocol->command("block");
is($protocol->cmd_block($block->serialize), 0, "block received");
my $pending = QBitcoin::Block->pending_block("a0");
ok($pending, "the block waits for its transactions");
is(scalar($pending->pending_tx), $chain_length, "number of the awaited transactions in scalar context");
is_deeply([ requested_tx() ], [ map { $_->hash } @chain ], "transactions are requested in the order of the block");

# The peer answers in the order of the requests
my @requests = requested_tx();
@sent = ();
recv_tx($chain_tx{$_}) foreach @requests;
is(scalar(requested_tx()), 0, "no transaction is requested once more as an input");
is(QBitcoin::Block->blockchain_height, 0, "the block is in the best branch");

done_testing();
