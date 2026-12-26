#! /usr/bin/env perl
use warnings;
use strict;

# An output takes the script of its address only from an input which carries it:
# from the transaction which spends it, or from the database for an input of a stored
# transaction serialized with the script. The script revealed by a spend of one output
# is not copied to the other outputs of the address when they are loaded: a transaction
# of many outputs, or a transaction which names many outputs as its inputs without
# their scripts, would hold a copy of the script for each of them.

use FindBin '$Bin';
use lib ("$Bin/../lib", "$Bin/lib");

use Test::More;
use Test::MockModule;
use List::Util qw(sum0);
use Scalar::Util qw(refaddr);
use QBitcoin::Test::ORM;
use QBitcoin::Test::BlockSerialize;
use QBitcoin::Test::MakeTx;
use QBitcoin::Test::Send qw(send_block send_raw_tx);
use QBitcoin::Const;
use QBitcoin::Config;
use QBitcoin::Protocol;
use QBitcoin::Block;
use QBitcoin::Transaction;
use QBitcoin::TXO;
use QBitcoin::Script::OpCodes qw(:OPCODES);
use QBitcoin::Script qw(op_pushdata);
use Bitcoin::Serialized;

#$config->{debug} = 1;
$config->{regtest} = 1;

my $protocol_module = Test::MockModule->new('QBitcoin::Protocol');
$protocol_module->mock('send_message', sub { 1 });
my $block_module = Test::MockModule->new('QBitcoin::Block');
$block_module->mock('static_reward', sub { 0 });

# Three outputs of one address; its script is spent with an empty siglist
my $script = op_pushdata("\x55" x 1000) . OP_DROP . OP_1;
my @coins = map { make_tx(undef, 0, $script) } 1 .. 3;
my $spend = make_tx($coins[0], 0);

# The first output is spent, which reveals the script; all is stored and freed from the memory
# height, hash, prev_hash, weight, $tx
ok(send_raw_tx($_), "Coins received") foreach @coins;
send_block(0, "a0", undef, 50, $coins[0]);
send_block(1, "a1", "a0", 100, $coins[1]);
send_block(2, "a2", "a1", 150, $coins[2]);
ok(send_raw_tx($spend), "Spend received");
send_block(3, "a3", "a2", 200, $spend);
foreach my $n (4 .. 12) {
    QBitcoin::Block->store_blocks();
    send_block($n, "a$n", "a" . ($n-1), $n*100);
}
is(QBitcoin::Block->blockchain_height, 12, "Blockchain built");
is(QBitcoin::Transaction->get($_->hash), undef, "Transaction unloaded") foreach @coins, $spend;
my ($stored_script) = QBitcoin::RedeemScript->find(hash => $coins[0]->out->[0]->scripthash);
is($stored_script && $stored_script->script, $script, "The script is revealed in the database");

# A stored transaction is loaded with its outputs, and they do not hold the script
{
    my $loaded = QBitcoin::Transaction->get_by_hash($coins[1]->hash);
    ok($loaded, "Transaction with an unspent output loaded");
    ok(!defined($loaded->out->[0]->redeem_script), "The unspent output is loaded without the script of its address");
}

# An input of a stored transaction is loaded with its script, the output loaded before it gets the script too
{
    my $source = QBitcoin::Transaction->get_by_hash($coins[0]->hash);
    ok($source, "Transaction with the spent output loaded");
    ok(!defined($source->out->[0]->redeem_script), "The spent output is loaded without the script");
    my $loaded = eval { QBitcoin::Transaction->get_by_hash($spend->hash) };
    ok($loaded, "The spending transaction loaded") or diag($@);
    if ($loaded) {
        is(refaddr($loaded->in->[0]->{txo}), refaddr($source->out->[0]), "Its input is the output loaded before");
        is($loaded->in->[0]->{txo}->redeem_script, $script, "The input has the script");
        is($loaded->serialize, $spend->serialize, "The loaded transaction is serialized the same way");
    }
}
{
    my $loaded = eval { QBitcoin::Transaction->get_by_hash($spend->hash) };
    ok($loaded, "The spending transaction loaded with no output in the memory") or diag($@);
    is($loaded && $loaded->in->[0]->{txo}->redeem_script, $script, "The input has the script");
}

# A transaction from a peer names the outputs as its inputs without their scripts (the clawed back
# inputs of a clawback); an unknown input keeps it pending with the loaded outputs
my $pending;
{
    my $input = sub { $_[0] . varint(0) . varint(0) . varstr("") }; # hash, number 0, empty siglist, no script
    my $raw = pack("c", TX_TYPE_TOKENS_CLAWBACK) . varstr("\xbb" x 32)
        . varint(3) . join("", map { $input->($_) } $coins[1]->hash, $coins[2]->hash, "\xcc" x 32)
        . varint(1) . pack("Q<", 0) . varstr("\x00" x 20) . varstr("");
    $pending = QBitcoin::Transaction->deserialize(Bitcoin::Serialized->new($raw));
    ok($pending && $pending->load_txo, "Transaction with the inputs without scripts taken");
    ok($pending->is_pending, "It is pending for its unknown input");
    is(scalar(@{$pending->in}), 2, "The known outputs are loaded as its inputs");
    is(sum0(map { length($_->{txo}->redeem_script // "") } @{$pending->in}), 0, "The loaded outputs do not hold the script");
}

# The script of an output loaded this way is checked by the scripthash when the output is spent
{
    my $txo = QBitcoin::TXO->get({ tx_out => $coins[2]->hash, num => 0 });
    ok($txo, "The output is in the memory");
    my $wrong = make_tx($coins[2], 0);
    $coins[2]->out->[0]->{redeem_script} = $script . OP_NOP;
    $wrong->calculate_hash;
    ok(!send_raw_tx($wrong), "Spend with another script rejected");
    ok(!defined($txo->redeem_script), "The output has no script after the rejected spend");
    my $right = make_tx($coins[2], 0);
    ok(send_raw_tx($right), "Spend with the script of the address");
    ok(QBitcoin::Transaction->get($right->hash), "It is in the mempool");
    is($txo->redeem_script, $script, "The output has the script from its spend");
}

done_testing();
