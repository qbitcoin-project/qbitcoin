#! /usr/bin/env perl
use warnings;
use strict;

# The weight a block declares is not signed by anything, and the best branch was unwound for
# a branch by this weight alone: the blocks down to the fork were loaded from the database and
# their transactions unconfirmed, and only then the weight was checked and everything was
# confirmed again. One block with a false weight on an early stored block cost the node the
# work and the memory of the whole chain above it.
# The branch is checked by its own contents before the best branch is touched: a false weight,
# an output staked twice in the branch. A correct heavier branch from the same depth is taken,
# and a stake is weighed there by the block of this branch which confirms its input.
# The weights of the blocks of the peer are calculated here, not mocked.

use FindBin '$Bin';
use lib ("$Bin/../lib", "$Bin/lib");

use Test::More;
use Test::MockModule;
use List::Util qw(sum0);
use QBitcoin::Test::ORM;
use QBitcoin::Test::BlockSerialize;
use QBitcoin::Test::MakeTx;
use QBitcoin::Test::Send qw(make_block send_block send_tx send_raw_tx);
use QBitcoin::Const;
use QBitcoin::Config;
use QBitcoin::BlockchainParams;
use QBitcoin::ProtocolState qw(blockchain_synced);
use QBitcoin::Protocol;
use QBitcoin::Block;
use QBitcoin::Transaction;
use QBitcoin::TXO;
use QBitcoin::Script::OpCodes qw(:OPCODES);
use QBitcoin::Script qw(op_pushdata);
use QBitcoin::Crypto qw(hash160);

my $self_weight;
BEGIN { $self_weight = \&QBitcoin::Block::self_weight } # before QBitcoin::Test::BlockSerialize replaces it

#$config->{debug} = 1;
$config->{regtest} = 1;

my $protocol_module = Test::MockModule->new('QBitcoin::Protocol');
$protocol_module->mock('send_message', sub { 1 });

my $unconfirmed = 0; # transactions taken out of the best branch
my $transaction_module = Test::MockModule->new('QBitcoin::Transaction');
$transaction_module->mock('validate_coinbase', sub { 0 });
$transaction_module->mock('coins_created', sub { $_[0]->{coins_created} //= @{$_[0]->in} ? 0 : sum0(map { $_->value } @{$_[0]->out}) });
$transaction_module->mock('serialize_coinbase', sub { "\x00" });
$transaction_module->mock('deserialize_coinbase', sub { unpack("C", shift->get(1)) });
$transaction_module->mock('unconfirm', sub { $unconfirmed++; $transaction_module->original('unconfirm')->(@_) });

my $block_module = Test::MockModule->new('QBitcoin::Block');
$block_module->mock('static_reward', sub { 0 });
$block_module->mock('self_weight', $self_weight);

blockchain_synced(1);

use constant COIN => 65536 * 400; # value of a staked output

sub block_time { GENESIS_TIME + $_[0] * BLOCK_INTERVAL * FORCE_BLOCKS }

# An output of the given value, as QBitcoin::Test::MakeTx makes them
my $coins = 0;
sub make_coin {
    my ($value) = @_;
    my $script = op_pushdata(pack("v", 60000 + $coins++)) . OP_DROP . OP_1;
    my $scripthash = hash160($script);
    $SCRIPT{$scripthash} = $script;
    my $out = QBitcoin::TXO->new_txo( value => $value, scripthash => $scripthash, num => 0, data => "" );
    my $tx = QBitcoin::Transaction->new(
        out           => [ $out ],
        in            => [],
        fee           => 0,
        tx_type       => TX_TYPE_COINBASE,
        coins_created => $value,
    );
    $tx->calculate_hash;
    $out->tx_in = $tx->hash;
    return send_raw_tx($tx);
}

# Our branch: the blocks are not received from a peer, so their weight is what they declare
my @tx; # a transaction of our block, by its height
my $our_weight = 1; # of each block of our branch above the first one, set below
sub our_block {
    my ($height, @block_tx) = @_;
    QBitcoin::Block->store_blocks(); # as the main loop does: old levels are freed only when stored
    $tx[$height] = send_tx(0, undef);
    my $block = make_block($height, "a$height", $height ? "a" . ($height - 1) : undef, 1 + $height * $our_weight,
        map { QBitcoin::Transaction->get($_->hash) } $tx[$height], @block_tx);
    $block->height = $height;
    $block->receive() == 0
        or die "Can't receive our block $height\n";
}

my @coin  = map { make_coin(COIN) } 1 .. 3;
my @funds = map { send_tx(0, undef) } 1 .. 5;
our_block(0, @coin, @funds);

# The weights depend on the rules of the blockchain, so they are taken from the node:
# what the staked output adds to the weight of a block for each level of its age,
my $coin_weight = make_tx($coin[0], -1)->stake_weight(QBitcoin::Block->new(time => block_time(1)));
cmp_ok($coin_weight, ">", 2, "weight of the staked output for a level of its age");
is(make_tx($coin[0], -1)->stake_weight(QBitcoin::Block->new(time => block_time(7))), 7 * $coin_weight, "it grows with the age");
# and what a forced slot adds (all the blocks here are in such slots), by a block with one
# transaction and no stake
my $forced_weight = $self_weight->(QBitcoin::Block->new(time => block_time(1), transactions => [ $tx[0] ])) - 1;
# A block with the output staked at level 3 has less weight than 18 blocks of our branch,
# with one more block which stakes such an output at level 4 the weight is more than ours
$our_weight = int($coin_weight * 5 / 18);

our_block($_) foreach 1 .. 20;
QBitcoin::Block->store_blocks();
my $tip = QBitcoin::Block->best_block;
is($tip->hash, "a20", "our branch");
is(QBitcoin::Block->max_db_height, 20, "our branch is stored");
cmp_ok(QBitcoin::Block->min_incore_height, ">", 10, "its early blocks are not in memory");

# A block of the peer with a stake of the given outputs and a transaction which pays its reward;
# the weight is the one the block has by its contents
my $funds = 0;
sub peer_block {
    my ($height, $name, $prev, $stake_weight, $inputs) = @_;
    my $stake = make_tx($inputs, -1);
    my $fee_tx = send_tx(1, $funds[$funds++]);
    my $prev_block = QBitcoin::Block->block_pool($prev)
        or die "No block $prev\n";
    # the stake, two transactions and the forced slot
    my $weight = $prev_block->weight + $stake_weight + 2 + $forced_weight;
    return (send_block($height, $name, $prev, $weight, $stake, $fee_tx), $stake);
}

sub not_touched {
    my ($case) = @_;
    is($unconfirmed, 0, "$case: no transaction of the best branch is unconfirmed");
    is(QBitcoin::Block->best_block->hash, "a20", "$case: the best branch is kept");
    is(QBitcoin::Block->best_weight, 1 + 20 * $our_weight, "$case: the best weight is kept");
    is(QBitcoin::Block->block_pool("a$_"), undef, "$case: stored block $_ is not loaded") foreach 5, 10;
    is(QBitcoin::Transaction->get($tx[$_]->hash), undef, "$case: transaction of stored block $_ is not loaded") foreach 5, 10;
    is($tx[20] && QBitcoin::Transaction->get($tx[20]->hash)->block_height, 20, "$case: transaction of the best block is confirmed");
}

# One block on an early block of our branch, its weight is false
my $light_tx = send_tx(0, undef);
my $false = send_block(3, "x3", "a2", 1 << 62, $light_tx);
is($false, undef, "false weight: the block is rejected");
is(QBitcoin::Block->block_pool("x3"), undef, "false weight: the block is dropped");
not_touched("false weight");

# The same output is staked in two blocks of a branch: each block has the weight it declares,
# the weight of the branch is more than ours, and the output is spent in the first of them
my ($y3) = peer_block(3, "y3", "a2", 3 * $coin_weight, $coin[0]);
ok($y3, "staked twice: the first block is received");
is(QBitcoin::Block->best_block->hash, "a20", "staked twice: it has less weight than our branch");
my ($y4) = peer_block(4, "y4", "y3", 4 * $coin_weight, $coin[0]);
is($y4, undef, "staked twice: the second block is rejected");
is(QBitcoin::Block->block_pool("y4"), undef, "staked twice: the second block is dropped");
ok(QBitcoin::Block->block_pool("y3"), "staked twice: the first block is correct and stays");
not_touched("staked twice");

# A correct branch from the same block. Its second block stakes the output of the stake of
# the first one, which is confirmed in this branch only, one level below
my ($z3, $stake3) = peer_block(3, "z3", "a2", 3 * $coin_weight, $coin[1]);
ok($z3, "correct branch: the first block is received");
is(QBitcoin::Block->best_block->hash, "a20", "correct branch: it has less weight than our branch so far");
is($unconfirmed, 0, "correct branch: nothing is unconfirmed so far");
my ($z4) = peer_block(4, "z4", "z3", 4 * $coin_weight + $coin_weight, [ $coin[2], $stake3 ]);
ok($z4, "correct branch: the second block is received");
is(QBitcoin::Block->best_block->hash, "z4", "correct branch: it is the best branch now");
is(QBitcoin::Block->best_weight, 1 + 2 * $our_weight + 8 * $coin_weight + 4 + 2 * $forced_weight, "correct branch: its weight");
cmp_ok($unconfirmed, ">=", 18, "correct branch: our blocks above the fork are unwound");
is(QBitcoin::Transaction->get($tx[10]->hash)->block_height, undef, "correct branch: transaction of our block 10 is not confirmed");
is(QBitcoin::Block->max_db_height, 2, "correct branch: stored blocks of our branch are deleted");

# A block with a false weight on top of the best branch
my $light_tx2 = send_tx(0, undef);
is(send_block(5, "x5", "z4", $z4->weight + 1000, $light_tx2), undef, "false weight on top: the block is rejected");
is(QBitcoin::Block->best_block->hash, "z4", "false weight on top: the best block is kept");

done_testing();
