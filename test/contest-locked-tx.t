#! /usr/bin/env perl
use warnings;
use strict;

use FindBin '$Bin';
use lib ("$Bin/../lib", "$Bin/lib");

use Test::More;
use Test::MockModule;
use List::Util qw(sum0);
use QBitcoin::Const;
BEGIN {
    no warnings 'redefine';
    *GENESIS_TIME = sub () { 1767220000 };
    *QBitcoin::Const::MAX_EMPTY_TX_IN_BLOCK = sub () { 100 };
};
use QBitcoin::Test::ORM;
use QBitcoin::Test::BlockSerialize;
use QBitcoin::Test::Send qw(make_block send_block send_tx $last_tx $connection);
use QBitcoin::Config;
use QBitcoin::Protocol;
use QBitcoin::Block;
use QBitcoin::Transaction;
use QBitcoin::Mempool;
use QBitcoin::ProtocolState qw(blockchain_synced);
use QBitcoin::Generate;
use QBitcoin::Generate::Control;
use QBitcoin::Script qw(op_pushdata);
use QBitcoin::Script::Util qw(pack_int);
use QBitcoin::Script::OpCodes qw(:OPCODES);

# A block which contests a peer block of a past slot is built of the transactions of the
# branch above its parent: the contested block and all the blocks on top of it. A block on
# top may hold a transaction locked until its own height or time, and the contest block is
# lower and may be earlier. Such a transaction must not be chosen: the block validation
# rejects it (Transaction::valid_for_block), and the node dies on its own invalid block.

my $protocol_module = Test::MockModule->new('QBitcoin::Protocol');
$protocol_module->mock('send_message', sub { 1 });
$config->{regtest} = 1;

my $transaction_module = Test::MockModule->new('QBitcoin::Transaction');
$transaction_module->mock('validate_coinbase', sub { $_[0]->{min_tx_time} = $_[0]->{min_tx_block_height} = -1; return 0; });
$transaction_module->mock('coins_created', sub { $_[0]->{coins_created} //= @{$_[0]->in} ? 0 : sum0(map { $_->value } @{$_[0]->out}) });
$transaction_module->mock('serialize_coinbase', sub { "\x00" });
$transaction_module->mock('deserialize_coinbase', sub { unpack("C", shift->get(1)) });

my $block_module = Test::MockModule->new('QBitcoin::Block');
$block_module->mock('static_reward', sub { 0 });

blockchain_synced(1);

# The blocks of send_block() are FORCE_BLOCKS slots apart, each in a forced slot
sub forced_slot { GENESIS_TIME + $_[0] * BLOCK_INTERVAL * FORCE_BLOCKS }

# A peer block in any slot
sub send_block_at {
    my ($time, @block) = @_;
    my $block = make_block(@block);
    $block->time = $time;
    block_hash($block->hash);
    $connection->protocol->command("block");
    return $connection->protocol->cmd_block($block->serialize);
}

my %tx_name;
sub tx_names { join(",", map { $tx_name{$_->hash} // "?" } @_) }

# Each generated block gets its own hash; the reference is taken before mock()
my $generate = \&QBitcoin::Generate::_generate;
my $generate_module = Test::MockModule->new('QBitcoin::Generate');
my @generated; # [ timeslot, height, names of the transactions ]
my $block_num = 0;
$generate_module->mock('_generate', sub {
    my ($class, $timeslot, $height) = @_;
    block_hash("x" . ++$block_num);
    my $block = $generate->(@_);
    push @generated, [ $timeslot, $height, $block ? tx_names(@{$block->transactions}) : undef ];
    return $block;
});

sub contest {
    my ($level, $time) = @_;
    @generated = ();
    QBitcoin::Generate::Control->generate_level(undef);
    QBitcoin::Generate::Control->generate_level($level);
    return eval { QBitcoin::Generate->generate($time); 1 };
}

send_block(0, "a0", undef, 50, send_tx());
send_block(1, "a1", "a0", 100, send_tx());

# Lock by height. a2 [P] is the contested block, a3 [Q] is on top of it; the output of P is
# locked until height 3, so Q which spends it is valid in a3 and is not at height 2
my $p = send_tx(0, $last_tx, OP_3 . OP_CHECKLOCKTIMEVERIFY . OP_DROP . OP_TRUE);
my $q = send_tx();
@tx_name{$p->hash, $q->hash} = qw(P Q);
send_block(2, "a2", "a1", 101, $p);
send_block(3, "a3", "a2", 102, $q);
is(QBitcoin::Block->best_block->hash, "a3", "peer blocks a2 [P] and a3 [Q locked until height 3] are best");

is(tx_names(QBitcoin::Mempool->choose_for_block(0, forced_slot(2), QBitcoin::Block->best_block(1), 1, 1)), "P",
    "transaction of the block above locked until its height is not chosen for the contest block");
is(tx_names(QBitcoin::Mempool->choose_for_block(0, forced_slot(3), QBitcoin::Block->best_block(2), 1, 1)), "Q",
    "...and is chosen for a block at its own height");

ok(contest(2, forced_slot(3)), "contest of a2 does not die on our own block")
    or diag($@);
is(scalar(@generated), 2, "contest block and the block of the current slot are built");
is($generated[0]->[1], 2, "contest block is at the contested height");
is($generated[0]->[2], "P", "...with the transaction of the contested block only");
is(QBitcoin::Block->best_block(2)->hash, "x1", "contest block outweighs the contested branch");
is($generated[1]->[1], 3, "block of the current slot is on top of it");
is($generated[1]->[2], "Q", "...and takes the locked transaction, the lock is passed there");
is(QBitcoin::Block->best_block->hash, "x2", "...and is the best one");

# Lock by time. b4 [P] is contested, b5 [Q] is on top; the output of P is locked until the
# slot of b5, and the contest block is built in the slot of b4
my $prev_weight = QBitcoin::Block->best_block->weight;
$p = send_tx(0, $last_tx, op_pushdata(pack_int(forced_slot(5))) . OP_CHECKLOCKTIMEVERIFY . OP_DROP . OP_TRUE);
$q = send_tx();
@tx_name{$p->hash, $q->hash} = qw(P Q);
send_block(4, "b4", "x2", $prev_weight + 100, $p);
send_block(5, "b5", "b4", $prev_weight + 200, $q);
is(QBitcoin::Block->best_block->hash, "b5", "peer blocks b4 [P] and b5 [Q locked until its slot] are best");
is(tx_names(QBitcoin::Mempool->choose_for_block(0, forced_slot(4), QBitcoin::Block->best_block(3), 1, 1)), "P",
    "transaction of the block above locked until its time is not chosen for the contest block");
is(tx_names(QBitcoin::Mempool->choose_for_block(0, forced_slot(5), QBitcoin::Block->best_block(3), 1, 1)), "P,Q",
    "...and is chosen with its parent for a block in the slot of the lock");
ok(contest(4, forced_slot(5)), "contest of b4 does not die on our own block")
    or diag($@);
is($generated[0]->[0], forced_slot(4), "contest block is in the slot of the contested one");
is($generated[0]->[2], "P", "...with the transaction of the contested block only");
is(QBitcoin::Block->best_block->hash, "b5", "lighter contest block is dropped");

# Relative lock on a parent which gets into the same block. c6 [P] is contested, c7 [Q] is
# two slots later; Q spends the output of P under a relative lock of two slots. The contest
# block is built some slots later, where the lock counted from c6 is passed, but P is in
# the contest block itself there, and the lock counts from it
$prev_weight = QBitcoin::Block->best_block->weight;
$p = send_tx(0, $last_tx,
    op_pushdata(pack_int(QBitcoin::Script::QBT_SEQUENCE_LOCKTIME_TYPE_FLAG | 2)) . OP_CHECKSEQUENCEVERIFY . OP_DROP . OP_TRUE);
$q = send_tx();
@tx_name{$p->hash, $q->hash} = qw(P Q);
is(send_block_at(forced_slot(5) + 1 * BLOCK_INTERVAL, 6, "c6", "b5", $prev_weight + 100, $p), 0, "peer block c6 [P]");
is(send_block_at(forced_slot(5) + 3 * BLOCK_INTERVAL, 7, "c7", "c6", $prev_weight + 200, $q), 0,
    "peer block c7 [Q under a relative lock of two slots]");
is(QBitcoin::Block->best_block->hash, "c7", "...are best");
is(tx_names(QBitcoin::Mempool->choose_for_block(0, forced_slot(5) + 5 * BLOCK_INTERVAL, QBitcoin::Block->best_block(5), 1, 1)), "P",
    "transaction under a relative lock is not chosen for the block of its parent");
ok(contest(6, forced_slot(5) + 6 * BLOCK_INTERVAL), "contest of c6 does not die")
    or diag($@);
is($generated[0]->[0], forced_slot(5) + 5 * BLOCK_INTERVAL, "contest block is in the latest past slot");
is($generated[0]->[2], "P", "...with the parent only");
is(QBitcoin::Block->best_block->hash, "c7", "lighter contest block is dropped");

done_testing();
