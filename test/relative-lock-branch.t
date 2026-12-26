#! /usr/bin/env perl
use warnings;
use strict;
use feature 'state';

use FindBin '$Bin';
use lib ("$Bin/../lib", "$Bin/lib");

use Test::More;
use Test::MockModule;
use List::Util qw(sum0);
use QBitcoin::Const;
BEGIN { no warnings 'redefine'; *QBitcoin::Const::MAX_EMPTY_TX_IN_BLOCK = sub () { 100 } };
use QBitcoin::Test::ORM;
use QBitcoin::Test::BlockSerialize;
use QBitcoin::Test::Send qw(send_block send_tx);
use QBitcoin::Config;
use QBitcoin::BlockchainParams;
use QBitcoin::Protocol;
use QBitcoin::Block;
use QBitcoin::Transaction;
use QBitcoin::ProtocolState qw(blockchain_synced);
use QBitcoin::Script qw(op_pushdata);
use QBitcoin::Script::OpCodes qw(:OPCODES);

#$config->{debug} = 1;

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

# A lock relative to the confirmation of an input is counted by the branch of the block,
# whatever branch is the best one when the block is received.
# The blocks of the test are FORCE_BLOCKS timeslots apart: one block is FORCE_BLOCKS units of the lock by time.

sub lock_blocks { op_pushdata(pack("C", $_[0])) . OP_CHECKSEQUENCEVERIFY . OP_DROP . OP_TRUE }
sub lock_time   { op_pushdata(pack("V", QBitcoin::Script::QBT_SEQUENCE_LOCKTIME_TYPE_FLAG | $_[0])) . OP_CHECKSEQUENCEVERIFY . OP_DROP . OP_TRUE }

sub best { QBitcoin::Block->best_block->hash }
sub confirmed_at { my $tx = QBitcoin::Transaction->get_by_hash($_[0]->hash); $tx && $tx->block_height }
sub kept { QBitcoin::Transaction->get($_[0]->hash) }
sub block_time { GENESIS_TIME + $_[0] * BLOCK_INTERVAL * FORCE_BLOCKS }

# height, hash, prev_hash, weight, $tx
send_block(0, "a0", undef, 50, send_tx());
send_block(1, "a1", "a0", 100, send_tx());
send_block(2, "a2", "a1", 200, send_tx(0, undef));
send_block(3, "a3", "a2", 300, send_tx(0, undef));

# 1. The outputs are confirmed in a side branch only and spent there
my $tx_blocks1 = send_tx(0, undef, lock_blocks(1));
my $spend_blocks1 = send_tx(0, $tx_blocks1);
my $tx_time1 = send_tx(0, undef, lock_time(FORCE_BLOCKS));
my $spend_time1 = send_tx(0, $tx_time1);
send_block(2, "b2", "a1", 150, $tx_blocks1, $tx_time1);
is(best(), "a3", "side branch with the locked outputs is lighter");
send_block(3, "b3", "b2", 400, $spend_blocks1, $spend_time1);
is(best(), "b3", "side branch became the best: the locks are expired in it");
is(confirmed_at($spend_blocks1), 3, "spend of the output locked by height confirmed");
is(confirmed_at($spend_time1), 3, "spend of the output locked by time confirmed");

# 2. A lock is counted from the block of the side branch which confirmed the output, some levels below
my $tx_blocks3 = send_tx(0, undef, lock_blocks(3));
my $spend_blocks3 = send_tx(0, $tx_blocks3);
my $tx_time3 = send_tx(0, undef, lock_time(3*FORCE_BLOCKS));
my $spend_time3 = send_tx(0, $tx_time3);
send_block($_, "b$_", "b" . ($_-1), $_*100 + 100, send_tx(0, undef)) foreach 4 .. 7;
send_block(4, "s4", "b3", 450, $tx_blocks3, $tx_time3);
send_block(5, "s5", "s4", 460, send_tx(0, undef));
is(best(), "b7", "side branch with the locked outputs is lighter");
send_block(6, "e6", "s5", 900, $spend_blocks3);
is(best(), "b7", "lock of 3 blocks is not expired 2 blocks after");
send_block(6, "f6", "s5", 900, $spend_time3);
is(best(), "b7", "lock of 3 block intervals is not expired 2 blocks after");
send_block(6, "s6", "s5", 470, send_tx(0, undef));
send_block(7, "s7", "s6", 900, $spend_blocks3, $spend_time3);
is(best(), "s7", "the locks are expired 3 blocks after");

# 3. The outputs are confirmed in the best branch earlier than in the branch of the block
my $tx_early = send_tx(0, undef, lock_blocks(2));
my $spend_early = send_tx(0, $tx_early);
my $tx_early_time = send_tx(0, undef, lock_time(2*FORCE_BLOCKS));
my $spend_early_time = send_tx(0, $tx_early_time);
send_block(8, "s8", "s7", 1000, $tx_early, $tx_early_time);
send_block(9, "s9", "s8", 1100, send_tx(0, undef));
send_block(8, "c8", "s7", 950, send_tx(0, undef));
send_block(9, "c9", "c8", 1050, $tx_early, $tx_early_time);
is(best(), "s9", "the outputs are confirmed at height 8 in the best branch and at height 9 in the side one");
# The locks kept in the transactions are counted by the best branch: for the next block of it
is(kept($spend_early)->min_tx_block_height, 10, "the lock by height is counted by the best branch");
is(kept($spend_early_time)->min_tx_time, block_time(10), "the lock by time is counted by the best branch");
send_block(10, "c10", "c9", 5000, $spend_early);
is(best(), "s9", "lock by height expired by the best branch is not expired by the branch of the block");
ok(!QBitcoin::Block->block_pool("c10"), "the block is rejected when received");
send_block(10, "h10", "c9", 5000, $spend_early_time);
is(best(), "s9", "lock by time expired by the best branch is not expired by the branch of the block");
ok(!QBitcoin::Block->block_pool("h10"), "the block is rejected when received");

# 4. The locks counted for a block are not kept, the kept ones follow the best branch
is(kept($spend_early)->min_tx_block_height, 10, "the kept lock by height is not changed by a block of another branch");
is(kept($spend_early_time)->min_tx_time, block_time(10), "the kept lock by time is not changed by a block of another branch");
send_block(10, "g10", "c9", 5000, send_tx(0, undef));
is(best(), "g10", "the other branch is the best");
is(kept($spend_early)->min_tx_block_height, 11, "the kept lock by height follows the best branch");
is(kept($spend_early_time)->min_tx_time, block_time(11), "the kept lock by time follows the best branch");
send_block(11, "g11", "g10", 5100, $spend_early, $spend_early_time);
is(best(), "g11", "the locks expired there one block later");

# 5. The output is confirmed in the best branch above the fork, the branch of the block has no it:
# the block is rejected when it is received, not when its branch becomes the best
my $tx_other = send_tx(0, undef, lock_blocks(1));
my $spend_other = send_tx(0, $tx_other);
send_block(12, "g12", "g11", 5200, $tx_other);
send_block(13, "g13", "g12", 5300, send_tx(0, undef));
send_block(14, "g14", "g13", 5400, send_tx(0, undef));
send_block(12, "d12", "g11", 5250, send_tx(0, undef));
send_block(13, "d13", "d12", 5280, send_tx(0, undef));
ok(QBitcoin::Block->block_pool("d13"), "a block of the side branch is kept");
send_block(14, "d14", "d13", 5290, $spend_other);
ok(!QBitcoin::Block->block_pool("d14"), "a block with the output not confirmed in its branch is rejected when received");
is(best(), "g14", "the best branch is not changed");

done_testing();
