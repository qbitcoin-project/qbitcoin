#! /usr/bin/env perl
use warnings;
use strict;

# A switch to another branch which fails after the old branch was unwound must leave the
# transactions of the old branch as they were. The stored ones lost their database id:
# the unwinding drops it (the rows are deleted when the branch is replaced), the revert
# did not return it, and the node died later, when the old levels were freed from memory.
# The branch here fails by a transaction which spends an output not confirmed in it: a block with
# a false weight is rejected before the unwinding (see test/reorg-claimed-weight.t).

use FindBin '$Bin';
use lib ("$Bin/../lib", "$Bin/lib");

use Test::More;
use Test::MockModule;
use QBitcoin::Test::ORM;
use QBitcoin::Test::BlockSerialize;
use QBitcoin::Test::MakeTx;
use QBitcoin::Test::Send qw(send_block send_raw_tx);
use QBitcoin::Const;
use QBitcoin::Config;
use QBitcoin::ProtocolState qw(blockchain_synced);
use QBitcoin::Protocol;
use QBitcoin::Block;
use QBitcoin::Transaction;

#$config->{debug} = 1;

my $protocol_module = Test::MockModule->new('QBitcoin::Protocol');
$protocol_module->mock('send_message', sub { 1 });
my $block_module = Test::MockModule->new('QBitcoin::Block');
$block_module->mock('static_reward', sub { 0 });
$config->{regtest} = 1;

blockchain_synced(1);

my @tx; # by the height of its block in the branch "a"

# Blocks a<height> with a transaction in each, stored as the main loop does it
sub grow {
    my ($name, @heights) = @_;
    foreach my $n (@heights) {
        QBitcoin::Block->store_blocks();
        my @block_tx;
        if ($name eq "a") {
            $tx[$n] = make_tx(undef, 0);
            send_raw_tx($tx[$n]);
            @block_tx = ($tx[$n]);
        }
        my $prev = QBitcoin::Block->best_block($n - 1);
        send_block($n, "$name$n", $prev->hash, $prev->weight + 100, @block_tx);
    }
    QBitcoin::Block->store_blocks();
}

sub cached { QBitcoin::Transaction->get($tx[$_[0]]->hash) }
sub stored { (QBitcoin::Transaction->fetch(hash => $tx[$_[0]]->hash))[0] }

sub check_reverted {
    my ($case, $tip, @heights) = @_;
    is(QBitcoin::Block->best_block->hash, "a$tip", "$case: the best branch is kept");
    is(QBitcoin::Block->best_weight, ($tip + 1) * 100, "$case: the best weight is kept");
    is(QBitcoin::Block->max_db_height, $tip, "$case: the blocks are still stored");
    foreach my $n (@heights) {
        my $tx = cached($n);
        ok($tx, "$case: transaction of block $n is in memory") or next;
        is($tx->block_height, $n, "$case: transaction of block $n is confirmed there again");
        is($tx->id, stored($n)->{id}, "$case: transaction of block $n has the id of its record");
    }
}

send_block(0, "a0", undef, 100);
grow("a", 1 .. 8);
# A transaction in the mempool and the one which spends it: a block with the second one only
# is correct by itself, and its branch fails when the block is added to the best branch
my $unconfirmed = make_tx(undef, 0);
send_raw_tx($unconfirmed);
my $spends_unconfirmed = make_tx($unconfirmed, 0);
send_raw_tx($spends_unconfirmed);
is(QBitcoin::Block->max_db_height, 8, "blocks stored");

# The fork is at a stored block which is still in memory
send_block(5, "b5", "a4", 100000, $spends_unconfirmed);
check_reverted("fork in memory", 8, 5 .. 8);
ok(eval { grow("a", 9 .. 16); 1 }, "fork in memory: the old levels are freed")
    or diag($@);
is(QBitcoin::Block->blockchain_height, 16, "fork in memory: the branch grows");
is(cached($_), undef, "fork in memory: transaction of block $_ is freed") foreach 5 .. 8;

# The fork is below the levels kept in memory: the unwinding loads the blocks from the database
cmp_ok(QBitcoin::Block->min_incore_height, ">", 8, "blocks 7 and 8 are not in memory");
send_block(8, "c8", "a7", 10_000_000, $spends_unconfirmed); # above any reorg penalty
check_reverted("fork below memory", 16, 8, 12, 16);
ok(eval { grow("a", 17 .. 26); 1 }, "fork below memory: the old levels are freed")
    or diag($@);
is(QBitcoin::Block->blockchain_height, 26, "fork below memory: the branch grows");
is(cached($_), undef, "fork below memory: transaction of block $_ is freed") foreach 8, 12, 16;

# A correct heavier branch from a stored block replaces the stored blocks:
# their transactions are not stored anymore, the ones it takes are stored again
my $base = QBitcoin::Block->best_block(22)->weight;
send_block(23, "d23", "a22", $base + 90, $tx[23]);
send_block($_, "d$_", "d" . ($_ - 1), $base + 90 + ($_ - 23) * 100) foreach 24 .. 26;
is(QBitcoin::Block->best_block->hash, "a26", "the other branch is lighter so far");
send_block(27, "d27", "d26", $base + 600);
is(QBitcoin::Block->best_block->hash, "d27", "switched to the heavier branch");
is(QBitcoin::Block->max_db_height, 22, "stored blocks of the old branch are deleted");
foreach my $n (24 .. 26) {
    my $tx = cached($n);
    ok($tx, "transaction of the old block $n is in the mempool") or next;
    is($tx->block_height, undef, "transaction of the old block $n is not confirmed");
    is($tx->id, undef, "transaction of the old block $n has no id");
    is(stored($n), undef, "transaction of the old block $n is not stored");
}
is(cached(23)->id, undef, "transaction taken by the new branch has no id until stored");
QBitcoin::Block->store_blocks();
is(stored(23)->{block_height}, 23, "transaction taken by the new branch is stored again");
is(cached(23)->id, stored(23)->{id}, "and has the id of its new record");
ok(eval { send_block(28, "d28", "d27", $base + 700, @tx[24 .. 26]); grow("d", 29 .. 36); 1 },
    "the new branch grows, the old levels are freed")
    or diag($@);
is(QBitcoin::Block->blockchain_height, 36, "height of the new branch");
is(stored($_)->{block_height}, 28, "transaction of the old block $_ is stored in the new branch") foreach 24 .. 26;

done_testing();
