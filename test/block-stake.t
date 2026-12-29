#! /usr/bin/env perl
use warnings;
use strict;

# A peer with FEATURE_BLOCK_STAKE sends the stake transaction of a block with the block, in the
# "block" and "blocks" messages, and gets our blocks the same way. The transaction is not
# requested then, and a block with all the other transactions known is received at once.
# - the transaction which came with a block is for this block only: it is checked for the block
#   when the block takes it, before the other transactions of the block are requested, and its
#   scripts are executed once for the data it signs there;
# - it is taken when the ancestor of the block is received, its inputs are known then;
#   a stake transaction with an unknown input makes the block incorrect;
# - a block which came with its stake transaction takes the place of the same pending block
#   which waits for the transaction;
# - a peer without the feature gets and sends the blocks as before.

use FindBin '$Bin';
use lib ("$Bin/../lib", "$Bin/lib");

use Test::More;
use Test::MockModule;
use List::Util qw(sum0);
use Cpanel::JSON::XS;
use QBitcoin::Test::ORM;
use QBitcoin::Test::BlockSerialize;
use QBitcoin::Test::MakeTx;
use QBitcoin::Test::Send qw(make_block send_block send_tx send_raw_tx $connection);
use QBitcoin::Const;
use QBitcoin::Config;
use QBitcoin::BlockchainParams;
use QBitcoin::Protocol;
use QBitcoin::Connection;
use QBitcoin::Peer;
use QBitcoin::Block;
use QBitcoin::Transaction;
use QBitcoin::ProtocolState qw(blockchain_synced skip_scripts);
use QBitcoin::Script::OpCodes qw(:OPCODES);
use Bitcoin::Serialized;

#$config->{debug} = 1;
$config->{regtest} = 1;

my @sent; # [ command, data, sender ]
my $protocol_module = Test::MockModule->new('QBitcoin::Protocol');
$protocol_module->mock('send_message', sub { push @sent, [ $_[1], $_[2], $_[0] ]; 1 });

my $stake_checks = 0; # how many times the scripts of a stake transaction were executed
my $transaction_module = Test::MockModule->new('QBitcoin::Transaction');
$transaction_module->mock('validate_coinbase', sub { 0 });
$transaction_module->mock('coins_created', sub { $_[0]->{coins_created} //= @{$_[0]->in} ? 0 : sum0(map { $_->value } @{$_[0]->out}) });
$transaction_module->mock('serialize_coinbase', sub { "\x00" });
$transaction_module->mock('deserialize_coinbase', sub { unpack("C", shift->get(1)) });
$transaction_module->mock('check_input_script', sub {
    $stake_checks++ if $_[0]->is_stake;
    return $transaction_module->original('check_input_script')->(@_);
});

my $block_module = Test::MockModule->new('QBitcoin::Block');
$block_module->mock('static_reward', sub { 0 });

# The first peer has the feature, the second one has not
$connection->protocol->protocol_features = QBitcoin::Protocol::FEATURE_BLOCK_STAKE();
my $peer2 = QBitcoin::Peer->new(type_id => PROTOCOL_QBITCOIN, ip => IPV6_V4_PREFIX . pack("C4", 127, 0, 0, 2));
my $connection2 = QBitcoin::Connection->new(state => STATE_CONNECTED, peer => $peer2);

# A block as a node sends it to the peer: with its stake transaction for a peer with the feature
sub block_data {
    my ($to, $block, $stake) = @_;
    my $data = $block->serialize;
    if ($to->protocol->block_stake) {
        $stake //= grep({ $_->is_stake } @{$block->transactions}) ? $block->transactions->[0] : undef;
        $data .= varstr($stake ? $stake->serialize : "");
    }
    return $data;
}

sub block_msg {
    my ($from, @block) = @_;
    my $block = make_block(@block);
    block_hash($block->hash);
    $from->protocol->command("block");
    return $from->protocol->cmd_block(block_data($from, $block));
}

sub blocks_msg {
    my ($from, @blocks) = @_;
    block_hash($_->hash) foreach @blocks;
    $from->protocol->command("blocks");
    return $from->protocol->cmd_blocks(pack("C", scalar(@blocks)) . join("", map { block_data($from, $_) } @blocks));
}

sub tx_msg {
    my ($from, $tx) = @_;
    $from->protocol->command("tx");
    return $from->protocol->cmd_tx($tx->serialize . "\x00" x 16);
}

sub received { scalar grep { QBitcoin::Block->block_pool($_) } @_ }

# The hash of a block of the chain "y": 32 bytes, as the requests of blocks have it
sub y_hash { sprintf("y%031u", $_[0]) }

sub requested_tx { map { $_->[1] } grep { $_->[0] eq "sendtx" } @sent }

# The blocks of a message sent by the node: [ block, serialized stake transaction ]
sub sent_blocks {
    my ($message, $with_stake) = @_;
    my $data = Bitcoin::Serialized->new($message->[1]);
    $data->get(1) if $message->[0] eq "blocks";
    my @blocks;
    while ($data->length) {
        my $block = decode_json($data->get_string);
        push @blocks, [ $block, $with_stake ? $data->get_string : undef ];
    }
    return @blocks;
}

blockchain_synced(1);

# height, hash, prev_hash, weight, $tx
my $coin  = send_tx(0, undef);
my $coin2 = send_tx(0, undef);
my $coin3 = send_tx(0, undef);
my $funds = send_tx(0, undef);
my $bad_coin = send_tx(0, undef, OP_0); # nothing can spend it
send_block(0, "a0", undef, 100, $coin, $coin2, $coin3, $funds, $bad_coin);
my $fee_tx = send_tx(1, $funds); # the reward of the blocks with the stake transaction
send_block(1, "x1", "a0", 1000, send_tx(0, undef));
# The stake transaction has no signature to check, so it fits any block;
# the blocks below are lighter than the best one and differ only by the declared weight
my $stake = make_tx($coin, -1);
my @txs = ($stake, $fee_tx);

@sent = ();
is(block_msg($connection, 1, "b1", "a0", 110, @txs), 0, "a block with its stake transaction");
is(received("b1"), 1, "...is received at once");
is(scalar(requested_tx()), 0, "nothing is requested for it");
is($stake_checks, 1, "the scripts of the stake transaction are checked once");
block_msg($connection, 1, "b2", "a0", 120, @txs);
is(received("b2"), 1, "another block with the same stake transaction is received as well");
is($stake_checks, 1, "the scripts are not executed again: the transaction signs the same data there");
tx_msg($connection, $stake);
is($stake_checks, 1, "the stake transaction sent alone checks nothing: no block waits for it");

# The other transactions of the block are requested, the stake transaction is not
my $stake3 = make_tx($coin3, -1);
my $unknown_tx = make_tx(undef, 0);
@sent = ();
$stake_checks = 0;
is(block_msg($connection, 2, "c2", "x1", 1030, $stake3, $fee_tx, $unknown_tx), 0, "a block with an unknown transaction");
is_deeply([ requested_tx() ], [ $unknown_tx->hash ], "only this transaction is requested");
ok(QBitcoin::Transaction->get($stake3->hash), "the stake transaction is taken");
is($stake_checks, 1, "...and checked for the block");
tx_msg($connection, $unknown_tx);
is(received("c2"), 1, "the block is received with the transaction");
is($stake_checks, 1, "the scripts are not executed again when the block is validated");

# A stake transaction which does not fit the block: the other transactions are not requested
my $unknown_tx2 = make_tx(undef, 0);
my $bad_stake = make_tx($bad_coin, -1);
@sent = ();
$stake_checks = 0;
is(block_msg($connection, 1, "h1", "a0", 135, $bad_stake, $fee_tx, $unknown_tx2), -1,
    "a block with a stake transaction which can not spend its input is incorrect");
is($stake_checks, 1, "the scripts of the transaction are checked");
is(scalar(requested_tx()), 0, "the unknown transaction of the block is not requested");
ok(scalar(grep { $_->[0] eq "reject" } @sent), "the peer is told about it");
ok(!QBitcoin::Block->pending_block("h1") && !received("h1"), "the block is not kept");
ok(!QBitcoin::Transaction->get($bad_stake->hash), "...and neither is its stake transaction");
# The same when the block waited for its ancestor
$bad_stake = make_tx($bad_coin, -1);
my $coin6 = make_tx(undef, 0);
@sent = ();
$stake_checks = 0;
is(block_msg($connection, 3, "i3", "i2", 310, $bad_stake, $fee_tx, $unknown_tx2), 0, "such a block with an unknown ancestor");
ok(QBitcoin::Block->pending_block("i3"), "...waits for the ancestor");
is($stake_checks, 0, "nothing is checked yet");
@sent = ();
block_msg($connection, 2, "i2", "x1", 1020, $coin6);
tx_msg($connection, $coin6);
is(received("i2"), 1, "the ancestor is received");
is($stake_checks, 1, "the scripts of the stake transaction are checked then");
ok(!QBitcoin::Block->pending_block("i3") && !received("i3"), "the block is dropped");
ok(!QBitcoin::Transaction->get($bad_stake->hash), "...with its stake transaction");
is_deeply([ requested_tx() ], [ $coin6->hash ], "its unknown transaction is not requested");
ok(scalar(grep { $_->[0] eq "reject" } @sent), "the peer is told about it");

# The scripts are executed again when the transaction signs other data: the locks they set are of the last check
my ($block_a, $block_b) = (make_block(1, "j1", "a0", 100, @txs), make_block(2, "j2", "x1", 100, @txs));
$stake->valid_for_block($block_b);
$stake_checks = 0;
$stake->valid_for_block($block_a) foreach 1, 2;
is($stake_checks, 1, "a stake transaction is checked once for a block");
$stake->valid_for_block($block_b);
is($stake->valid_for_block($block_a), 0, "it fits the block after it was checked for another one");
is($stake_checks, 3, "...with its scripts executed again");
# A check with no scripts executed is not a check of the scripts
skip_scripts(1);
$stake->valid_for_block($block_b);
skip_scripts(0);
$stake_checks = 0;
$stake->valid_for_block($block_a);
is($stake_checks, 1, "the scripts are executed after a check for another block which skipped them");
is($stake->block_sign_data, $block_a->sign_data, "...for the data of this block");

# The block waits for its ancestor: the input of its stake transaction is created there
my $coin4 = make_tx(undef, 0);
my $stake4 = make_tx($coin4, -1);
@sent = ();
is(block_msg($connection, 3, "d3", "d2", 300, $stake4, $fee_tx), 0, "a block with an unknown ancestor");
ok(!QBitcoin::Transaction->get($stake4->hash) && !QBitcoin::Transaction->has_pending($stake4->hash),
    "its stake transaction is not taken yet");
is(scalar(requested_tx()), 0, "and neither the transaction nor its input is requested");
block_msg($connection, 2, "d2", "x1", 1050, $coin4);
is(received("d2", "d3"), 0, "the ancestor waits for its transaction");
tx_msg($connection, $coin4);
is(received("d2", "d3"), 2, "both blocks are received when the ancestor is");

# A stake transaction with an unknown input
my $coin5 = make_tx(undef, 0);
my $stake5 = make_tx($coin5, -1);
@sent = ();
is(block_msg($connection, 1, "e1", "a0", 140, $stake5, $fee_tx), -1, "a block with an unknown input of its stake transaction is incorrect");
ok(!QBitcoin::Block->pending_block("e1") && !received("e1"), "the block is not kept");
ok(!QBitcoin::Transaction->has_pending($stake5->hash), "its stake transaction does not wait for the input");
is(scalar(requested_tx()), 0, "the input is not requested");
ok(scalar(grep { $_->[0] eq "reject" } @sent), "the peer is told about it");

# The transaction which came with the block must be its stake transaction
my $block = make_block(1, "f1", "a0", 150, @txs);
block_hash("f1");
$connection->protocol->command("block");
is($connection->protocol->cmd_block(block_data($connection, $block, $stake3)), -1,
    "a block with a stake transaction which is not its first transaction is refused");
is($connection->protocol->cmd_block(block_data($connection, $block, $fee_tx)), -1,
    "...and so is a block with a transaction which is not a stake");
is($connection->protocol->cmd_block($block->serialize . varint(1000) . $stake->serialize), -1,
    "...and with a wrong size of the transaction");
ok(!QBitcoin::Block->pending_block("f1") && !received("f1"), "the block is not kept");

# A peer without the feature sends the block alone, the stake transaction is requested from it
@sent = ();
is(block_msg($connection2, 2, "g1", "x1", 160, @txs), 0, "a block from a peer without the feature");
is_deeply([ requested_tx() ], [ $stake->hash ], "its stake transaction is requested");
is(received("g1"), 0, "the block waits for it");
# ...and the same block with its stake transaction takes the place of the pending one
$stake_checks = 0;
is(block_msg($connection, 2, "g1", "x1", 160, @txs), 0, "the same block with its stake transaction");
is(received("g1"), 1, "...is received");
is($stake_checks, 1, "the scripts are checked once");
tx_msg($connection2, $stake);
is($stake_checks, 1, "the requested stake transaction is for no block when it comes");

# A batch of blocks, each one with a stake transaction which spends the output of the previous one
my (@batch, @fee_txs, $prev_stake, $prev_fee_tx);
($prev_stake, $prev_fee_tx) = ($coin2, send_tx(0, undef));
send_block(2, y_hash(2), "x1", 1300, $prev_fee_tx);
foreach my $height (3 .. 7) {
    my $batch_stake = make_tx($prev_stake, -1);
    my $batch_fee_tx = make_tx($prev_fee_tx, 1);
    push @fee_txs, $batch_fee_tx;
    push @batch, make_block($height, y_hash($height), y_hash($height - 1), 1200 + $height * 100, $batch_stake, $batch_fee_tx);
    ($prev_stake, $prev_fee_tx) = ($batch_stake, $batch_fee_tx);
}
send_raw_tx($_) foreach @fee_txs[0 .. 2];
@sent = ();
$stake_checks = 0;
is(blocks_msg($connection, @batch), 0, "a batch of blocks with their stake transactions");
is(received(map { y_hash($_) } 3 .. 5), 3, "the blocks with all the transactions known are received at once");
is_deeply([ requested_tx() ], [ map { $_->hash } @fee_txs[3, 4] ], "the unknown transactions of the next ones are requested");
tx_msg($connection, $_) foreach @fee_txs[3, 4];
is(QBitcoin::Block->blockchain_height, 7, "the batch is connected");
is($stake_checks, 5, "the scripts of each stake transaction are checked once");

# Our blocks are sent with their stake transactions to a peer with the feature
my @heights = (3 .. 7);
foreach my $stored (0, 1) {
    if ($stored) {
        send_block($_, y_hash($_), y_hash($_ - 1), 1200 + $_ * 100, send_tx(0, undef)) foreach 8 .. 20;
        QBitcoin::Block->store_blocks();
        QBitcoin::Block->cleanup_old_blocks();
        cmp_ok(QBitcoin::Block->min_incore_height, '>', 7, "the blocks are stored");
        ok(!QBitcoin::Transaction->get($batch[-1]->transactions->[0]->hash), "their stake transactions are not in memory");
    }
    my $where = $stored ? "stored" : "loaded";
    @sent = ();
    $connection->protocol->command("sendblock");
    $connection->protocol->cmd_sendblock(y_hash(5));
    my ($sent_block) = sent_blocks($sent[0], 1);
    is($sent[0]->[0], "block", "a $where block is sent");
    is($sent_block->[1], $batch[2]->transactions->[0]->serialize, "...with its stake transaction");
    @sent = ();
    $connection->protocol->command("sendblock");
    $connection->protocol->cmd_sendblock(y_hash(2));
    ($sent_block) = sent_blocks($sent[0], 1);
    is($sent_block->[1], "", "a $where block without a stake transaction is sent without one");
    @sent = ();
    $connection2->protocol->command("sendblock");
    $connection2->protocol->cmd_sendblock(y_hash(5));
    ($sent_block) = sent_blocks($sent[0], 0);
    is($sent_block->[0]->{hash}, y_hash(5), "a peer without the feature gets the $where block alone");
    @sent = ();
    $connection->protocol->command("getblks");
    $connection->protocol->cmd_getblks(pack("Vv", 0, 1) . y_hash(2));
    my @sent_blocks = sent_blocks($sent[0], 1);
    is_deeply([ map { $_->[0]->{hash} } @sent_blocks[0 .. 4] ], [ map { y_hash($_) } @heights ], "$where blocks are sent in a batch");
    is_deeply([ map { $_->[1] } @sent_blocks[0 .. 4] ], [ map { $_->transactions->[0]->serialize } @batch ],
        "...each one with its stake transaction");
}

done_testing();
