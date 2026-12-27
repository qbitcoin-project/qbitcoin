#! /usr/bin/env perl
use warnings;
use strict;

# The locators of a batch request which are not in memory are taken from the database by the time
# index, the database does not read and sort the whole table of blocks for each request.

use FindBin '$Bin';
use lib ("$Bin/../lib", "$Bin/lib");

use Test::More;
use Test::MockModule;
use QBitcoin::Test::ORM;
use QBitcoin::Const;
use QBitcoin::Config;
use QBitcoin::BlockchainParams;
use QBitcoin::ORM qw(dbh);
use QBitcoin::Peer;
use QBitcoin::Connection;
use QBitcoin::Block;

$config->{regtest} = 1;

my @sent;
my $protocol_module = Test::MockModule->new('QBitcoin::Protocol');
$protocol_module->mock('send_message', sub { push @sent, [ @_[1,2] ]; 1 });

sub block_hash { sprintf("a%031u", $_[0]) } # 32 bytes, as locators are

my $top = 300;
foreach my $height (0 .. $top) {
    QBitcoin::Block->new(
        height      => $height,
        time        => GENESIS_TIME + $height * BLOCK_INTERVAL,
        hash        => block_hash($height),
        prev_hash   => $height ? block_hash($height - 1) : undef,
        merkle_root => "\x00" x 32,
        size        => 0,
        weight      => $height,
        upgraded    => 0,
        reward_fund => 0,
        min_fee     => 0,
    )->replace();
}

# The last INCORE_LEVELS blocks are in memory and not stored yet, as during a batch sync, so only a few locators are taken
# from the database: sqlite chooses the plan by the limit, the sort of the table is for a small one
my %incore = map { $_ => QBitcoin::Block->find(height => $_) } $top - INCORE_LEVELS + 1 .. $top;
$_->delete() foreach values %incore;
my $block_module = Test::MockModule->new('QBitcoin::Block');
$block_module->mock('blockchain_height', sub { $top });
$block_module->mock('best_block', sub { $incore{$_[1] // $top} });

my $peer = QBitcoin::Peer->new(type_id => PROTOCOL_QBITCOIN, ip => '127.0.0.1');
my $protocol = QBitcoin::Connection->new(peer => $peer, state => STATE_CONNECTED)->protocol;

# Collect the requests to the database made by request_blocks()
my @sql;
dbh->{Callbacks} = { prepare => sub { push @sql, $_[1]; return } };

sub locators {
    my (@args) = @_;
    @sent = ();
    $protocol->request_blocks(@args);
    is(scalar(@sent), 1, "one request is sent");
    is($sent[0]->[0], "getblks", "batch of blocks is requested");
    my (undef, $count) = unpack("Vv", $sent[0]->[1]);
    return map { substr($sent[0]->[1], 6 + $_ * 32, 32) } 0 .. $count - 1;
}

my @locators = locators();
is_deeply([ @locators[0 .. 9] ], [ map { block_hash($top - $_) } 0 .. 9 ], "the first locators are the last blocks");
is($locators[-1], block_hash(0), "the last locator is the genesis block");

@locators = locators(GENESIS_TIME + 100 * BLOCK_INTERVAL);
is_deeply([ @locators[0 .. 9] ], [ map { block_hash(100 - $_) } 0 .. 9 ], "locators before the requested time");

dbh->{Callbacks} = undef;
my @by_time = grep { /WHERE\s+`time`/ } @sql;
is(scalar(@by_time), 2, "blocks are searched by time");
foreach my $sql (@by_time) {
    my $plan = join("; ", map { $_->[3] } @{dbh->selectall_arrayref("EXPLAIN QUERY PLAN $sql", undef, time())});
    like($plan, qr/USING INDEX block_time/, "the time index is used");
    unlike($plan, qr/TEMP B-TREE/, "the blocks are not sorted");
}

done_testing();
