#! /usr/bin/env perl
use warnings;
use strict;

# The messages with bitcoin headers and their requests carry a number of records.
# A peer must not be able to make the node do the work for more records than an honest
# sender puts into one message:
# - btcgethdrs: at most MAX_BTC_LOCATORS locators, looked up with one query
# - btcheaders, headers: at most MAX_BTC_HEADERS headers, stored in one database transaction;
#   the first header which is not accepted ends the message, and the missed headers
#   are requested once per message, not once per header
# - inv: at most MAX_INV_SIZE records, the announced blocks are looked up in batches
#   and the unknown ones are requested with one getdata

use FindBin '$Bin';
use lib ("$Bin/../lib", "$Bin/lib");

use Test::More;
use QBitcoin::Test::ORM qw(dbh);
use QBitcoin::Const;
use QBitcoin::Config;
use QBitcoin::BlockchainParams;
use QBitcoin::Crypto qw(hash256);
use QBitcoin::ORM::Transaction;
use QBitcoin::Peer;
use QBitcoin::Connection;
use Bitcoin::Serialized;
use Bitcoin::Block;

plan skip_all => "No btc upgrade in this blockchain" if !UPGRADE_POW || UPGRADE_FINISHED;

$config->{regtest} = 1;

use constant {
    BITS      => 0x1fffffff, # the lowest difficulty the header validation accepts, about 256 hashes for a header
    MSG_TX    => 1,
    MSG_BLOCK => 2,
};

my $qbt_peer = QBitcoin::Peer->new(type_id => PROTOCOL_QBITCOIN, ip => IPV6_V4_PREFIX . pack("C4", 127, 0, 0, 1));
my $qbt = QBitcoin::Connection->new(state => STATE_CONNECTED, peer => $qbt_peer);
my $btc_peer = QBitcoin::Peer->new(type_id => PROTOCOL_BITCOIN, ip => IPV6_V4_PREFIX . pack("C4", 127, 0, 0, 2));
my $btc = QBitcoin::Connection->new(state => STATE_CONNECTED, peer => $btc_peer);

# Count the database queries for btc blocks and the commits
my ($queries, $commits) = (0, 0);
{
    no warnings 'redefine';
    my $fetch = \&Bitcoin::Block::fetch;
    *Bitcoin::Block::fetch = sub { $queries++; goto &$fetch };
    my $commit = \&QBitcoin::ORM::Transaction::commit;
    *QBitcoin::ORM::Transaction::commit = sub { $commits++; goto &$commit };
}

# Returns the serialized header and its hash
sub mine {
    my ($prev_hash, $seed) = @_;
    my $merkle_root = hash256($seed);
    for (my $nonce = 0;; $nonce++) {
        my $header = pack("Va32a32VVV", 2, $prev_hash, $merkle_root, 1600000000, BITS, $nonce);
        my $hash = hash256($header);
        # the same check as Bitcoin::Block::validate does, without its warning for each failed attempt
        next if substr($hash, -1) ne "\x00";
        next if unpack("V", substr($hash, -5, 4)) >= (BITS & 0xffffff) * 256;
        return ($header, $hash);
    }
}

sub chain {
    my ($prev_hash, $seed, $count) = @_;
    my (@headers, @hashes);
    foreach my $n (1 .. $count) {
        my ($header, $hash) = mine($prev_hash, "$seed $n");
        push @headers, $header;
        push @hashes, $hash;
        $prev_hash = $hash;
    }
    return (\@headers, \@hashes);
}

# Calls the handler of the command, returns its result and the messages it has sent: ([ command, payload ], ...)
sub call {
    my ($connection, $command, $payload) = @_;
    $connection->sendbuf = "";
    ($queries, $commits) = (0, 0);
    my $protocol = $connection->protocol;
    $protocol->command($command);
    my $func = "cmd_$command";
    my $res = $protocol->$func($payload);
    my @sent;
    my $buf = $connection->sendbuf;
    while (length($buf) >= 24) {
        my ($cmd, $length) = unpack("x4 Z12 V", $buf);
        push @sent, [ $cmd, substr($buf, 24, $length) ];
        substr($buf, 0, 24 + $length, "");
    }
    return ($res, @sent);
}

sub sent_count {
    my ($command, @sent) = @_;
    return scalar grep { $_->[0] eq $command } @sent;
}

sub stored {
    my ($hash) = @_;
    my ($block) = Bitcoin::Block->find(hash => $hash);
    return $block;
}

sub stored_count {
    my ($count) = dbh->selectrow_array("SELECT COUNT(*) FROM `" . Bitcoin::Block->TABLE . "`");
    return $count;
}

sub getheaders {
    my ($count, @hashes) = @_;
    return pack("V", 1) . varint($count) . join("", @hashes) . ZERO_HASH;
}

# The hash of the first header in the "btcheaders" answer
sub first_header {
    my (@sent) = @_;
    my ($answer) = grep { $_->[0] eq "btcheaders" } @sent
        or return undef;
    my $data = Bitcoin::Serialized->new($answer->[1]);
    $data->get_varint() or return "";
    return hash256($data->get(80));
}

my ($best, $best_hash) = chain(ZERO_HASH, "best", 50); # heights 0 .. 49
my ($orphan) = mine(hash256("unknown block"), "orphan");
my @unknown = map { hash256("unknown $_") } 1 .. 1200;

subtest "btcheaders: a chain of headers" => sub {
    my ($res, @sent) = call($qbt, "btcheaders", varint(scalar @$best) . join("", @$best));
    is($res, 0, "accepted");
    is(stored_count(), scalar(@$best), "all headers are stored");
    is(stored($best_hash->[-1])->height, $#$best, "height of the last one");
    is($commits, 1, "one database transaction for the message");
    is(sent_count("btcgethdrs", @sent), 1, "next headers are requested once");
};

$qbt->protocol->syncing(0);
$btc->protocol->syncing(0);

subtest "btcheaders: more headers than a peer sends" => sub {
    my $count = QBitcoin::Protocol::BTC::MAX_BTC_HEADERS() + 1;
    my $stored = stored_count();
    my ($res, @sent) = call($qbt, "btcheaders", varint($count) . $orphan x $count);
    is($res, -1, "rejected");
    is(sent_count("reject", @sent), 1, "reject is sent");
    is(sent_count("btcgethdrs", @sent), 0, "nothing is requested");
    is($queries, 0, "no database queries");
    is(stored_count(), $stored, "nothing is stored");
};

subtest "btcheaders: orphan headers" => sub {
    my ($res, @sent) = call($qbt, "btcheaders", varint(1) . $orphan);
    is($res, 0, "one orphan header is accepted");
    is(sent_count("btcgethdrs", @sent), 1, "missed headers are requested once");
    my $queries_for_one = $queries;

    ($res, @sent) = call($qbt, "btcheaders", varint(100) . $orphan x 100);
    is($res, 0, "100 orphan headers are accepted");
    is(sent_count("btcgethdrs", @sent), 1, "missed headers are requested once per message");
    is($queries, $queries_for_one, "database queries do not depend on the number of headers");
};

subtest "btcheaders: an orphan header in the middle" => sub {
    my ($next, $next_hash) = chain($best_hash->[-1], "next", 3);
    my $stored = stored_count();
    my ($res, @sent) = call($qbt, "btcheaders", varint(4) . $next->[0] . $next->[1] . $orphan . $next->[2]);
    is($res, 0, "accepted");
    ok(stored($next_hash->[1]), "the headers before the orphan are stored");
    is(stored_count(), $stored + 2, "the headers after the orphan are not processed");
    is($commits, 1, "one database transaction for the message");
    is(sent_count("btcgethdrs", @sent), 1, "missed headers are requested once");
    push @$best, @$next[0, 1];
    push @$best_hash, @$next_hash[0, 1];
};

subtest "btcblockhdr: an orphan header" => sub {
    my ($res, @sent) = call($qbt, "btcblockhdr", $orphan);
    is($res, 0, "accepted");
    is(sent_count("btcgethdrs", @sent), 1, "missed headers are requested once");
};

# A header of a side branch: it is stored without a height
my ($side, $side_hash) = chain($best_hash->[0], "side", 1);
{
    my ($res) = call($qbt, "btcheaders", varint(1) . $side->[0]);
    is($res, 0, "side branch header is accepted");
    my $block = stored($side_hash->[0]);
    ok($block && !defined($block->height), "side branch header is stored without a height");
}

subtest "btcgethdrs" => sub {
    my $max = QBitcoin::Protocol::BTC::MAX_BTC_LOCATORS();
    my ($res, @sent) = call($qbt, "btcgethdrs", getheaders($max + 1, @unknown[0 .. $max]));
    is($res, -1, "more locators than a peer sends are rejected");
    is(sent_count("reject", @sent), 1, "reject is sent");
    is(sent_count("btcheaders", @sent), 0, "no answer");
    is($queries, 0, "no database queries");

    ($res, @sent) = call($qbt, "btcgethdrs", getheaders($max, @unknown[0 .. $max-2], $best_hash->[10]));
    is($res, 0, "the largest list of locators is accepted");
    is(first_header(@sent), $best_hash->[11], "answer starts after the known locator");
    cmp_ok($queries, '<=', 2, "one query for the locators and one for the answer");

    ($res, @sent) = call($qbt, "btcgethdrs", getheaders(3, $best_hash->[20], $unknown[0], $best_hash->[5]));
    is(first_header(@sent), $best_hash->[21], "answer starts after the highest known locator");

    ($res, @sent) = call($qbt, "btcgethdrs", getheaders(2, $side_hash->[0], $best_hash->[5]));
    is(first_header(@sent), $best_hash->[6], "a locator out of the best branch is skipped");

    # A node may send the number of the locators with the stop hash counted
    ($res, @sent) = call($qbt, "btcgethdrs", getheaders(2, $best_hash->[7]));
    is($res, 0, "the number of locators greater by one is accepted");
    is(first_header(@sent), $best_hash->[8], "and answered");

    ($res, @sent) = call($qbt, "btcgethdrs", getheaders(1, $unknown[0], $best_hash->[7]));
    is(first_header(@sent), $best_hash->[0], "hashes over the declared number are not locators");

    ($res, @sent) = call($qbt, "btcgethdrs", getheaders(0));
    is(first_header(@sent), $best_hash->[0], "no locators: answer from the first block");
};

subtest "headers from a btc node" => sub {
    my $count = Bitcoin::Protocol::MAX_BTC_HEADERS() + 1;
    my $stored = stored_count();
    my ($res, @sent) = call($btc, "headers", varint($count) . "$orphan\x00" x $count);
    is($res, -1, "more headers than a node sends are rejected");
    is(sent_count("reject", @sent), 1, "reject is sent");
    is(sent_count("getheaders", @sent), 0, "nothing is requested");
    is($queries, 0, "no database queries");

    ($res, @sent) = call($btc, "headers", varint(100) . "$orphan\x00" x 100);
    is($res, 0, "100 orphan headers are accepted");
    is(sent_count("getheaders", @sent), 1, "missed headers are requested once per message");
    cmp_ok($queries, '<=', 5, "database queries do not depend on the number of headers");

    my ($next, $next_hash) = chain($best_hash->[-1], "from btc node", 10);
    ($res, @sent) = call($btc, "headers", varint(10) . join("", map { "$_\x00" } @$next));
    is($res, 0, "a chain of headers is accepted");
    is(stored_count(), $stored + 10, "all headers are stored");
    is(stored($next_hash->[-1])->height, @$best + 9, "height of the last one");
    is($commits, 1, "one database transaction for the message");
    is(sent_count("getheaders", @sent), 1, "next headers are requested once");
    push @$best, @$next;
    push @$best_hash, @$next_hash;
};

# The locators of a headers request. It is parsed strictly, as a bitcoin node does: the version, the number
# of the locators, the locators and the stop hash which is not counted; a request with another length is ignored there
sub request_locators {
    my ($command, @sent) = @_;
    my ($request) = grep { $_->[0] eq $command } @sent
        or return "no request";
    my $data = Bitcoin::Serialized->new($request->[1]);
    $data->get(4);
    my $count = $data->get_varint();
    $data->length == 32 * ($count + 1)
        or return "$count locators and the stop hash in " . $data->length . " bytes";
    my @locators = map { $data->get(32) } 1 .. $count;
    $data->get(32) eq ZERO_HASH
        or return "incorrect stop hash";
    return [ map { unpack("H*", $_) } @locators ];
}

subtest "request after a full message of known headers" => sub {
    foreach my $case ([ $qbt, "btcheaders", "btcgethdrs", "" ], [ $btc, "headers", "getheaders", "\x00" ]) {
        my ($connection, $command, $request, $tx_num) = @$case;
        my $count = $connection->protocol->MAX_BTC_HEADERS;
        my $known = varint($count) . ($best->[1] . $tx_num) x ($count - 1);

        my ($res, @sent) = call($connection, $command, $known . $side->[0] . $tx_num);
        is($res, 0, "$command: the last header is out of the best branch");
        is_deeply(request_locators($request, @sent), [ map { unpack("H*", $_) } $side_hash->[0], $best_hash->[0] ],
            "$request with this header and its previous one");

        ($res, @sent) = call($connection, $command, $known . $best->[1] . $tx_num);
        is($res, 0, "$command: the last header is in the best branch");
        is_deeply(request_locators($request, @sent), [ unpack("H*", $best_hash->[1]) ], "$request with this header");
    }
};

subtest "inv from a btc node" => sub {
    my $count = Bitcoin::Protocol::MAX_INV_SIZE() + 1;
    my ($res, @sent) = call($btc, "inv", varint($count) . pack("Va32", MSG_TX, $unknown[0]) x $count);
    is($res, -1, "more records than a node sends are rejected");
    is(sent_count("reject", @sent), 1, "reject is sent");

    # 1200 announced blocks, each 20th is known, and a transaction after each block
    my @announced = @unknown;
    $announced[$_ * 20] = $best_hash->[$_] foreach 0 .. 59;
    my %known = map { $_ => 1 } @$best_hash;
    my @expect = grep { !$known{$_} } @announced;
    my $inv = join("", map { pack("Va32", MSG_BLOCK, $_) . pack("Va32", MSG_TX, $_) } @announced);
    ($res, @sent) = call($btc, "inv", varint(2 * @announced) . $inv);
    is($res, 0, "accepted");
    cmp_ok($queries, '<=', 3, "announced blocks are looked up in batches");
    is(scalar(@sent), 1, "one message is sent");
    is($sent[0]->[0], "getdata", "it is getdata");
    is($sent[0]->[1], varint(scalar @expect) . join("", map { pack("Va32", MSG_BLOCK, $_) } @expect),
        "for the unknown blocks, in the announced order");

    ($res, @sent) = call($btc, "inv", varint(3) . join("", map { pack("Va32", MSG_BLOCK, $_) } @$best_hash[1 .. 3]));
    is($res, 0, "known blocks are accepted");
    is(scalar(@sent), 0, "and nothing is requested");
};

subtest "block from a btc node: an orphan" => sub {
    my ($res, @sent) = call($btc, "block", $orphan . varint(0));
    is($res, 0, "accepted");
    is(sent_count("getheaders", @sent), 1, "missed headers are requested once");

    $btc->protocol->syncing(1);
    ($res, @sent) = call($btc, "block", $orphan . varint(0));
    is($res, 0, "accepted while syncing");
    is(sent_count("getheaders", @sent), 0, "nothing more is requested while the headers are being received");
    $btc->protocol->syncing(0);
};

done_testing();
