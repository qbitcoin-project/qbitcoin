#! /usr/bin/env perl
use warnings;
use strict;
use feature 'state';

# The proof of a btc transaction (an upgrade) rests on the work of the btc headers above its block.
# A header is accepted only by the rules of bitcoin for its place in the chain, so that the sender
# does not choose how much work a header costs and which time it shows:
# - bits are the bits of the previous header inside a period of 2016 blocks,
#   and are counted from the time the period took at its border
# - the time is above the median of the last 11 headers and not more than 2 hours ahead of the clock
# - testnet (testnet4, BIP94): the minimal difficulty for a block later than 20 minutes after the previous
#   one, the difficulty of a period counted from its first block, the time of the first block of a period
# - a checkpoint: a branch has the block of the checkpoint at its height, and no branch starts below it
#   once the block is known
# A header refused by the rules is not requested again.

use FindBin '$Bin';
use lib ("$Bin/../lib", "$Bin/lib");

use Test::More;
use QBitcoin::Test::ORM qw(dbh);
use QBitcoin::Const;
use QBitcoin::Config;
use QBitcoin::BlockchainParams;
use QBitcoin::Crypto qw(hash256);
use QBitcoin::Peer;
use QBitcoin::Connection;
use Bitcoin::Serialized;
use Bitcoin::Block;

plan skip_all => "No btc upgrade in this blockchain" if !UPGRADE_POW || UPGRADE_FINISHED;

use constant {
    LIMIT    => 0x1d00ffff,
    INTERVAL => 2016,
    TIMESPAN => 14*24*3600,
};

# The chains of the test start from their own genesis block, and the rules are chosen here,
# not by the genesis block of the blockchain of this coin
our $rules = {};
{
    no warnings 'redefine';
    *Bitcoin::Block::genesis_hash = sub () { undef };
    *Bitcoin::Block::rules = sub { $rules };
}

my $peer = QBitcoin::Peer->new(type_id => PROTOCOL_QBITCOIN, ip => IPV6_V4_PREFIX . pack("C4", 127, 0, 0, 1));
my $connection = QBitcoin::Connection->new(state => STATE_CONNECTED, peer => $peer);
my $protocol = $connection->protocol;
$protocol->command("btcheaders");
$protocol->syncing(0);

my $now = time();

# A header after the block $prev (the genesis if there is none); the hash is not the hash of the header:
# the work of a header is checked by Bitcoin::Block::validate, not here
sub header {
    my ($prev, %args) = @_;
    state $num = 0;
    return Bitcoin::Block->new(
        hash        => hash256("header " . ++$num),
        prev_hash   => $prev ? $prev->hash : ZERO_HASH,
        bits        => $args{bits} // ($prev ? $prev->bits : LIMIT),
        time        => $args{time} // $prev->time + 600,
        nonce       => 0,
        version     => 2,
        scanned     => 1,
        merkle_root => ZERO_HASH,
    );
}

# The block if it is accepted, undef if its previous block is unknown, 0 if it is refused
sub send_header {
    my ($block) = @_;
    $connection->sendbuf = "";
    my $res = $protocol->process_btc_block($block);
    $block->create() if $res;
    return $res;
}

sub accept_header {
    my $block = header(@_);
    send_header($block) or die "Header at " . $block->time . " is not accepted\n";
    return $block;
}

# The reason of the refuse by the rules counted from the stored chain
sub reason {
    my ($prev, $block) = @_;
    my ($stored) = Bitcoin::Block->find(hash => $prev->hash);
    return $block->check_rules($stored->rules_context);
}

sub refused_ok {
    my ($prev, $block, $reason, $name) = @_;
    is(reason($prev, $block), $reason, "$name: $reason");
    my $res = send_header($block);
    ok(defined($res) && !$res, "$name: refused");
    ok(!Bitcoin::Block->find(hash => $block->hash), "$name: not stored");
}

sub accepted_ok {
    my ($prev, $block, $name) = @_;
    is(reason($prev, $block), undef, "$name: fits the rules");
    ok(send_header($block), "$name: accepted");
    return $block;
}

sub best_height {
    my ($best) = Bitcoin::Block->find(-sortby => 'height DESC', -limit => 1);
    return $best->height;
}

# The same work divided by $times
sub easier {
    my ($bits, $times) = @_;
    return Bitcoin::Block::target_to_bits(Bitcoin::Block::bits_to_target($bits) * $times);
}

sub new_chain {
    my (%genesis) = @_;
    dbh->do("DELETE FROM `" . Bitcoin::Block->TABLE . "`");
    return accept_header(undef, %genesis);
}

# Returns the last block
sub extend {
    my ($block, $count, %args) = @_;
    $block = accept_header($block, %args) foreach 1 .. $count;
    return $block;
}

sub messages {
    my @sent;
    my $buf = $connection->sendbuf;
    while (length($buf) >= 24) {
        my ($cmd, $length) = unpack("x4 Z12 V", $buf);
        push @sent, $cmd;
        substr($buf, 0, 24 + $length, "");
    }
    return @sent;
}

subtest "bits of the first block of a period" => sub {
    # Vectors of the bitcoin core tests (pow_tests.cpp): time of the first and of the last block, bits of the last, result
    my @vectors = (
        [ 1261130161, 1262152739, 0x1d00ffff, 0x1d00d86a, "the first change of the difficulty" ],
        [ 1231006505, 1233061996, 0x1d00ffff, 0x1d00ffff, "not below the minimal difficulty" ],
        [ 1279008237, 1279297671, 0x1c05a3f4, 0x1c0168fd, "not more than 4 times harder" ],
        [ 1263163443, 1269211443, 0x1c387f6f, 0x1d00e1fd, "not more than 4 times easier" ],
        # blocks 979776 and 981791 of bitcoin, bits of the block 981792
        [ 1797059800, 1798345860, 0x17021709, 0x170238da, "a period of december 2026" ],
    );
    foreach my $vector (@vectors) {
        my ($first_time, $last_time, $bits, $expect, $name) = @$vector;
        is(sprintf("%08x", Bitcoin::Block->retarget_bits($first_time, $bits, $last_time, $bits)), sprintf("%08x", $expect), $name);
    }
    foreach my $bits (0x1d00ffff, 0x1702c4e4, 0x1b0404cb, 0x03123456, 0x04008000) {
        is(Bitcoin::Block::target_to_bits(Bitcoin::Block::bits_to_target($bits)), $bits, sprintf("bits %08x and back", $bits));
    }
};

subtest "a chain of falling difficulty on the best block" => sub {
    my $bits = 0x1b0404cb;
    my $tip = extend(new_chain(bits => $bits, time => $now - 2*86400), 12);
    is(best_height(), 12, "the chain");
    # Each next pair of headers 4 times easier, the time in the past: seven confirmations
    # for less than the work of one block, and no delay for the time of the last one
    my $median = $tip->time - 5*600;
    my $fake1 = header($tip, bits => easier($bits, 4), time => $median + 1);
    refused_ok($tip, $fake1, "bad-diffbits", "4 times easier");
    is_deeply([ messages() ], [ "reject" ], "the peer is answered with reject");
    my $fake2 = header($fake1, bits => easier($bits, 4), time => $median + 2);
    is(send_header($fake2), undef, "nothing to build the next one on");
    refused_ok($tip, header($tip, bits => easier($bits, 1.0001) + 1), "bad-diffbits", "a bit easier");
    refused_ok($tip, header($tip, bits => 0x1b0404ca), "bad-diffbits", "harder");
    is(best_height(), 12, "the best block is the same");
    accepted_ok($tip, header($tip), "the same bits");
    is(best_height(), 13, "the best block");
};

subtest "time of a header" => sub {
    my $tip = extend(new_chain(time => $now - 86400), 12);
    my $median = $tip->time - 5*600;
    refused_ok($tip, header($tip, time => $median), "time-too-old", "the median of the last 11");
    is_deeply([ messages() ], [ "reject" ], "the peer is answered with reject");
    refused_ok($tip, header($tip, time => $now + 2*3600 + 60), "time-too-new", "more than 2 hours ahead");
    is_deeply([ messages() ], [], "no reject for a header from the future");
    accepted_ok($tip, header($tip, time => $median + 1), "above the median");
    my $side = accepted_ok($tip, header($tip, time => $now + 2*3600 - 60), "less than 2 hours ahead");
    # The second of the two is a side branch, its blocks have no height. The median is counted by the branch:
    # with the block of the best branch at this place it would be lower
    ok(!defined(Bitcoin::Block->find(hash => $side->hash)->height), "it is a side branch")
        or return;
    my $side_median = $tip->time - 4*600;
    refused_ok($side, header($side, time => $side_median), "time-too-old", "the median of the side branch");
    accepted_ok($side, header($side, time => $side_median + 1), "above the median of the side branch");
    # Fewer than 11 blocks from the genesis
    my $genesis = new_chain(time => $now - 86400);
    my $second = accept_header($genesis);
    refused_ok($second, header($second, time => $second->time), "time-too-old", "the median of two blocks");
    accepted_ok($second, header($second, time => $second->time + 1), "above the median of two blocks");
};

subtest "border of a period" => sub {
    # The first change of the difficulty of bitcoin, blocks 30240 .. 32255
    my ($first_time, $last_time) = (1261130161, 1262152739);
    my $step = int(($last_time - $first_time) / (INTERVAL - 1));
    my $tip = new_chain(bits => LIMIT, time => $first_time);
    $tip = accept_header($tip, time => $first_time + $_*$step) foreach 1 .. INTERVAL - 2;
    $tip = accept_header($tip, time => $last_time);
    is(best_height(), INTERVAL - 1, "the period");
    refused_ok($tip, header($tip, bits => LIMIT), "bad-diffbits", "bits of the previous period");
    refused_ok($tip, header($tip, bits => 0x1d00d86b), "bad-diffbits", "a bit easier");
    # No rule for the time of the first block of a period but the median
    my $first = accepted_ok($tip, header($tip, bits => 0x1d00d86a, time => $tip->time - 700), "counted bits");
    is(best_height(), INTERVAL, "the best block");
    refused_ok($first, header($first, bits => LIMIT, time => $tip->time + 3600), "bad-diffbits", "bits of the previous period in the new one");
    accepted_ok($first, header($first, time => $tip->time + 3600), "bits of the new period");
    # A side branch over the border: the same rule by its own blocks
    my $side_last = accept_header(Bitcoin::Block->find(height => INTERVAL - 2), time => $last_time + 4*TIMESPAN);
    refused_ok($side_last, header($side_last, bits => 0x1d00d86a), "bad-diffbits", "bits of the best branch on the side one");
    accepted_ok($side_last, header($side_last, bits => LIMIT), "bits by the time of the side branch");
};

subtest "testnet4" => sub {
    local $rules = { testnet4 => 1 };
    # Blocks 165312 and 167327 of testnet4, bits of the block 167328: the last block of the period has the minimal difficulty
    is(sprintf("%08x", Bitcoin::Block->retarget_bits(1796645561, 0x1901ccd7, 1797749735, LIMIT)), "1901a4ac", "a period of testnet4");
    my $bits = 0x1c0fffff;
    my $start = $now - 60*86400;
    my $genesis = new_chain(bits => $bits, time => $start);
    my $second = accept_header($genesis, time => $start + 298);
    refused_ok($second, header($second, bits => LIMIT, time => $second->time + 1200), "bad-diffbits", "the minimal difficulty in 20 minutes");
    refused_ok($second, header($second, time => $second->time + 1201), "bad-diffbits", "bits of the period later than 20 minutes");
    my $late = accepted_ok($second, header($second, bits => LIMIT, time => $second->time + 1201), "the minimal difficulty later than 20 minutes");
    refused_ok($late, header($late, bits => LIMIT), "bad-diffbits", "the minimal difficulty after such a block");
    my $tip = accepted_ok($late, header($late, bits => $bits, time => $late->time + 300), "bits of the period after such a block");
    # The period takes just the expected time, and its last block has the minimal difficulty:
    # the first block of the next period has the bits of the first block of this one
    $tip = extend($tip, INTERVAL - 5);
    is(Bitcoin::Block->find(hash => $tip->hash)->height, INTERVAL - 2, "the period but its last block");
    my $last = accept_header($tip, bits => LIMIT, time => $start + TIMESPAN);
    is($last->time - $tip->time, 1201, "the last block is later than 20 minutes");
    is(best_height(), INTERVAL - 1, "the period");
    refused_ok($last, header($last, bits => LIMIT), "bad-diffbits", "bits of the last block of the period");
    my $median = $tip->time - 4*600;
    refused_ok($last, header($last, bits => $bits, time => $last->time - 601), "time-timewarp", "the first block of a period earlier than 10 minutes before the previous one");
    ok($last->time - 601 > $median, "that time is above the median");
    accepted_ok($last, header($last, bits => $bits, time => $last->time - 600), "bits of the first block of the period");
};

subtest "checkpoint" => sub {
    my @chain = (new_chain(time => $now - 86400));
    push @chain, accept_header($chain[-1]) foreach 1 .. 7;
    my $checkpoint = header($chain[7]);
    local $rules = { checkpoint => [ 8, $checkpoint->hash ] };
    # The headers are received from the genesis block, the block of the checkpoint is not known yet
    accepted_ok($chain[2], header($chain[2]), "a branch below the checkpoint before its block is known");
    refused_ok($chain[7], header($chain[7]), "checkpoint", "another block at the height of the checkpoint");
    is_deeply([ messages() ], [ "reject" ], "the peer is answered with reject");
    accepted_ok($chain[7], $checkpoint, "the block of the checkpoint");
    is(best_height(), 8, "the best block");
    refused_ok($chain[4], header($chain[4]), "checkpoint", "a branch below the checkpoint");
    refused_ok($chain[7], header($chain[7]), "checkpoint", "another block at the height of the checkpoint again");
    my $next = accepted_ok($checkpoint, header($checkpoint), "a block after the checkpoint");
    accepted_ok($checkpoint, header($checkpoint), "a branch above the checkpoint");
    # A branch stored before the rule passes the height of the checkpoint by another block
    my $stored = $chain[6];
    foreach my $height (7 .. 9) {
        $stored = header($stored);
        $stored->chainwork = 1;
        $stored->create();
    }
    refused_ok($stored, header($stored), "checkpoint", "a block of a branch without the checkpoint");
    is(best_height(), 9, "the best block is the same");
};

subtest "messages with a refused header" => sub {
    # Headers with a real hash for their bits: the lowest difficulty Bitcoin::Block::validate accepts
    my $bits = 0x1fffffff;
    my $mine = sub {
        my ($prev_hash, $time, $header_bits) = @_;
        for (my $nonce = 0;; $nonce++) {
            my $header = pack("Va32a32VVV", 2, $prev_hash, ZERO_HASH, $time, $header_bits, $nonce);
            my $hash = hash256($header);
            next if substr($hash, -1) ne "\x00";
            next if unpack("V", substr($hash, -5, 4)) >= ($header_bits & 0xffffff) * 256;
            return ($header, $hash);
        }
    };
    my $call = sub {
        my ($command, $payload) = @_;
        $connection->sendbuf = "";
        $protocol->command($command);
        my $func = "cmd_$command";
        return $protocol->$func($payload);
    };
    dbh->do("DELETE FROM `" . Bitcoin::Block->TABLE . "`");
    my (@headers, @hashes);
    my $prev_hash = ZERO_HASH;
    foreach my $n (0 .. 12) {
        my ($header, $hash) = $mine->($prev_hash, $now - 86400 + $n*600, $bits);
        push @headers, $header;
        push @hashes, $hash;
        $prev_hash = $hash;
    }
    is($call->("btcheaders", varint(scalar @headers) . join("", @headers)), 0, "a chain of headers");
    is(best_height(), 12, "is stored");
    is_deeply([ messages() ], [ "btcgethdrs" ], "next headers are requested");

    my ($good, $good_hash) = $mine->($prev_hash, $now - 86400 + 13*600, $bits);
    my ($easy, $easy_hash) = $mine->($good_hash, $now - 86400 + 14*600, 0x1f7fffff);
    my ($next) = $mine->($easy_hash, $now - 86400 + 15*600, 0x1f7fffff);
    my $reputation = $peer->reputation;
    is($call->("btcheaders", varint(3) . $good . $easy . $next), 0, "btcheaders with a header of other bits");
    is(best_height(), 13, "headers before it are stored");
    ok(!Bitcoin::Block->find(hash => $easy_hash), "the header is not stored");
    is_deeply([ messages() ], [ "reject" ], "reject, and no request for the same headers");
    cmp_ok($peer->reputation, '<', $reputation, "reputation of the peer");

    is($call->("btcblockhdr", $easy), 0, "btcblockhdr with a header of other bits");
    ok(!Bitcoin::Block->find(hash => $easy_hash), "the header is not stored");
    is_deeply([ messages() ], [ "reject" ], "reject, and no request for the same header");

    my ($future, $future_hash) = $mine->($good_hash, $now + 3*3600, $bits);
    $reputation = $peer->reputation;
    is($call->("btcheaders", varint(1) . $future), 0, "btcheaders with a header from the future");
    ok(!Bitcoin::Block->find(hash => $future_hash), "the header is not stored");
    is_deeply([ messages() ], [], "no reject and no request");
    is($peer->reputation, $reputation, "reputation of the peer");

    my ($orphan) = $mine->(hash256("unknown block"), $now, $bits);
    is($call->("btcblockhdr", $orphan), 0, "btcblockhdr with a header after an unknown block");
    is_deeply([ messages() ], [ "btcgethdrs" ], "the missed headers are requested");
};

done_testing();
