#! /usr/bin/env perl
use warnings;
use strict;

# What a record of the peer table takes from words of other peers and what only from our own
# connections and the configuration:
# - an address named by a peer ("addr", "vernak", origin of a relayed object) only makes a
#   candidate for a dial, kept in memory until we reach it; it changes nothing in a known record
# - "addr" is accepted only as the answer to our "getaddr", one for a connection, "vernak" only
#   on our outgoing connection, both with MAX_ADDR_PEERS addresses at most
# - the number of the peers we have never reached is limited by MAX_UNVERIFIED_PEERS
# - the port of a known peer is changed by the configuration or by its own "version" only
# - non-public addresses and port 0 are not learned, non-public peers are not probed
# - the origin of a relayed object credits only a peer we have reached and have not penalized
# - a penalty of a peer which accepts no connections (port 0) outlives the connection

use FindBin '$Bin';
use lib ("$Bin/../lib", "$Bin/lib");

use Test::More;
use QBitcoin::Test::ORM qw(dbh);
use QBitcoin::Const;
use QBitcoin::Config;
use QBitcoin::Peer;
use QBitcoin::Connection;
use QBitcoin::Protocol;
use QBitcoin::ProtocolState qw(btc_synced);

btc_synced(1); # do not request btc blocks on greeting

sub ip4 { IPV6_V4_PREFIX . pack("C4", @_) }

my $next_ip = 0;
sub next_ip { ++$next_ip; return ip4(198, 18, $next_ip >> 8, $next_ip & 0xff) }

sub make_connection {
    my %args = @_;
    my $peer = QBitcoin::Peer->get_or_create(
        ip        => $args{ip} // next_ip(),
        type_id   => PROTOCOL_QBITCOIN,
        transient => 1,
    );
    return QBitcoin::Connection->new(
        peer      => $peer,
        state     => STATE_CONNECTED,
        direction => $args{direction} // DIR_IN,
        port      => 50000,
        my_addr   => ip4(127, 0, 0, 1),
        my_port   => 33333,
    );
}

my $next_nonce = 0;
sub recv_version {
    my ($connection, %args) = @_;
    my $payload = pack("VQ<Q<a26", QBitcoin::Protocol::PROTOCOL_VERSION, 0, time(),
        pack("Q<a16n", 0, $connection->peer->ip, $args{adv_port} // 7000));
    $payload .= pack("Q<", ++$next_nonce);
    $connection->protocol->command("version");
    return $connection->protocol->cmd_version($payload);
}

# A greeted connection; the node has asked it for peer addresses
sub greeted_connection {
    my $connection = make_connection(@_);
    recv_version($connection) == 0 or BAIL_OUT("greeting failed");
    $connection->protocol->addr_requested or BAIL_OUT("getaddr was not sent");
    return $connection;
}

sub recv_cmd {
    my ($connection, $command, $data) = @_;
    $connection->protocol->command($command);
    my $func = "cmd_$command";
    return $connection->protocol->$func($data);
}

sub peer_list { pack("C", scalar @_) . join("", map { pack("a16n", @$_) } @_) }
sub find_peer { my ($ip) = @_; return (grep { $_->ip eq $ip } QBitcoin::Peer->get_all(PROTOCOL_QBITCOIN))[0] }
sub peers_count { scalar(() = QBitcoin::Peer->get_all(PROTOCOL_QBITCOIN)) }
sub db_count { (dbh->selectrow_array("SELECT COUNT(*) FROM peer"))[0] }
sub db_port { my ($ip) = @_; return (dbh->selectrow_array("SELECT port FROM peer WHERE hex(ip) = ?", undef, uc unpack("H*", $ip)))[0] }
sub unverified_count { scalar grep { $_->is_unverified } QBitcoin::Peer->get_all(PROTOCOL_QBITCOIN) }

# Known peers: a configured one and one we have reached ourselves, both on a non-default port
my $pinned = QBitcoin::Peer->get_or_create(ip => next_ip(), type_id => PROTOCOL_QBITCOIN, pinned => 1, port => 7002);
my $verified = QBitcoin::Peer->get_or_create(ip => next_ip(), type_id => PROTOCOL_QBITCOIN, port => 7003);
$verified->connect_success();

# "addr" is the answer to our "getaddr" only
my $conn = greeted_connection();
my @addrs = map { [ next_ip(), 7100 + $_ ] } 1 .. MAX_ADDR_PEERS;
my ($peers_before, $db_before) = (peers_count(), db_count());
is(recv_cmd($conn, "addr", peer_list(@addrs)), 0, "addr accepted as the answer to getaddr");
is(peers_count(), $peers_before + MAX_ADDR_PEERS, "addresses of the answer are known");
is(db_count(), $db_before, "learned addresses are not stored in the database");
my $candidate = find_peer($addrs[0]->[0]);
is($candidate->port, $addrs[0]->[1], "learned address has the announced port");
ok(!$candidate->in_db && $candidate->is_unverified, "learned address is an unverified candidate in memory");
ok($candidate->is_connect_allowed, "learned address may be dialed");
ok(!$candidate->is_announceable, "learned address is not announced");
is(recv_cmd($conn, "addr", peer_list([ next_ip(), 7100 ])), -1, "second addr for one getaddr rejected");
is(peers_count(), $peers_before + MAX_ADDR_PEERS, "its address is not learned");
ok($conn->peer->reputation < 0, "unrequested addr is penalized");

$conn = greeted_connection();
$peers_before = peers_count();
is(recv_cmd($conn, "addr", peer_list(map { [ next_ip(), 7100 ] } 0 .. MAX_ADDR_PEERS)), -1, "addr with too many addresses rejected");
is(peers_count(), $peers_before, "none of its addresses is learned");

$conn = make_connection(direction => DIR_OUT);
recv_version($conn) == 0 or BAIL_OUT("greeting failed");
recv_cmd($conn, "verack", "");
is(scalar(() = $conn->sendbuf =~ /getaddr/g), 1, "getaddr is sent once for a connection");

# "vernak" is the answer to our "version" on a connection we made
$conn = make_connection(); # incoming, not greeted
$peers_before = peers_count();
is(recv_cmd($conn, "vernak", peer_list([ next_ip(), 7100 ])), -1, "vernak on an incoming connection rejected");
is(peers_count(), $peers_before, "its address is not learned");
ok($conn->peer->reputation < 0, "vernak on an incoming connection is penalized");
$conn = make_connection(direction => DIR_OUT);
recv_cmd($conn, "vernak", peer_list([ next_ip(), 7100 ]));
is(peers_count(), $peers_before + 1, "address of a vernak on an outgoing connection is learned");
is($conn->peer->reputation, 0, "vernak on an outgoing connection is not penalized");

# A learned address changes nothing in a known record
$conn = greeted_connection();
recv_cmd($conn, "addr", peer_list([ $pinned->ip, 1 ], [ $verified->ip, 1 ], [ $candidate->ip, 1 ]));
is($pinned->port, 7002, "addr does not change the port of a configured peer");
is($verified->port, 7003, "addr does not change the port of a verified peer");
is(db_port($verified->ip), 7003, "the port of a verified peer is not changed in the database");
is($candidate->port, $addrs[0]->[1], "addr does not change the port of a learned address");

# The port of a known peer is changed only by who names it
QBitcoin::Peer->get_or_create(ip => $verified->ip, type_id => PROTOCOL_QBITCOIN);
is($verified->port, 7003, "lookup of a known peer without a port keeps its port");
$conn = make_connection(ip => $verified->ip);
is($conn->peer, $verified, "incoming connection of a known peer gets its record");
is($verified->port, 7003, "incoming connection of a known peer keeps its port");
recv_version($conn, adv_port => 7004) == 0 or BAIL_OUT("greeting failed");
is($verified->port, 7004, "the peer's own version changes its port");
$conn = make_connection(ip => $pinned->ip);
recv_version($conn, adv_port => 7005) == 0 or BAIL_OUT("greeting failed");
is($pinned->port, 7002, "the port of a configured peer is not changed by its version");
QBitcoin::Peer->get_or_create(ip => $pinned->ip, type_id => PROTOCOL_QBITCOIN, pinned => 1, port => 7006);
is($pinned->port, 7006, "the configuration changes the port of a configured peer");

# Non-public addresses and port 0 are not learned
$conn = greeted_connection();
$peers_before = peers_count();
my @bad_addrs = (
    [ ip4(127, 0, 0, 1), 6379 ],
    [ ip4(10, 0, 0, 5), 22 ],
    [ ip4(192, 168, 1, 1), 80 ],
    [ pack("H*", "fc000000000000000000000000000001"), 7100 ],
    [ "\x00" x 15 . "\x01", 7100 ],
    [ next_ip(), 0 ],
);
is(recv_cmd($conn, "addr", peer_list(@bad_addrs)), 0, "addr with non-public addresses accepted");
is(peers_count(), $peers_before, "non-public addresses and port 0 are not learned");
QBitcoin::Peer->origin_credit(ip4(127, 0, 0, 1), 1);
QBitcoin::Peer->origin_credit(ip4(10, 0, 0, 5), 1);
is(peers_count(), $peers_before, "non-public origin of a relayed object is not learned");
# A private peer is set by the configuration: it is dialed, but there is nothing to probe it for
my $private = QBitcoin::Peer->get_or_create(ip => ip4(10, 0, 0, 7), type_id => PROTOCOL_QBITCOIN, pinned => 1, port => 7007);
ok($private->is_connect_allowed, "configured private peer may be dialed");
ok(!$private->need_probe(time()), "private peer is not probed");
my $hidden = QBitcoin::Peer->get_or_create(ip => next_ip(), type_id => PROTOCOL_QBITCOIN, hidden => 1, port => 7008);
ok(!$hidden->need_probe(time()), "hidden peer is not probed");
ok($candidate->need_probe(time()), "learned public address is probed");

# The origin of a relayed object
my $origin_ip = next_ip();
QBitcoin::Peer->origin_credit($origin_ip, 1);
my $origin = find_peer($origin_ip);
ok($origin && !$origin->in_db, "unknown origin is a candidate in memory");
is($origin->reputation, 0, "unknown origin gets no reputation");
is($origin->port, QBitcoin::Peer::default_port(PROTOCOL_QBITCOIN), "unknown origin has the default port");
QBitcoin::Peer->origin_credit($origin_ip, 1);
is($origin->reputation, 0, "origin we have not reached gets no reputation");
my $verified_reputation = $verified->reputation;
QBitcoin::Peer->origin_credit($verified->ip, 1);
ok(abs($verified->reputation - $verified_reputation - 1) < 0.01, "origin we have reached gets the reputation");
is($verified->port, 7004, "origin does not change the port of a known peer");
$verified->decrease_reputation();
my $penalized_reputation = $verified->reputation;
QBitcoin::Peer->origin_credit($verified->ip, 100);
ok(abs($verified->reputation - $penalized_reputation) < 0.01, "penalized origin gets no reputation");

# A learned address we have reached becomes our own knowledge
$db_before = db_count();
$candidate->connect_success();
ok($candidate->in_db && !$candidate->is_unverified, "learned address is verified after an outgoing handshake");
is(db_count(), $db_before + 1, "and stored in the database");
is(db_port($candidate->ip), $addrs[0]->[1], "with its port");
# So does one which connects to us
my $incoming = find_peer($addrs[1]->[0]);
$conn = make_connection(ip => $incoming->ip);
is($conn->peer, $incoming, "incoming connection from a learned address gets its record");
recv_version($conn, adv_port => 7009) == 0 or BAIL_OUT("greeting failed");
ok($incoming->in_db, "learned address is stored after its incoming greeting");
is($incoming->port, 7009, "with the port of its version");
# And one named by the configuration
my $configured = find_peer($addrs[2]->[0]);
QBitcoin::Peer->get_or_create(ip => $configured->ip, type_id => PROTOCOL_QBITCOIN, pinned => 1, port => 7010);
ok($configured->in_db && $configured->pinned, "learned address named by the configuration is stored");

# A learned address we could not reach expires as other peers do
my $old_time = time() - PEER_EXPIRE_PERIOD - 24*3600;
my $stale = find_peer($addrs[3]->[0]);
$stale->update(create_time => $old_time, update_time => $old_time, failed_connects => PEER_EXPIRE_MIN_FAILS, last_fail_time => time() - 3600);
ok($stale->is_expired(time()), "unreachable learned address is expired");
$stale->remove();
ok(!find_peer($stale->ip), "and removed");

# A peer which accepts no connections (port 0) is stored when it has a reputation to keep
$conn = make_connection();
my $hidden_node_ip = $conn->peer->ip;
recv_version($conn, adv_port => 0) == 0 or BAIL_OUT("greeting failed");
$conn->disconnect();
ok(!find_peer($hidden_node_ip), "peer with port 0 and no reputation is not stored");
$conn = make_connection();
my $bad_ip = $conn->peer->ip;
recv_version($conn, adv_port => 0) == 0 or BAIL_OUT("greeting failed");
$conn->protocol->command("tx");
$conn->protocol->abort("bad_tx_data");
$conn->disconnect();
my $bad = find_peer($bad_ip);
ok($bad && $bad->in_db, "penalized peer with port 0 is stored on disconnect");
is(db_port($bad_ip), 0, "without a port");
$conn = make_connection(ip => $bad_ip);
is($conn->peer, $bad, "its next connection gets the stored record");
ok($conn->peer->reputation < -90, "with the penalty");
recv_version($conn, adv_port => 0) == 0 or BAIL_OUT("greeting failed");
$conn->disconnect();
ok(!$bad->is_connect_allowed, "peer without a port is not dialed");
ok(!$bad->need_probe(time()), "peer without a port is not probed");
ok(!$bad->is_announceable, "peer without a port is not announced");
ok(!$bad->is_expired(time()), "fresh record without a port is not expired");
$bad->update(create_time => $old_time, update_time => $old_time);
ok($bad->is_expired(time()), "record without a port expires by inactivity alone");
# A known peer keeps its port when the node on its address says it accepts no connections
$conn = make_connection(ip => $verified->ip);
recv_version($conn, adv_port => 0) == 0 or BAIL_OUT("greeting failed");
is($verified->port, 7004, "version with port 0 does not change the port of a known peer");

# The penalty is not lost if the address is learned from another peer while the peer is connected
$conn = make_connection();
my $relayed_ip = $conn->peer->ip;
recv_version($conn, adv_port => 0) == 0 or BAIL_OUT("greeting failed");
QBitcoin::Peer->origin_credit($relayed_ip, 1);
my $relayed = find_peer($relayed_ip);
ok($relayed && $relayed != $conn->peer, "address of a connected peer with port 0 is learned as an origin");
$conn->protocol->command("tx");
$conn->protocol->abort("bad_tx_data");
$conn->disconnect();
ok($relayed->in_db, "the learned record is stored on disconnect of the penalized peer");
ok($relayed->reputation < -90, "with the penalty");

# Nothing is learned in pinned-only mode
$config->{pinned_only} = 1;
$peers_before = peers_count();
is(QBitcoin::Peer->learn([ next_ip(), 7100 ]), 0, "address is not learned in pinned-only mode");
QBitcoin::Peer->origin_credit(next_ip(), 1);
is(peers_count(), $peers_before, "origin of a relayed object is not learned in pinned-only mode");
delete $config->{pinned_only};

# The number of the peers we have never reached is limited
my $room = MAX_UNVERIFIED_PEERS - unverified_count();
ok($room > 0, "there is room for unverified peers");
is(QBitcoin::Peer->learn(map { [ next_ip(), 7100 ] } 1 .. $room + 10), $room, "addresses are learned up to the limit");
is(unverified_count(), MAX_UNVERIFIED_PEERS, "the table is full of unverified peers");
my $dropped_ip = next_ip();
is(QBitcoin::Peer->learn([ $dropped_ip, 7100 ]), 0, "address over the limit is not learned");
ok(!find_peer($dropped_ip), "and not known");
$conn = make_connection();
recv_version($conn) == 0 or BAIL_OUT("greeting failed");
ok(!$conn->peer->in_db, "incoming peer over the limit is not stored");
# An address we have failed to reach gives its place to a new one
my $failed = find_peer($addrs[4]->[0]);
$failed->failed_connect();
my $kept = find_peer($addrs[5]->[0]);
$kept->failed_connect();
$kept->decrease_reputation();
is(QBitcoin::Peer->learn([ $dropped_ip, 7100 ], [ next_ip(), 7100 ]), 1, "one address is learned in place of an unreachable one");
ok(find_peer($dropped_ip), "the new address is known");
ok(!find_peer($failed->ip), "the unreachable address is forgotten");
ok(find_peer($kept->ip), "unreachable address with a reputation is kept");
is(unverified_count(), MAX_UNVERIFIED_PEERS, "the limit holds");
$failed = find_peer($addrs[6]->[0]);
$failed->failed_connect();
$conn = make_connection();
recv_version($conn) == 0 or BAIL_OUT("greeting failed");
ok($conn->peer->in_db, "incoming peer is stored in place of an unreachable address");
ok(!find_peer($failed->ip), "the unreachable address is forgotten");
ok(find_peer($pinned->ip) && find_peer($verified->ip) && find_peer($candidate->ip), "configured and verified peers are kept");
# A verified peer does not need room
my $reached = find_peer($addrs[7]->[0]);
$reached->connect_success();
ok($reached->in_db, "learned address is stored when reached, with the table full");

done_testing();
