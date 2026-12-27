#!/usr/bin/env perl
use warnings;
use strict;

# RPC and REST connections over the limit: the client is told that the node is
# overloaded (http 503) instead of a connection closed without any answer.

use FindBin '$Bin';
use lib ("$Bin/../lib", "$Bin/lib");

use Test::More;
use Test::MockModule;
use HTTP::Response;
use Cpanel::JSON::XS;
use Socket qw(AF_UNIX SOCK_STREAM PF_UNSPEC);
use QBitcoin::Test::ORM;
use QBitcoin::Const;
use QBitcoin::RPC::Const;
use QBitcoin::Config;
use QBitcoin::Connection qw(socket_set_blocking);
use QBitcoin::REST; # not loaded by QBitcoin::Connection itself
use QBitcoin::Network;

$config->{regtest} = 1;
$config->{fork_requests} = 0;
$SIG{PIPE} = 'IGNORE'; # as in the main loop

my $JSON = Cpanel::JSON::XS->new;

my $network_mock = Test::MockModule->new('QBitcoin::Network');
$network_mock->mock('Warningf', sub {});
my $rpc_mock = Test::MockModule->new('QBitcoin::RPC');
my $processed = 0;
$rpc_mock->mock('cmd_ping', sub { $processed++; $_[0]->response_ok("pong") });

my $next_port = 40000;

# A client connection as the main loop creates it
sub connection {
    my ($type_id, $overloaded) = @_;
    socketpair(my $client, my $server, AF_UNIX, SOCK_STREAM, PF_UNSPEC)
        or die "socketpair: $!";
    socket_set_blocking($server, 0);
    my $connection = QBitcoin::Connection->new(
        type_id   => $type_id,
        socket    => $server,
        state     => STATE_CONNECTED,
        host      => "10.0.0.7",
        ip        => "10.0.0.7",
        addr      => IPV6_V4_PREFIX . pack("C4", 10, 0, 0, 7),
        port      => $next_port++,
        my_ip     => "127.0.0.1",
        my_port   => 1234,
        my_addr   => IPV6_V4_PREFIX . pack("C4", 127, 0, 0, 1),
        direction => DIR_IN,
    );
    $connection->protocol->overloaded = $overloaded;
    return { connection => $connection, client => $client };
}

# The data came from the client; returns what the client got back, undef if nothing yet
sub receive {
    my ($conn, $data) = @_;
    $conn->{connection}->recvbuf .= $data;
    $conn->{connection}->protocol->receive();
    my $rin = "";
    vec($rin, fileno($conn->{client}), 1) = 1;
    select($rin, undef, undef, 0)
        or return undef;
    my $response = "";
    1 while sysread($conn->{client}, $response, 65536, length($response));
    return HTTP::Response->parse($response);
}

sub slot {
    my ($type_id) = @_;
    return QBitcoin::Network::api_connection_slot($type_id, 2, "10.0.0.7");
}

# The request of the connection is read and is being processed, or answered
sub busy {
    my ($conn) = @_;
    $conn->{connection}->protocol->request_read = 1;
    return $conn;
}

sub closed {
    my ($conn) = @_;
    return !$conn->{connection}->protocol;
}

sub overloaded {
    my ($conn) = @_;
    return $conn->{connection}->protocol->overloaded ? 1 : 0;
}

# --- Which connections are served ---

is(slot(PROTOCOL_RPC), 0, "a connection is served while the limit is not reached");
my @served = map { busy(connection(PROTOCOL_RPC, slot(PROTOCOL_RPC))) } 1 .. 2;
is(slot(PROTOCOL_RPC), 1, "a connection over the limit is accepted to be refused");
is(slot(PROTOCOL_REST), 0, "the connections of another protocol are counted apart");
my @refused = map { busy(connection(PROTOCOL_RPC, slot(PROTOCOL_RPC))) } 1 .. 2;
is_deeply([ map { overloaded($_) } @refused ], [ 1, 1 ], "the next connections are over the limit too");
is(slot(PROTOCOL_RPC), undef, "the connection is closed when too many are being refused already");
$refused[1]->{connection}->disconnect();
is(slot(PROTOCOL_RPC), 1, "one more may be refused when one of them has gone");
$served[1]->{connection}->disconnect();
is(slot(PROTOCOL_RPC), 0, "and one more may be served when a served one has gone");
$_->{connection}->disconnect() foreach $served[0], $refused[0];

# --- A connection which has not sent its request keeps no place ---

my $body = $JSON->encode({ method => "ping", params => [] });
my $request = "POST / HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: " . length($body) . "\r\n\r\n$body";
my $time = time();
my @silent = map { connection(PROTOCOL_RPC, slot(PROTOCOL_RPC)) } 1 .. 2;
$silent[$_]->{connection}->protocol->update_time = $time - 2 + $_ foreach 0, 1;
is(slot(PROTOCOL_RPC), 0, "a new connection is served");
is_deeply([ map { overloaded($_) } @silent ], [ 1, 0 ], "the connection which is silent for the longest time gives way");
is(receive($silent[0], substr($request, 0, 40)), undef, "it is still here and may send its request");
my $third = busy(connection(PROTOCOL_RPC, 0));
is(slot(PROTOCOL_RPC), 0, "one more new connection is served");
is_deeply([ map { overloaded($_) } @silent ], [ 1, 1 ], "the other silent one gives way");
ok(!closed($silent[0]) && !closed($silent[1]), "both wait to be refused");
my $fourth = busy(connection(PROTOCOL_RPC, 0));
is(slot(PROTOCOL_RPC), 1, "a connection over the limit is to be refused when the served ones have sent their requests");
ok(closed($silent[0]), "it takes the place of the refused one which is silent for the longest time: that one is closed");
ok(!closed($silent[1]), "the other one is not");
my $response = receive($silent[1], $request);
is($response && $response->code, 503, "and gets 503 when its request has come");
my @busy_refused = map { busy(connection(PROTOCOL_RPC, 1)) } 1 .. 2;
is(slot(PROTOCOL_RPC), undef, "the connection is closed when no one is silent");
$fourth->{connection}->disconnect();
my $last = connection(PROTOCOL_RPC, slot(PROTOCOL_RPC));
is(overloaded($last), 0, "a place of a served connection is free again");
is(slot(PROTOCOL_RPC), 0, "the silent one gives it to a new connection");
ok(closed($last), "and is closed: there is no place among the refused ones");
$_->{connection}->disconnect() foreach $third, @busy_refused;

# --- The answer to a connection over the limit ---

my ($served, $refused) = map { connection(PROTOCOL_RPC, $_) } 0, 1;
is(receive($refused, substr($request, 0, 40)), undef, "no answer until the whole request is read");
$response = receive($refused, substr($request, 40));
is($response && $response->code, 503, "rpc request over the limit gets 503");
is(eval { $JSON->decode($response->content)->{error}->{message} }, "Server is overloaded", "with the reason in the rpc error");
is($processed, 0, "the request is not processed");
ok(closed($refused), "the connection is closed after the answer");
$response = receive($served, $request);
is($response && $response->code, 200, "a served connection is answered as usual");
is($processed, 1, "its request is processed");

my $rest = connection(PROTOCOL_REST, 1);
$response = receive($rest, "GET /api/blocks/tip/height HTTP/1.1\r\nHost: localhost\r\n\r\n");
is($response && $response->code, 503, "rest request over the limit gets 503");
is($response->content, "Server is overloaded", "with the reason");
ok(!$rest->{connection}->protocol, "the connection is closed after the answer");

done_testing();
