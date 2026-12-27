#!/usr/bin/env perl
use warnings;
use strict;

# The limits of an RPC or REST request, all of them in the main process and before any
# authorization: the size of the headers, which are parsed once; the time for the
# whole request, which the client cannot extend; one response by a connection.

use FindBin '$Bin';
use lib ("$Bin/../lib", "$Bin/lib");

use Test::More;
use Test::MockModule;
use HTTP::Request;
use HTTP::Response;
use Socket qw(AF_UNIX SOCK_STREAM PF_UNSPEC);
use QBitcoin::Test::ORM;
use QBitcoin::Const;
use QBitcoin::Config;
use QBitcoin::Connection qw(socket_set_blocking);
use QBitcoin::REST; # not loaded by QBitcoin::Connection itself

$config->{regtest} = 1;
$config->{fork_requests} = 0;
$SIG{PIPE} = 'IGNORE'; # as in the main loop

my %NAME    = (PROTOCOL_RPC, "rpc", PROTOCOL_REST, "rest");
my %CLASS   = (PROTOCOL_RPC, "QBitcoin::RPC", PROTOCOL_REST, "QBitcoin::REST");
my %TIMEOUT = (PROTOCOL_RPC, RPC_TIMEOUT, PROTOCOL_REST, REST_TIMEOUT);
# A request with a body which is processed, and what tells that it was
my %PATH    = (PROTOCOL_RPC, "/", PROTOCOL_REST, "/api/tx");
my %BODY    = (PROTOCOL_RPC, '{"method":"ping","params":[]}', PROTOCOL_REST, '{"hex":"zz"}');
my %ANSWER  = (PROTOCOL_RPC, "OK", PROTOCOL_REST, "Invalid hex string");
my $next_port = 40000;

# The real one, taken before it is mocked: original() of Test::MockModule 0.179 needs that
my $parse = HTTP::Request->can('parse');
my $parsed = 0;
my $http_mock = Test::MockModule->new('HTTP::Request');
$http_mock->mock('parse', sub { $parsed++; goto &$parse });

# A client connection as the main loop creates it
sub connection {
    my ($type_id) = @_;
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
    return { connection => $connection, client => $client };
}

# The data came from the client
sub feed {
    my ($conn, $data) = @_;
    $conn->{connection}->recvbuf .= $data;
    defined eval { $conn->{connection}->protocol->receive() }
        or diag("receive() died: $@");
    return;
}

# The same; returns what the client got back, undef if nothing yet. The answer is taken
# to its end, so it is for an answer which is sent at once: the connection is closed then
sub receive {
    my ($conn, $data) = @_;
    feed($conn, $data);
    my $rin = "";
    vec($rin, fileno($conn->{client}), 1) = 1;
    select($rin, undef, undef, 0)
        or return undef;
    my $response = "";
    1 while sysread($conn->{client}, $response, 65536, length($response));
    return HTTP::Response->parse($response);
}

sub request {
    my ($type_id, $data) = @_;
    return receive(connection($type_id), $data);
}

sub post {
    my ($type_id, @headers) = @_;
    return join("\r\n", "POST $PATH{$type_id} HTTP/1.1", "Content-Type: application/json", @headers,
        "Content-Length: " . length($BODY{$type_id}), "", $BODY{$type_id});
}

foreach my $type_id (PROTOCOL_RPC, PROTOCOL_REST) {
    my $name = $NAME{$type_id};

    # --- The headers ---

    # Parsing of them is quadratic by the number of headers of one name
    $parsed = 0;
    my $response = request($type_id, "GET /api/x HTTP/1.1\r\n" . "a:\r\n" x 8000 . "\r\n");
    is($response && $response->code, 400, "$name: request with thousands of headers is refused");
    is($response && $response->message, "Request header is too large", "$name: ...as too large");
    is($parsed, 0, "$name: ...and is not parsed");

    $parsed = 0;
    $response = request($type_id, "GET /api/x HTTP/1.1\r\nA: " . "x" x HTTP_MAX_HEADER_SIZE);
    is($response && $response->message, "Request header is too large",
        "$name: headers over the size limit are refused before their end has come");
    is($parsed, 0, "$name: ...not parsed");

    my @headers = map { "H$_: 1" } 1 .. HTTP_MAX_HEADER_LINES - 3;
    $response = request($type_id, post($type_id, @headers));
    is($response && $response->message, $ANSWER{$type_id}, "$name: request of the maximum number of lines is processed");
    $response = request($type_id, post($type_id, @headers, "One-More: 1"));
    is($response && $response->message, "Request header is too large", "$name: one more line is too many");

    # --- The body ---

    $parsed = 0;
    my $conn = connection($type_id);
    my $request = post($type_id);
    my $chunk = int(length($request) / 10) + 1;
    my @responses = grep { defined } map { receive($conn, $_) } unpack("(a$chunk)*", $request);
    is(scalar(@responses), 1, "$name: request which comes in parts is answered once");
    is($responses[0] && $responses[0]->message, $ANSWER{$type_id}, "$name: ...when it is complete");
    is($parsed, 1, "$name: ...and is parsed once");

    $response = request($type_id, "POST $PATH{$type_id} HTTP/1.1\r\nContent-Type: application/json\r\n" .
        "Content-Length: " . (READ_BUFFER_SIZE + 1) . "\r\n\r\n");
    is($response && $response->message, "Request body is too large", "$name: body over the limit is refused by its length, not read");
    $response = request($type_id, "POST $PATH{$type_id} HTTP/1.1\r\nContent-Type: application/json\r\n" .
        "Content-Length: 12, 12\r\n\r\n$BODY{$type_id}");
    is($response && $response->message, "Invalid Content-Length", "$name: so is a body with no certain length");

    # --- The time for the request ---

    $conn = connection($type_id);
    my $protocol = $conn->{connection}->protocol;
    my $accepted = time() - ($TIMEOUT{$type_id} - 1);
    $protocol->update_time = $accepted;
    is(receive($conn, substr($request, 0, 20)), undef, "$name: no answer to a part of the request");
    is($protocol->update_time, $accepted, "$name: a part of the request does not give more time for the rest");
    is($protocol->timeout($accepted + $TIMEOUT{$type_id} + 1), 0, "$name: the time for the whole request is over");
    ok(!$conn->{connection}->protocol, "$name: ...and the connection is closed");

    # --- One response by a connection ---

    # The client does not take a response which is more than the socket buffers hold
    my $processed = 0;
    my $big = "x" x (4 * 1024 * 1024);
    my $mock = Test::MockModule->new($CLASS{$type_id});
    $mock->mock('process_request', sub {
        $processed++;
        return $_[0]->http_response(200, "OK", $type_id == PROTOCOL_RPC ? { result => $big } : $big);
    });
    $conn = connection($type_id);
    my $connection = $conn->{connection};
    $protocol = $connection->protocol;
    $protocol->update_time = $accepted;
    my $start = time();
    feed($conn, $request);
    is($processed, 1, "$name: the request is processed");
    my $unsent = length($connection->sendbuf);
    cmp_ok($unsent, '>', 0, "$name: the client has not taken the whole response");
    my $ready = $protocol->update_time;
    cmp_ok($ready, '>=', $start, "$name: the time to take the response is counted from the response");
    $protocol->update_time = --$ready;
    feed($conn, $request) foreach 1 .. 3;
    is($processed, 1, "$name: next requests by this connection are not processed");
    is(length($connection->sendbuf), $unsent, "$name: ...and add nothing to what waits to be sent");
    is($connection->recvbuf, "", "$name: ...they are dropped");
    is($protocol->update_time, $ready, "$name: ...and give no more time to take the response");
    is($protocol->timeout($ready + $TIMEOUT{$type_id} + 1), 0, "$name: the time to take the response is over");
    ok(!$connection->protocol, "$name: ...and the connection is closed");
}

done_testing();
