#!/usr/bin/env perl
use warnings;
use strict;

# RPC and REST requests which cannot be parsed or unpack into too much data: the client
# gets an http error, the exception does not leave receive() and stop the node.

use FindBin '$Bin';
use lib ("$Bin/../lib", "$Bin/lib");

use Test::More;
use Test::MockModule;
use HTTP::Request;
use HTTP::Response;
use Compress::Zlib qw(memGzip compress);
use IO::Uncompress::Inflate;
use IO::Uncompress::RawInflate;
use Socket qw(AF_UNIX SOCK_STREAM PF_UNSPEC);
use QBitcoin::Test::ORM;
use QBitcoin::Const;
use QBitcoin::Config;
use QBitcoin::Connection qw(socket_set_blocking);
use QBitcoin::REST; # not loaded by QBitcoin::Connection itself

$config->{regtest} = 1;
$config->{fork_requests} = 0;
$SIG{PIPE} = 'IGNORE'; # as in the main loop

my %NAME = (PROTOCOL_RPC, "rpc", PROTOCOL_REST, "rest");
my $next_port = 40000;

# Send the request by a new connection, as the main loop does; returns the response
sub request {
    my ($type_id, $data) = @_;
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
    $connection->recvbuf = $data;
    if (!defined eval { $connection->protocol->receive() }) {
        diag("receive() died: $@");
        return undef;
    }
    my $rin = "";
    vec($rin, fileno($client), 1) = 1;
    select($rin, undef, undef, 0)
        or return undef;
    my $response = "";
    1 while sysread($client, $response, 65536, length($response));
    return HTTP::Response->parse($response);
}

sub post {
    my ($type_id, $path, $body, $encoding) = @_;
    $encoding //= "gzip";
    return request($type_id, "POST $path HTTP/1.1\r\nContent-Type: application/json\r\nContent-Encoding: $encoding\r\n" .
        "Content-Length: " . length($body) . "\r\n\r\n" . $body);
}

foreach my $type_id (PROTOCOL_RPC, PROTOCOL_REST) {
    # URI->new() dies on it before URI 5.40, later versions accept it
    my $response = request($type_id, "GET geo:x HTTP/1.1\r\nHost: localhost\r\n\r\n");
    ok($response && $response->is_error, "$NAME{$type_id}: malformed geo uri is answered by an error");

    # The same for any version of URI
    my $http_mock = Test::MockModule->new('HTTP::Request');
    $http_mock->mock('parse', sub { die "Badly formed uri\n" });
    $response = request($type_id, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n");
    is($response && $response->code, 400, "$NAME{$type_id}: request which cannot be parsed gets 400");
}

my $ping = '{"method":"ping","params":[]}';
my $response = post(PROTOCOL_RPC, "/", memGzip($ping));
is($response && $response->code, 200, "rpc: compressed request is processed");
my $bomb = memGzip($ping . " " x (READ_BUFFER_SIZE + 1));
cmp_ok(length($bomb), '<', 65536, "small request which unpacks to more than the limit");
$response = post(PROTOCOL_RPC, "/", $bomb);
is($response && $response->code, 400, "rpc: it is rejected");
# The reason is in the status line; without the limit it is the hex string which is incorrect
$response = post(PROTOCOL_REST, "/api/tx", memGzip('{"hex":"zz"}'));
is($response && $response->message, "Invalid hex string", "rest: compressed request is processed");
$response = post(PROTOCOL_REST, "/api/tx", memGzip('{"hex":"zz"}' . " " x (READ_BUFFER_SIZE + 1)));
is($response && $response->code, 400, "rest: request which unpacks to more than the limit is rejected");
is($response && $response->message, "Invalid request body", "rest: ...as an invalid body");
$response = post(PROTOCOL_REST, "/api/tx", "not gzip");
is($response && $response->message, "Invalid request body", "rest: so is a broken compressed body");

# The limit is ours and does not depend on which encodings the library limits: only gzip
# is unpacked, and only once. Without it deflate unpacks into any size, and a body
# packed twice is a few dozens of bytes for megabytes of data
my $unpacked = $ping . " " x (READ_BUFFER_SIZE + 1);
my $unpack_calls = 0;
my @unpack_mock;
foreach my $unpack ([ "IO::Uncompress::Inflate", "inflate" ], [ "IO::Uncompress::RawInflate", "rawinflate" ]) {
    my ($package, $func) = @$unpack;
    # The real one, taken before it is mocked: original() of Test::MockModule 0.179 needs that
    my $original = $package->can($func);
    push @unpack_mock, Test::MockModule->new($package);
    $unpack_mock[-1]->mock($func, sub { $unpack_calls++; goto &$original });
}
foreach my $case (
    [ "deflate",          compress($unpacked) ],
    [ "deflate, deflate", compress(compress($unpacked)) ],
    [ "gzip, gzip",       memGzip(memGzip($unpacked)) ],
    [ "identity, gzip",   memGzip($ping) ],
    [ "br",               "x" ],
) {
    my ($encoding, $body) = @$case;
    foreach my $type_id (PROTOCOL_RPC, PROTOCOL_REST) {
        $response = post($type_id, $type_id == PROTOCOL_RPC ? "/" : "/api/tx", $body, $encoding);
        is($response && $response->code, 400, "$NAME{$type_id}: body encoded as \"$encoding\" is rejected");
        is($response && $response->message, "Unsupported Content-Encoding", "$NAME{$type_id}: ...as not supported");
    }
}
is($unpack_calls, 0, "nothing of that was unpacked");
foreach my $encoding ("identity", "x-gzip", " GZip ") {
    my $body = $encoding eq "identity" ? $ping : memGzip($ping);
    $response = post(PROTOCOL_RPC, "/", $body, $encoding);
    is($response && $response->code, 200, "rpc: body encoded as \"$encoding\" is processed");
}
# The limit is exact: the unpacked body may be as large as an uncompressed one, and not a byte more
$response = post(PROTOCOL_RPC, "/", memGzip($ping . " " x (READ_BUFFER_SIZE - length($ping))));
is($response && $response->code, 200, "rpc: request which unpacks to exactly the limit is processed");
$response = post(PROTOCOL_RPC, "/", memGzip($ping . " " x (READ_BUFFER_SIZE - length($ping) + 1)));
is($response && $response->code, 400, "rpc: one byte more is rejected");
$response = post(PROTOCOL_RPC, "/", substr(memGzip($ping), 0, -4));
is($response && $response->code, 400, "rpc: so is a compressed body which is cut");

done_testing();
