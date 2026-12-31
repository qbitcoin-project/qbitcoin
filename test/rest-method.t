#! /usr/bin/env perl
use warnings;
use strict;

# REST has requests of two methods: a GET reads and may be given to a snapshot worker,
# a POST changes something and is processed in the main process. A request of any other
# method is refused: it would be processed in the main process as well, with all that
# the same path reads for a GET.

use FindBin '$Bin';
use lib ("$Bin/../lib", "$Bin/lib");

use Test::More;
use Test::MockModule;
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

my $processed = 0;
my $process_request = QBitcoin::REST->can('process_request');
my $rest_mock = Test::MockModule->new('QBitcoin::REST');
$rest_mock->mock('process_request', sub { $processed++; $process_request->(@_) });

my $next_port = 40000;

# Send the request by a new local connection, as the main loop does.
# Returns the response
sub request {
    my ($method, $path, $body) = @_;
    socketpair(my $client, my $server, AF_UNIX, SOCK_STREAM, PF_UNSPEC)
        or die "socketpair: $!";
    socket_set_blocking($server, 0);
    my $local_addr = IPV6_V4_PREFIX . pack("C4", 127, 0, 0, 1);
    my $connection = QBitcoin::Connection->new(
        type_id   => PROTOCOL_REST,
        socket    => $server,
        state     => STATE_CONNECTED,
        host      => "127.0.0.1",
        ip        => "127.0.0.1",
        addr      => $local_addr,
        port      => $next_port++,
        my_ip     => "127.0.0.1",
        my_port   => 9557,
        my_addr   => $local_addr,
        direction => DIR_IN,
    );
    my @headers = defined($body) ? ("Content-Type: application/json", "Content-Length: " . length($body)) : ();
    $connection->recvbuf = "$method $path HTTP/1.0\r\n" . join("", map { "$_\r\n" } @headers) . "\r\n" . ($body // "");
    $processed = 0;
    if (!defined eval { $connection->protocol->receive() }) {
        diag("receive() died: $@");
        return HTTP::Response->new(0, "");
    }
    my $rin = "";
    vec($rin, fileno($client), 1) = 1;
    select($rin, undef, undef, 0)
        or return HTTP::Response->new(0, "");
    my $data = "";
    1 while sysread($client, $data, 65536, length($data));
    return HTTP::Response->parse($data);
}

my @PATHS = qw(/api/status /api/address/x /wallet/my_addresses /admin/status /unknown);

foreach my $method (qw(HEAD OPTIONS PUT DELETE PATCH TRACE get Post)) {
    foreach my $path (@PATHS) {
        my $response = request($method, $path);
        is($response->code . " " . $response->message, "405 Method Not Allowed", "$method $path is refused");
        is($response->header("Allow"), "GET, POST", "$method $path: the methods we have are named");
        is($processed, 0, "$method $path is not processed");
    }
}
my $response = request(PUT => "/api/tx", "{}");
is($response->code, 405, "PUT with a body is refused");
is($processed, 0, "and is not processed");

is(request(GET => "/api/status")->code, 200, "GET is processed");
is($processed, 1, "once");
is(request(GET => "/unknown")->code, 404, "GET of an unknown path is processed");
is($processed, 1, "once");
$response = request(POST => "/api/tx", "{}");
is($response->code, 400, "POST is processed") or diag($response->as_string);
is($processed, 1, "once");

done_testing();
