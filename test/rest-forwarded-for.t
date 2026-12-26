#! /usr/bin/env perl
use warnings;
use strict;

# Without a wallet password /wallet and /admin are for a local user only. A proxy on
# this host is a local client for us whoever its own client is, so the proxy tells
# the address of that client by X-Forwarded-For, and the request is local only when
# the client of the proxy is local too.

use FindBin '$Bin';
use lib ("$Bin/../lib", "$Bin/lib");

use Test::More;
use HTTP::Response;
use MIME::Base64 qw(encode_base64);
use Socket qw(AF_UNIX SOCK_STREAM PF_UNSPEC);
use QBitcoin::Test::ORM;
use QBitcoin::Const;
use QBitcoin::Config;
use QBitcoin::Connection qw(socket_set_blocking);
use QBitcoin::REST; # not loaded by QBitcoin::Connection itself
use QBitcoin::Password;

$config->{regtest} = 1;
$config->{fork_requests} = 0;
$SIG{PIPE} = 'IGNORE'; # as in the main loop

my $next_port = 40000;

# Send the request by a new connection from the proxy on this host, as the main loop
# does. Returns the http code of the response
sub request {
    my ($path, @headers) = @_;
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
    $connection->recvbuf = "GET $path HTTP/1.0\r\n" . join("", map { "$_\r\n" } @headers) . "\r\n";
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
    return HTTP::Response->parse($response)->code;
}

is(request("/wallet/my_addresses"), 200, "a local client itself gets the wallet");

foreach my $local ("127.0.0.1", "::1", "127.8.9.10", " 127.0.0.1 ", "127.0.0.1, 127.0.0.1", "::1,127.0.0.1") {
    is(request("/wallet/my_addresses", "X-Forwarded-For: $local"), 200, "so does a local client of the proxy: [$local]");
}

foreach my $remote ("172.17.0.5", "2001:db8::5", "203.0.113.7, 127.0.0.1", "127.0.0.1, 203.0.113.7",
        "127.0.0.1, 10.0.0.1, 127.0.0.1", "", " ", "127.0.0.1,", "unknown", "127.0.0.1.evil.example", "1127.0.0.1") {
    is(request("/wallet/my_addresses", "X-Forwarded-For: $remote"), 403, "no wallet for another client of the proxy: [$remote]");
}
# The address the client itself has written is not the last word of the proxy
is(request("/wallet/my_addresses", "X-Forwarded-For: 127.0.0.1", "X-Forwarded-For: 203.0.113.7"), 403,
    "no wallet if the proxy added the address of the client by a header of its own");
is(request("/admin/status", "X-Forwarded-For: 172.17.0.5"), 403, "no admin part either");
is(request("/api/status", "X-Forwarded-For: 172.17.0.5"), 200, "the public part is for any client");

QBitcoin::Password->set_password("secret");
my $auth = "Authorization: Basic " . encode_base64("admin:secret", "");
is(request("/wallet/my_addresses", "X-Forwarded-For: 127.0.0.1"), 401, "with a wallet password a local client needs it");
is(request("/wallet/my_addresses", "X-Forwarded-For: 203.0.113.7", $auth), 200, "and it opens the wallet to any client of the proxy");

done_testing();
