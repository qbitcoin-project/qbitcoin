#! /usr/bin/env perl
use warnings;
use strict;

# A proxy may give access to /api/ only and choose it by the path as the proxy understands
# it, while we get the path as the client has written it. A path which we could understand
# in another way than the proxy is refused: it was a way to /wallet and /admin.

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

# Send the request by a new local connection, as the main loop does.
# Returns the http code and the message of the response
sub request {
    my ($method, $path, @headers) = @_;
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
    my $body = $method eq "POST" ? "{}" : "";
    push @headers, "Content-Type: application/json", "Content-Length: " . length($body) if $method eq "POST";
    $connection->recvbuf = "$method $path HTTP/1.0\r\n" . join("", map { "$_\r\n" } @headers) . "\r\n$body";
    if (!defined eval { $connection->protocol->receive() }) {
        diag("receive() died: $@");
        return "";
    }
    my $rin = "";
    vec($rin, fileno($client), 1) = 1;
    select($rin, undef, undef, 0)
        or return "";
    my $data = "";
    1 while sysread($client, $data, 65536, length($data));
    my $response = HTTP::Response->parse($data);
    return $response->code . " " . $response->message;
}

my $UNKNOWN = "404 Unknown request";

# What the refused paths below would be taken for
like(request(GET => $_), qr/^200 /, "GET $_") foreach qw(
    /api/status
    /api/status?x=/../;y//z
    /%61pi/status
    http://localhost/api/status
    /wallet/my_addresses
    /wallet/staking_keys
    /wallet/delegations
    /admin/status
    /admin/peers
);
is(request(POST => "/wallet/transaction/create"), "400 Invalid request body", "POST /wallet/transaction/create");
is(request(POST => "/wallet/transaction/send"), "400 Invalid request body", "POST /wallet/transaction/send");

# Ambiguous paths
is(request(GET => $_), $UNKNOWN, "GET $_ is refused") foreach qw(
    /wallet;%2F..%2Fapi%2Fwallet/my_addresses
    /admin;%2F..%2Fapi%2Fadmin/status
    /wallet;/my_addresses
    /wallet/my_addresses;x
    /api/status;x
    //api/wallet/my_addresses
    //api/admin/status
    //api/status
    ///wallet/my_addresses
    http://localhost//wallet/my_addresses
    /wallet//my_addresses
    /wallet/my_addresses/../../api/status
    /wallet/my_addresses/%2e%2e/%2E./api/status
    /wallet/my_addresses/.
    /admin/status/../../api/status
    /api/../wallet/my_addresses
    /./api/status
    /api/block/../status
    /wallet%2Fmy_addresses
    /wallet/my_addresses%2F..%2F..%2Fapi/status
    /
    //
    wallet/my_addresses
    http://localhost
);
is(request(POST => $_), $UNKNOWN, "POST $_ is refused") foreach qw(
    /wallet;%2F..%2Fapi%2Fwallet/transaction/create
    /wallet;%2F..%2Fapi%2Fwallet/transaction/send
    //api/wallet/transaction/create
    /wallet/transaction/create/../../../api/tx
);

# Extra segments
is(request(GET => $_), $UNKNOWN, "GET $_: extra segment") foreach qw(
    /wallet/my_addresses/x
    /wallet/my_addresses/
    /wallet/staking_keys/x
    /wallet/delegations/x
    /admin/status/x
    /admin/peers/x
);
is(request(POST => $_), $UNKNOWN, "POST $_: extra segment") foreach qw(
    /wallet/transaction/create/x
    /wallet/transaction/send/x
);

# A refused path is no way to check the wallet password
QBitcoin::Password->set_password("secret");
my $auth = "Authorization: Basic " . encode_base64("admin:secret", "");
is(request(GET => "/wallet/my_addresses"), "401 Unauthorized", "the wallet needs the password");
like(request(GET => "/wallet/my_addresses", $auth), qr/^200 /, "and is opened by it");
foreach my $password ("secret", "wrong") {
    is(request(GET => "/wallet;x/my_addresses", "Authorization: Basic " . encode_base64("admin:$password", "")), $UNKNOWN,
        "a refused path gets the same answer with the password \"$password\"");
}

done_testing();
