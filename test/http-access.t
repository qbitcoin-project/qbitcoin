#! /usr/bin/env perl
use warnings;
use strict;

# RPC and the /wallet, /admin part of REST trust a local client. A web page opened in
# the browser of the same host is not one, whether it asks as another site (no json
# content type) or under its own name resolved to our address (Origin, Host).

use FindBin '$Bin';
use lib ("$Bin/../lib", "$Bin/lib");

use Test::More;
use Test::MockModule;
use HTTP::Response;
use Cpanel::JSON::XS;
use MIME::Base64 qw(encode_base64);
use Socket qw(AF_UNIX SOCK_STREAM PF_UNSPEC);
use QBitcoin::Test::ORM;
use QBitcoin::Const;
use QBitcoin::Config;
use QBitcoin::Connection qw(socket_set_blocking);
use QBitcoin::REST; # not loaded by QBitcoin::Connection itself
use QBitcoin::Password;
use QBitcoin::Password::Throttle qw(throttle_key throttle_delay);
use QBitcoin::StakingKey;
use QBitcoin::Delegation;

$config->{regtest} = 1;
$config->{fork_requests} = 0;
$SIG{PIPE} = 'IGNORE'; # as in the main loop

my $JSON = Cpanel::JSON::XS->new;
my $LOCAL_ADDR = IPV6_V4_PREFIX . pack("C4", 127, 0, 0, 1);
my $next_port = 40000;

# Send the request by a new connection from the local host, as the main loop does.
# Returns the response; its content is decoded if it is json
sub request {
    my ($type_id, $method, $path, $headers, $body) = @_;
    $body //= "";
    my $data = "$method $path HTTP/1.1\r\n" . join("", map { "$_\r\n" } @$headers) .
        "Content-Length: " . length($body) . "\r\n\r\n" . $body;
    socketpair(my $client, my $server, AF_UNIX, SOCK_STREAM, PF_UNSPEC)
        or die "socketpair: $!";
    socket_set_blocking($server, 0);
    my $connection = QBitcoin::Connection->new(
        type_id   => $type_id,
        socket    => $server,
        state     => STATE_CONNECTED,
        host      => "127.0.0.1",
        ip        => "127.0.0.1",
        addr      => $LOCAL_ADDR,
        port      => $next_port++,
        my_ip     => "127.0.0.1",
        my_port   => 1234,
        my_addr   => $LOCAL_ADDR,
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
    $response = HTTP::Response->parse($response);
    if (($response->content_type // "") eq "application/json") {
        $response->{json} = $JSON->decode($response->content);
    }
    return $response;
}

sub rpc {
    my ($headers, $method, @params) = @_;
    return request(PROTOCOL_RPC, POST => "/", $headers, $JSON->encode({ method => $method, params => \@params }));
}

sub rest {
    my ($method, $path, $headers, $body) = @_;
    return request(PROTOCOL_REST, $method, $path, $headers, defined($body) ? $JSON->encode($body) : undef);
}

my @JSON_TYPE = ("Content-Type: application/json");
my @LOCAL     = ("Host: 127.0.0.1:9558");
my @REBOUND   = ("Host: evil.example:9558");

# --- REST without a wallet password: the local user only ---

foreach my $host ("127.0.0.1:9558", "127.0.0.1", "localhost:9558", "LocalHost", "[::1]:9558", "127.8.9.10:9558") {
    my $response = rest(GET => "/wallet/my_addresses", [ "Host: $host" ]);
    is($response && $response->code, 200, "rest: the local user comes as $host");
}
my $response = rest(GET => "/wallet/my_addresses", []);
is($response && $response->code, 200, "rest: or with no Host header, which is not a browser");

foreach my $host ("evil.example:9558", "evil.example", "127.0.0.1.evil.example:9558", "localhost.evil.example",
        "10.0.0.5:9558", "[2001:db8::1]:9558") {
    $response = rest(GET => "/wallet/my_addresses", [ "Host: $host" ]);
    is($response && $response->code, 403, "rest: a page which was loaded as $host reads nothing of the wallet");
}
$response = rest(GET => "/wallet/my_addresses", [ "Host: 127.0.0.1:9558", "Host: evil.example:9558" ]);
is($response && $response->code, 403, "rest: nor does a request with two Host headers");
$response = rest(POST => "/wallet/transaction/create", [ @REBOUND, @JSON_TYPE ], { inputs => [], outputs => [] });
is($response && $response->code, 403, "rest: such a page creates no transaction");
$response = rest(POST => "/admin/password", [ @REBOUND, @JSON_TYPE ], { password => "evil" });
is($response && $response->code, 403, "rest: and sets no wallet password");
ok(!QBitcoin::Password->is_set, "rest: the password is not set indeed");
$response = rest(GET => "/api/status", [ @REBOUND ]);
is($response && $response->code, 200, "rest: the public part is served under any name");

# --- REST: a request which needs no body needs the content type ---

foreach my $type ([], [ "Content-Type: text/plain" ], [ "Content-Type: application/x-www-form-urlencoded" ]) {
    $response = rest(POST => "/wallet/staking_key/new", [ @LOCAL, @$type ]);
    is($response && $response->code, 400, "rest: no staking key by a request with " . ($type->[0] // "no content type"));
}
is(scalar(QBitcoin::StakingKey->list), 0, "rest: no staking key was created");
$response = rest(POST => "/wallet/staking_key/new", [ @LOCAL, @JSON_TYPE ]);
is($response && $response->code, 200, "rest: the json request creates one");
my $staking_pkh = $response->{json}->{pubkeyhash};
is(scalar(QBitcoin::StakingKey->list), 1, "rest: it is stored");

$response = rest(POST => "/wallet/my_address/new", [ @LOCAL, @JSON_TYPE ], { delegate_pubkeyhash => $staking_pkh });
my $owner_pkh = $response->{json}->{pubkeyhash};
$response = rest(POST => "/wallet/delegation/add", [ @LOCAL, @JSON_TYPE ], { owner_pubkeyhash => $owner_pkh });
is($response && $response->code, 200, "rest: delegation is added");
my $delegation_address = $response->{json}->{address};

$response = rest(POST => "/wallet/delegation/$delegation_address/remove", [ @LOCAL ]);
is($response && $response->code, 400, "rest: delegation is not removed by a request with no content type");
is(scalar(QBitcoin::Delegation->list), 1, "rest: it is still there");

# --- RPC: a request of a web page is not a request of the local administrator ---

sub rpc_error { $_[0] && $_[0]->{json} && $_[0]->{json}->{error} && $_[0]->{json}->{error}->{message} }

$response = rpc([], setwalletpassword => "evil");
is(rpc_error($response), "Incorrect content-type", "rpc: no command by a request with no content type");
$response = rpc([ "Content-Type: text/plain" ], setwalletpassword => "evil");
is(rpc_error($response), "Incorrect content-type", "rpc: nor by a text/plain one");
# The page was loaded under its own name which was then resolved to our address
$response = rpc([ @JSON_TYPE, "Host: evil.example:9556", "Origin: http://evil.example:9556" ], setwalletpassword => "evil");
like(rpc_error($response), qr/web page/, "rpc: no command for a page which has become the same site");
$response = rpc([ @JSON_TYPE, "Host: 127.0.0.1:9556", "Origin: null" ], setwalletpassword => "evil");
like(rpc_error($response), qr/web page/, "rpc: nor for a page which hides its origin");
ok(!QBitcoin::Password->is_set, "rpc: the password is not set by these requests");

$response = rpc([ @JSON_TYPE, "Host: node.example.com:9556" ], "ping");
is($response && $response->code, 200, "rpc: a client which comes by a dns name is served");
$response = rpc([ @JSON_TYPE ], "ping");
is($response && $response->code, 200, "rpc: so is a client with no Host header");
$response = rpc([ @JSON_TYPE, "Host: 127.0.0.1:9556" ], setwalletpassword => "secret");
ok($response && !$response->{json}->{error}, "rpc: the local administrator sets the password");
ok(QBitcoin::Password->check_password("secret"), "rpc: it is the one he gave");

# A rejected request is not an attempt to guess the password
{
    my $checks = 0;
    my $check_password = \&QBitcoin::Password::check_password;
    my $password_mock = Test::MockModule->new('QBitcoin::Password');
    $password_mock->mock('check_password', sub { $checks++; goto &$check_password });
    $response = request(PROTOCOL_RPC, POST => "/", [ @JSON_TYPE, "Host: evil.example:9556", "Origin: http://evil.example:9556" ],
        $JSON->encode({ method => "walletunlock", params => [], password => "guess" }));
    like(rpc_error($response), qr/web page/, "rpc: no password guess for a page");
    is($checks, 0, "rpc: the password was not checked");
    is(throttle_delay(pack("C", PROTOCOL_RPC) . throttle_key($LOCAL_ADDR)), 0, "rpc: and the local clients are not locked out");
}

# --- REST with the wallet password: any name, the same content type rule ---

my @AUTH = ("Authorization: Basic " . encode_base64("admin:secret", ""));

$response = rest(GET => "/wallet/my_addresses", [ @LOCAL ]);
is($response && $response->code, 401, "rest: the local user needs the password now");
$response = rest(GET => "/wallet/my_addresses", [ "Host: node.example.com", @AUTH ]);
is($response && $response->code, 200, "rest: with the password the wallet is served under any name");
# The browser adds the password it remembers to a form of another site
$response = rest(POST => "/wallet/delegation/$delegation_address/remove", [ @LOCAL, @AUTH ]);
is($response && $response->code, 400, "rest: delegation is not removed by a request with no content type and the password");
$response = rest(POST => "/wallet/staking_key/new", [ @LOCAL, @AUTH ]);
is($response && $response->code, 400, "rest: no staking key by such a request");
is(scalar(QBitcoin::Delegation->list), 1, "rest: delegation is still there");
is(scalar(QBitcoin::StakingKey->list), 1, "rest: and no new staking key");
$response = rest(POST => "/wallet/delegation/$delegation_address/remove", [ @LOCAL, @AUTH, @JSON_TYPE ]);
is($response && $response->code, 200, "rest: the json request removes the delegation");
is(scalar(QBitcoin::Delegation->list), 0, "rest: it is removed");

done_testing();
