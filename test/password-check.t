#!/usr/bin/env perl
use warnings;
use strict;

# The check of the wallet password presented by an RPC or REST request: the length of
# the password is limited before the key derivation, the brute-force counters of RPC
# and REST are separate, the limit is applied by the master before the request gets to
# a snapshot worker, and the key derivation of a request which is not read-only runs
# in a worker too, not in the main loop.

use FindBin '$Bin';
use lib ("$Bin/../lib", "$Bin/lib");

use Test::More;
use Test::MockModule;
use HTTP::Response;
use MIME::Base64 qw(encode_base64);
use Cpanel::JSON::XS;
use Time::HiRes ();
use Socket qw(AF_UNIX SOCK_STREAM PF_UNSPEC);
use QBitcoin::Test::ORM;
use QBitcoin::Const;
use QBitcoin::RPC::Const;
use QBitcoin::Config;
use QBitcoin::Connection qw(socket_set_blocking);
use QBitcoin::REST; # not loaded by QBitcoin::Connection itself
use QBitcoin::Password;
use QBitcoin::Password::Throttle qw(throttle_key throttle_delay);
use QBitcoin::Wallet::Crypt qw(generate_master_key wrap_master_key unwrap_master_key store_master_key);
use QBitcoin::Fork;

$config->{regtest} = 1;
$config->{snapshot_max_age} = 60;
$SIG{PIPE} = 'IGNORE'; # as in the main loop

my $JSON = Cpanel::JSON::XS->new;

# The real functions are taken before they are mocked: original() of an old
# Test::MockModule does not give them
my $pbkdf2 = \&QBitcoin::Password::pbkdf2;
my $crypt_pbkdf2 = \&QBitcoin::Wallet::Crypt::pbkdf2;
my $check_password = \&QBitcoin::Password::check_password;

# The key derivation is counted and made fast; @KEY_LEN is what it was given as the password
my ($PBKDF2, $CRYPT_PBKDF2, @KEY_LEN) = (0, 0);
my $password_mock = Test::MockModule->new('QBitcoin::Password');
$password_mock->mock('pbkdf2', sub { $PBKDF2++; push @KEY_LEN, length($_[0]); $pbkdf2->($_[0], $_[1], 1000, $_[3], $_[4]) });
my $crypt_mock = Test::MockModule->new('QBitcoin::Wallet::Crypt');
$crypt_mock->mock('pbkdf2', sub { $CRYPT_PBKDF2++; $crypt_pbkdf2->($_[0], $_[1], 1000, $_[3], $_[4]) });
# The checks made by this process; those of the workers are not seen here
my $CHECKS = 0;
$password_mock->mock('check_password', sub { $CHECKS++; $check_password->(@_) });

# Frozen time for the lockout windows
my $NOW = 1_000_000;
my $throttle_mock = Test::MockModule->new('QBitcoin::Password::Throttle');
$throttle_mock->mock('_now', sub { $NOW });
$throttle_mock->mock('Warningf', sub {});
my $rpc_mock = Test::MockModule->new('QBitcoin::RPC');
$rpc_mock->mock('Warningf', sub {});
$rpc_mock->mock('cmd_walletunlock', sub { $_[0]->response_ok({ pid => $$ }) });
my $rest_mock = Test::MockModule->new('QBitcoin::REST');
$rest_mock->mock('set_generate', sub { $_[0]->http_ok({ pid => $$ }) });

# --- The length of the presented password ---

my $max_len = QBitcoin::Password::MAX_LEN();
QBitcoin::Password->set_password("pass1");
$PBKDF2 = 0;
ok(!QBitcoin::Password->check_password("x" x ($max_len + 1)), "a password longer than the limit does not match");
is($PBKDF2, 0, "and no key derivation is made for it");
ok(!QBitcoin::Password->check_password("x" x $max_len), "a wrong password of the maximum length does not match");
is($PBKDF2, 1, "after the key derivation");
ok(!eval { QBitcoin::Password->check_password("\x{100}") } && !$@, "a password with a wide character does not match, without an exception");
ok(QBitcoin::Password->check_password("pass1"), "the password matches");

# A password longer than the hmac block: the hash made of the password itself matches
my $long = join("", map { chr(33 + $_ % 90) } 1 .. 200);
my $salt = "0123456789abcdef";
QBitcoin::Password::_store(sprintf("pbkdf2-sha256\$1000\$%s\$%s",
    encode_base64($salt, ""), encode_base64($pbkdf2->($long, $salt, 1000, "SHA256", 32), "")));
@KEY_LEN = ();
ok(QBitcoin::Password->check_password($long), "a long password matches the hash derived of the password itself");
is_deeply(\@KEY_LEN, [ 32 ], "and the key derivation got its hash, not all its bytes");
ok(!QBitcoin::Password->check_password($long . "x"), "another long password does not match");
QBitcoin::Password->set_password($long);
ok(QBitcoin::Password->check_password($long), "a long password matches after it is set");
ok(!QBitcoin::Password->check_password(substr($long, 0, 64)), "its first block does not");

# The master key of the wallet
QBitcoin::Password->set_password("pass1");
my $master = generate_master_key();
store_master_key(wrap_master_key($master, "pass1"));
$CRYPT_PBKDF2 = 0;
is(unwrap_master_key("x" x ($max_len + 1)), undef, "the master key is not unwrapped with a password longer than the limit");
is($CRYPT_PBKDF2, 0, "and no key derivation is made for it");
is(unwrap_master_key("pass1"), $master, "the master key is unwrapped with the password");
store_master_key(undef);

# --- Requests ---

my $next_port = 40000;

sub addr { IPV6_V4_PREFIX . pack("C4", split(/\./, $_[0])) }
sub key  { pack("C", $_[0]) . throttle_key(addr($_[1])) }

# A client connection as the main loop creates it, with the request already received.
# Returns the connection and the client's end of the socket
sub send_request {
    my ($type_id, $ip, $request) = @_;
    socketpair(my $client, my $server, AF_UNIX, SOCK_STREAM, PF_UNSPEC)
        or die "socketpair: $!";
    socket_set_blocking($server, 0);
    my $connection = QBitcoin::Connection->new(
        type_id   => $type_id,
        socket    => $server,
        state     => STATE_CONNECTED,
        host      => $ip,
        ip        => $ip,
        addr      => addr($ip),
        port      => $next_port++,
        my_ip     => "127.0.0.1",
        my_port   => 1234,
        my_addr   => addr("127.0.0.1"),
        direction => DIR_IN,
    );
    $connection->recvbuf = $request;
    $connection->protocol->receive();
    return { connection => $connection, client => $client };
}

sub rpc_request {
    my ($ip, $method, $params, %extra) = @_;
    my $body = $JSON->encode({ method => $method, params => $params, %extra });
    return send_request(PROTOCOL_RPC, $ip,
        "POST / HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: " . length($body) . "\r\n\r\n$body");
}

sub rest_request {
    my ($ip, $method, $path, $password, $body, $forwarded) = @_;
    my $auth = defined($password) ? "Authorization: Basic " . encode_base64("admin:$password", "") . "\r\n" : "";
    $body //= "";
    my $content = length($body) ? "Content-Type: application/json\r\nContent-Length: " . length($body) . "\r\n" : "";
    $content .= "X-Forwarded-For: $forwarded\r\n" if defined $forwarded;
    return send_request(PROTOCOL_REST, $ip, "$method $path HTTP/1.1\r\n$auth$content\r\n$body");
}

# What the main loop does for the workers
sub pump {
    my ($rin, $win) = ("", "");
    QBitcoin::Fork->prepare_select(\$rin, \$win);
    select($rin, $win, undef, 0.05);
    QBitcoin::Fork->reap();
    QBitcoin::Fork->process_io($rin, $win);
}

sub parse_response {
    my ($data) = @_;
    my $http_response = HTTP::Response->parse($data);
    my $content = eval { $JSON->decode($http_response->content) };
    return {
        code    => $http_response->code,
        content => $content // $http_response->content,
        error   => ref($content) eq "HASH" && ref($content->{error}) ? $content->{error} : {},
        result  => ref($content) eq "HASH" ? $content->{result} : undef,
    };
}

# The response which is there already, without any work of the workers
sub answered {
    my ($req) = @_;
    my $rin = "";
    vec($rin, fileno($req->{client}), 1) = 1;
    select($rin, undef, undef, 0)
        or return undef;
    sysread($req->{client}, my $data, 65536)
        or return undef;
    return parse_response($data);
}

# Wait for the response to the request; the connection is closed after it
sub response {
    my ($req) = @_;
    my $data = "";
    my $deadline = Time::HiRes::time() + 10;
    while (Time::HiRes::time() < $deadline) {
        my $rin = "";
        vec($rin, fileno($req->{client}), 1) = 1;
        if (select($rin, undef, undef, 0)) {
            sysread($req->{client}, $data, 65536, length($data))
                or last;
            next;
        }
        pump();
    }
    close($req->{client});
    return length($data) ? parse_response($data) : undef;
}

sub rpc  { response(rpc_request(@_)) }
sub rest { response(rest_request(@_)) }

my $generate = $JSON->encode({ generate => Cpanel::JSON::XS::false });
my $req;

# --- A request which is not read-only: the key derivation is not made by the master ---

$CHECKS = 0;
my $res = rest("10.0.0.1", "POST", "/admin/generate", "wrong", $generate);
is($res->{code}, 401, "REST POST with a wrong password is rejected");
is($CHECKS, 0, "and the master has not checked the password itself");
is(throttle_delay(key(PROTOCOL_REST, "10.0.0.1")), 1, "the master has counted the failure");
$res = rest("10.0.0.2", "POST", "/admin/generate", "pass1", $generate);
is($res->{code}, 200, "REST POST with the password is accepted");
is($res->{content}->{pid}, $$, "and is processed by the master");
is($CHECKS, 0, "which has not checked the password itself");

$res = rpc("10.0.0.1", "walletunlock", [], password => "wrong");
is($res->{error}->{code}, ERR_WALLET_PASSWORD_INCORRECT, "RPC command with a wrong password is rejected");
is($res->{error}->{message}, "Incorrect wallet password", "as an incorrect password");
is($CHECKS, 0, "and the master has not checked the password itself");
is(throttle_delay(key(PROTOCOL_RPC, "10.0.0.1")), 1, "the master has counted the failure");
$res = rpc("10.0.0.2", "walletunlock", [], password => "pass1");
is($res->{result}->{pid}, $$, "RPC command with the password is processed by the master");
is($CHECKS, 0, "which has not checked the password itself");

# --- The counters of RPC and REST are separate ---

$NOW += 3600 * 2;
$res = rpc("127.0.0.1", "walletunlock", [], password => "wrong");
is($res->{error}->{code}, ERR_WALLET_PASSWORD_INCORRECT, "wrong password by RPC from the local address");
$res = rpc("127.0.0.1", "walletunlock", [], password => "pass1");
like($res->{error}->{message}, qr/Too many failed wallet password attempts/, "locks out the local RPC clients");
$res = rest("127.0.0.1", "GET", "/admin/password", "pass1");
is($res->{code}, 200, "and does not lock out the local REST clients");
$NOW += 3600 * 2;
$res = rest("127.0.0.1", "GET", "/admin/password", "wrong");
is($res->{code}, 401, "wrong password by REST from the local address");
$res = rest("127.0.0.1", "GET", "/admin/password", "pass1");
is($res->{code}, 429, "locks out the local REST clients");
$res = rpc("127.0.0.1", "walletunlock", [], password => "pass1");
is($res->{result}->{pid}, $$, "and does not lock out the local RPC clients");

# --- One attempt for a lockout window, whatever the number of the workers ---

my $key = key(PROTOCOL_REST, "10.0.0.3");
rest("10.0.0.3", "GET", "/admin/password", "pass1");
my @workers = QBitcoin::Fork->workers;
$res = rest("10.0.0.3", "GET", "/admin/password", "wrong");
is($res->{code}, 401, "wrong password in a read-only request");
is(throttle_delay($key), 1, "the failure is counted");
is_deeply([ QBitcoin::Fork->workers ], \@workers, "and it does not retire the workers");
$NOW += 2;
my @req = map { rest_request("10.0.0.3", "GET", "/admin/password", "wrong$_") } 1 .. 3;
is(answered($req[0]), undef, "the next attempt after the lockout is being checked");
is(answered($req[$_])->{code}, 429, "request $_ of the same client which came meanwhile is locked out") foreach 1, 2;
is(response($req[0])->{code}, 401, "the attempt has failed");
is(throttle_delay($key), 2, "and it is the only one counted");
close($_->{client}) foreach @req[1, 2];

$NOW += 3;
@req = map { rest_request("10.0.0.3", "GET", "/admin/password", $_) } "pass1", "wrong";
is(answered($req[1])->{code}, 429, "a request which came while the password of the client is being checked is locked out");
is(response($req[0])->{code}, 200, "the password is accepted");
is(throttle_delay($key), 0, "and the client is not locked out anymore");
close($req[1]->{client});
$res = rest("10.0.0.3", "GET", "/admin/password", "wrong");
is(throttle_delay($key), 1, "the failures of the client are counted from the start after that");

# A client without failures is not limited
@req = map { rest_request("10.0.0.4", "GET", "/admin/password", "pass1") } 1 .. 3;
is_deeply([ map { response($_)->{code} } @req ], [ 200, 200, 200 ], "requests of one client with the password are processed at once");

# --- A request refused before the password is looked at is not an attempt ---

my $body = $JSON->encode({ method => "walletunlock", params => [], password => "wrong" });
$req = send_request(PROTOCOL_RPC, "10.0.0.8",
    "POST / HTTP/1.1\r\nContent-Type: text/plain\r\nContent-Length: " . length($body) . "\r\n\r\n$body");
$res = answered($req);
is($res && $res->{error}->{message}, "Incorrect content-type", "RPC request of a wrong content type is refused at once");
is(throttle_delay(key(PROTOCOL_RPC, "10.0.0.8")), 0, "and its wrong password is not counted");
close($req->{client});
$req = send_request(PROTOCOL_REST, "10.0.0.8",
    "POST /admin/generate HTTP/1.1\r\nAuthorization: Basic " . encode_base64("admin:wrong", "")
    . "\r\nContent-Type: text/plain\r\nContent-Length: " . length($generate) . "\r\n\r\n$generate");
$res = answered($req);
is($res && $res->{code}, 400, "REST request of a wrong content type is refused at once");
is(throttle_delay(key(PROTOCOL_REST, "10.0.0.8")), 0, "and its wrong password is not counted");
close($req->{client});
$res = rpc("10.0.0.8", "walletunlock", "none", password => "wrong");
is($res->{error}->{message}, "Incorrect request", "RPC request without the list of parameters is refused");
is(throttle_delay(key(PROTOCOL_RPC, "10.0.0.8")), 0, "and its wrong password is not counted");

# --- An empty password is not an attempt ---

$config->{allow_password_reset} = 1;
($CHECKS, $PBKDF2) = (0, 0);
$res = rpc("10.0.0.5", "setwalletpassword", ["pass2"], password => "");
is($res->{error}->{code}, ERR_CONFIRMATION_REQUIRED, "setwalletpassword with an empty current password asks to confirm the reset");
is($PBKDF2, 0, "no key derivation is made for it");
is(throttle_delay(key(PROTOCOL_RPC, "10.0.0.5")), 0, "and it is not counted as a failed attempt");
$res = rpc("10.0.0.5", "walletunlock", [], password => "");
is($res->{error}->{code}, ERR_WALLET_PASSWORD_INCORRECT, "a gated command with an empty password is rejected");
is(throttle_delay(key(PROTOCOL_RPC, "10.0.0.5")), 0, "and it is not counted either");
$res = rest("10.0.0.5", "GET", "/admin/password", "");
is($res->{code}, 401, "REST request with an empty password is rejected");
is(throttle_delay(key(PROTOCOL_REST, "10.0.0.5")), 0, "and it is not counted");
is($PBKDF2, 0, "no key derivation for the empty passwords");
delete $config->{allow_password_reset};

# --- A password longer than the limit is a failed attempt ---

$res = rest("10.0.0.6", "POST", "/admin/generate", "x" x ($max_len + 1), $generate);
is($res->{code}, 401, "REST POST with a password longer than the limit is rejected");
is(throttle_delay(key(PROTOCOL_REST, "10.0.0.6")), 1, "and is counted as a failed attempt");

# --- The password is changed while a worker checks it ---

$CHECKS = 0;
$req = rest_request("10.0.0.7", "POST", "/admin/generate", "pass1", $generate);
is(answered($req), undef, "the password of the request is being checked");
QBitcoin::Password->set_password("pass3");
is(response($req)->{code}, 401, "the request with the old password is rejected after the password is changed");
is($CHECKS, 1, "by the check the master has made itself");

# --- The clients of a local proxy are counted by the address the proxy tells ---

my $proxy = "127.0.0.1";
$res = rest($proxy, "POST", "/admin/generate", "wrong", $generate, "10.9.0.1");
is($res->{code}, 401, "a wrong password of a client of the local proxy is rejected");
is(throttle_delay(key(PROTOCOL_REST, "10.9.0.1")), 1, "the failure is counted for the address of the client");
is(throttle_delay(key(PROTOCOL_REST, $proxy)), 0, "and not for the proxy");
$res = rest($proxy, "GET", "/admin/password", "wrong", undef, "10.9.0.2");
is($res->{code}, 401, "a wrong password of a read-only request of another client is rejected");
is(throttle_delay(key(PROTOCOL_REST, "10.9.0.2")), 1, "and is counted for its address");
$res = rest($proxy, "POST", "/admin/generate", "pass3", $generate, "10.9.0.1");
is($res->{code}, 429, "the client which failed is locked out");
$res = rest($proxy, "POST", "/admin/generate", "pass3", $generate, "10.9.0.3");
is($res->{code}, 200, "one more client of the proxy is not");
$res = rest($proxy, "POST", "/admin/generate", "pass3", $generate);
is($res->{code}, 200, "and neither is a local client itself");
# A proxy which appends: the last address is the one it has seen
$res = rest($proxy, "POST", "/admin/generate", "pass3", $generate, "10.9.0.3, 10.9.0.1");
is($res->{code}, 429, "the locked client does not get another counter by an address it sends itself");
$res = rest($proxy, "POST", "/admin/generate", "wrong", $generate, "10.9.0.1, 10.9.0.4");
is(throttle_delay(key(PROTOCOL_REST, "10.9.0.4")), 1, "and a client does not put its failure on an address it sends");
$res = rest($proxy, "POST", "/admin/generate", "wrong", $generate, "2001:db8:1:2::5");
is(throttle_delay(pack("C", PROTOCOL_REST) . pack("n4", 0x2001, 0xdb8, 1, 2)), 1, "an IPv6 client of the proxy is counted by its network");
$res = rest($proxy, "POST", "/admin/generate", "wrong", $generate, "unknown");
is(throttle_delay(key(PROTOCOL_REST, $proxy)), 1, "what is not an address is counted for the proxy");
# The header of a client which is not local is its own word
$res = rest("10.9.0.5", "POST", "/admin/generate", "wrong", $generate, "10.9.0.6");
is($res->{code}, 401, "a wrong password of a remote client is rejected");
is(throttle_delay(key(PROTOCOL_REST, "10.9.0.5")), 1, "a remote client is counted by its own address");
is(throttle_delay(key(PROTOCOL_REST, "10.9.0.6")), 0, "and not by the one it names");
$res = rest("10.9.0.5", "POST", "/admin/generate", "pass3", $generate, "10.9.0.7");
is($res->{code}, 429, "so it does not leave the lockout by naming another one");

# --- Without workers the master checks the password ---

$NOW += 3600 * 2;
$config->{fork_requests} = 0;
$CHECKS = 0;
$res = rest("10.0.0.1", "POST", "/admin/generate", "wrong", $generate);
is($res->{code}, 401, "REST POST with a wrong password is rejected without workers");
is($CHECKS, 1, "by the master");
is(throttle_delay(key(PROTOCOL_REST, "10.0.0.1")), 1, "the failure is counted");
$res = rest("10.0.0.1", "POST", "/admin/generate", "pass3", $generate);
is($res->{code}, 429, "and the client is locked out");
is($CHECKS, 1, "before its password is checked");
$NOW += 2;
$res = rest("10.0.0.1", "POST", "/admin/generate", "pass3", $generate);
is($res->{code}, 200, "the password is accepted after the lockout");
is(throttle_delay(key(PROTOCOL_REST, "10.0.0.1")), 0, "and the failures are forgotten");
delete $config->{fork_requests};

QBitcoin::Fork->close_workers();

done_testing();
