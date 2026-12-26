#!/usr/bin/env perl
use warnings;
use strict;

# The requests which wait for a free snapshot worker (QBitcoin::Fork) are served by
# clients in turn. For a request passed by a local proxy the client is the one the
# proxy names in X-Forwarded-For, not the proxy: its clients do not wait for each other.

use FindBin '$Bin';
use lib ("$Bin/../lib", "$Bin/lib");

use Test::More;
use Test::MockModule;
use HTTP::Response;
use Cpanel::JSON::XS;
use Time::HiRes ();
use Socket qw(AF_UNIX SOCK_STREAM PF_UNSPEC);
use QBitcoin::Test::ORM;
use QBitcoin::Const;
use QBitcoin::Config;
use QBitcoin::Connection qw(socket_set_blocking);
use QBitcoin::REST; # not loaded by QBitcoin::Connection itself
use QBitcoin::Fork;

$config->{regtest} = 1;
$config->{snapshot_max_age} = 60;
$config->{max_fork_children} = 1; # so the order of the answers is the order of the queue
$SIG{PIPE} = 'IGNORE'; # as in the main loop

my $JSON = Cpanel::JSON::XS->new;

# Each request is answered with its number in the worker
our $SEQ = 0;
my $rest_mock = Test::MockModule->new('QBitcoin::REST');
$rest_mock->mock('process_request', sub { $_[0]->http_ok({ pid => $$, seq => ++$SEQ }) });

my $next_port = 40000;
my $PROXY = "127.0.0.1";

sub addr { IPV6_V4_PREFIX . pack("C4", split(/\./, $_[0])) }

# A client connection from $ip as the main loop creates it, with a read-only request
# already received; $forwarded is the X-Forwarded-For header of the request.
# Returns the connection and the client's end of the socket
sub request {
    my ($ip, $forwarded) = @_;
    socketpair(my $client, my $server, AF_UNIX, SOCK_STREAM, PF_UNSPEC)
        or die "socketpair: $!";
    socket_set_blocking($server, 0);
    my $connection = QBitcoin::Connection->new(
        type_id   => PROTOCOL_REST,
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
    my $header = defined($forwarded) ? "X-Forwarded-For: $forwarded\r\n" : "";
    $connection->recvbuf = "GET /api/blocks/tip/height HTTP/1.0\r\nHost: localhost\r\n$header\r\n";
    $connection->protocol->receive();
    return { connection => $connection, client => $client };
}

# What the main loop does for the workers
sub pump {
    my ($rin, $win) = ("", "");
    QBitcoin::Fork->prepare_select(\$rin, \$win);
    select($rin, $win, undef, 0.05);
    QBitcoin::Fork->reap();
    QBitcoin::Fork->process_io($rin, $win);
}

# Wait for the response to the request (the connection is closed after it);
# returns the number the request had in the worker
sub served {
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
    length($data)
        or return undef;
    my $content = eval { $JSON->decode(HTTP::Response->parse($data)->content) };
    return ref($content) eq "HASH" ? $content->{seq} : undef;
}

# The requests come in the order of the list while the only worker is busy:
# [ name, address of the connection, X-Forwarded-For ]. Returns their names in the
# order they were processed
sub queue_order {
    my (@requests) = @_;
    my $busy = request("192.0.2.1"); # takes the worker
    my @waiting = map { request(@$_[1, 2]) } @requests;
    is(QBitcoin::Fork->queued, scalar(@requests), "all the requests wait for the busy worker");
    served($busy);
    my %seq;
    $seq{$requests[$_]->[0]} = served($waiting[$_]) // 0 foreach 0 .. $#requests;
    is(QBitcoin::Fork->queued, 0, "and all of them are processed");
    return [ sort { $seq{$a} <=> $seq{$b} } keys %seq ];
}

my $ALICE = "203.0.113.1";
my $BOB = "203.0.113.2";
my $REMOTE = "198.51.100.9";

# --- Two clients of the local proxy ---

my $order = queue_order(
    (map { [ "alice$_", $PROXY, $ALICE ] } 1 .. 5),
    [ "bob1", $PROXY, $BOB ],
);
is_deeply($order, [ qw(alice1 bob1 alice2 alice3 alice4 alice5) ],
    "a client of the local proxy does not wait for all the requests of another its client");

# The proxy adds the address of its client to what the client has sent
$order = queue_order(
    [ "alice1", $PROXY, "$BOB, $ALICE" ],
    [ "alice2", $PROXY, "$BOB, $ALICE" ],
    [ "alice3", $PROXY, "$BOB, $ALICE" ],
    [ "bob1", $PROXY, $BOB ],
    [ "bob2", $PROXY, $BOB ],
);
is_deeply($order, [ qw(alice1 bob1 alice2 bob2 alice3) ],
    "the client is the last address of the header: an address the client has sent itself is not its turn");

# --- The header of a client which is not local ---

$order = queue_order(
    [ "alice1", $PROXY, $ALICE ],
    [ "alice2", $PROXY, $ALICE ],
    [ "alice3", $PROXY, $ALICE ],
    [ "remote1", $REMOTE, $BOB ],
    [ "remote2", $REMOTE, $BOB ],
    [ "remote3", $REMOTE, $BOB ],
    [ "bob1", $PROXY, $BOB ],
);
is_deeply($order, [ qw(alice1 remote1 bob1 alice2 remote2 alice3 remote3) ],
    "a remote client is counted by its own address, not by the one it names in the header");

# --- Local clients without the proxy ---

$order = queue_order(
    [ "local1", $PROXY, undef ],
    [ "local2", $PROXY, undef ],
    [ "local3", $PROXY, "not-an-address" ],
    [ "alice1", $PROXY, $ALICE ],
    [ "alice2", $PROXY, $ALICE ],
);
is_deeply($order, [ qw(local1 alice1 local2 alice2 local3) ],
    "a local request with no client address in the header is a request of the local client");

QBitcoin::Fork->close_workers();

done_testing();
