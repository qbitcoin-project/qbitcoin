#! /usr/bin/env perl
use warnings;
use strict;

# The commands of one p2p connection are processed for RECEIVE_TIME_SLICE in a pass of the
# main loop, the rest of its buffer waits for the next passes. A peer which has sent a lot
# of requests at once does not keep the other peers waiting until all of them are served;
# its requests are processed pass by pass with no wait in select() and with nothing new read
# from it meanwhile, so none of them is lost if the peer has closed the connection after them.
# When nothing complete is left in the buffer the loop sleeps in select() again.

use FindBin '$Bin';
use lib ("$Bin/../lib", "$Bin/lib");

use Test::More;
use Test::MockModule;
use Scalar::Util qw(refaddr);
use Socket;

use QBitcoin::Test::ORM;
use QBitcoin::Const;
use QBitcoin::Config;
use QBitcoin::Crypto qw(checksum32);
use QBitcoin::Peer;
use QBitcoin::Connection;
use QBitcoin::Protocol;
use QBitcoin::ProtocolState qw(btc_synced);

my @select_timeout;
BEGIN {
    # installed before QBitcoin::Network is compiled to see the timeout of its select()
    *CORE::GLOBAL::select = sub {
        @_ == 4 or return CORE::select($_[0]);
        push @select_timeout, $_[3];
        return CORE::select($_[0], $_[1], $_[2], $_[3]);
    };
}

use QBitcoin::Network;

$config->{pinned_only} = 1; # no outgoing connections
$config->{generate} = 0;
$SIG{PIPE} = 'IGNORE'; # as in the main loop
btc_synced(1);

use constant PER_SLICE => 10; # commands of one connection which fit into its time slice

# The clock of receive(): each command takes no time, but for every PER_SLICE-th one of
# a connection, which takes more than the whole slice
my $clock = 1000;
my %handled;
my $common = Test::MockModule->new('QBitcoin::Protocol::Common');
$common->mock(time => sub { $clock });
my $protocol = Test::MockModule->new('QBitcoin::Protocol');
$protocol->mock(cmd_ping => sub {
    my $self = shift;
    $clock += 10 * RECEIVE_TIME_SLICE if ++$handled{refaddr($self)} % PER_SLICE == 0;
    return 0;
});

my $next_ip = 0;
sub peer_connection {
    socketpair(my $client, my $server, AF_UNIX, SOCK_STREAM, PF_UNSPEC)
        or die "socketpair: $!";
    QBitcoin::Connection::socket_set_blocking($_, 0) foreach $client, $server;
    my $peer = QBitcoin::Peer->get_or_create(
        ip        => IPV6_V4_PREFIX . pack("C4", 203, 0, 113, ++$next_ip),
        type_id   => PROTOCOL_QBITCOIN,
        transient => 1,
    );
    my $connection = QBitcoin::Connection->new(
        peer       => $peer,
        socket     => $server,
        state      => STATE_CONNECTED,
        state_time => time(),
        port       => 50000 + $next_ip,
        direction  => DIR_IN,
    );
    $connection->protocol->greeted(1);
    return ($client, $connection);
}

sub handled { $handled{refaddr($_[0]->protocol // $_[1])} // 0 }

my ($client, $connection) = peer_connection();
my $ping = pack("a4a12Va4", $connection->protocol->magic, "ping", 8, checksum32("12345678")) . "12345678";

# --- receive() itself ---

$connection->recvbuf = $ping x (2 * PER_SLICE + 3) . substr($ping, 0, 30);
is($connection->protocol->receive(), 0, "buffer with more commands than fit into the time slice is received");
is(handled($connection), PER_SLICE, "the commands of one time slice are processed");
ok($connection->input_left, "the connection has commands left for the next pass");
is(length($connection->recvbuf), length($ping) * (PER_SLICE + 3) + 30, "they are kept in the buffer");
$connection->protocol->receive();
is(handled($connection), 2 * PER_SLICE, "the next pass processes the next slice");
ok($connection->input_left, "and more are left");
$connection->protocol->receive();
is(handled($connection), 2 * PER_SLICE + 3, "the last commands are processed");
ok(!$connection->input_left, "a part of a command is not what a pass is needed for");
is(length($connection->recvbuf), 30, "it waits in the buffer for its rest");

$connection->recvbuf = $ping x (PER_SLICE - 3);
$connection->protocol->receive();
is(handled($connection), 3 * PER_SLICE, "the slice is over with the last command of the buffer");
ok(!$connection->input_left, "nothing is left then");

# The slice is the receive_time_slice option of the config: here it is longer than one long command
$config->{receive_time_slice} = 15 * RECEIVE_TIME_SLICE;
$connection->recvbuf = $ping x (2 * PER_SLICE + 3);
$connection->protocol->receive();
is(handled($connection), 5 * PER_SLICE, "the time slice set in the config is used");
ok($connection->input_left, "the rest is left for the next pass");
$config->{receive_time_slice} = 0;
$connection->protocol->receive();
is(handled($connection), 5 * PER_SLICE + 1, "with the zero time slice one command is processed in a pass");
ok($connection->input_left, "the next one is left");
$connection->protocol->receive();
is(handled($connection), 5 * PER_SLICE + 2, "one more in the next pass");
$config->remove("receive_time_slice");
$connection->protocol->receive();
is(handled($connection), 5 * PER_SLICE + 3, "the last one");
ok(!$connection->input_left, "nothing is left");

# The peer does not take our answers: its commands wait for the room in sendbuf, not for the next pass
$connection->recvbuf = $ping x 3;
$connection->input_left = 1;
$connection->sendbuf = "x" x WRITE_BUFFER_SIZE;
$connection->protocol->receive();
is(handled($connection), 5 * PER_SLICE + 3, "no command is processed while sendbuf is full");
ok(!$connection->input_left, "and the main loop is not to spin for them");
$connection->disconnect();
close($client);

# --- The main loop ---

# The first peer sends three slices of commands at once, the second one a single command
my ($flood_client, $flood) = peer_connection();
my ($quiet_client, $quiet) = peer_connection();
my $flood_protocol = $flood->protocol;
syswrite($flood_client, $ping x (3 * PER_SLICE));
syswrite($quiet_client, $ping);

my $network = Test::MockModule->new('QBitcoin::Network');
$network->mock($_ => sub { [] }) foreach qw(bind_addr bind_rpc_addr bind_rest_addr);
my @pass; # the state before each select() of the main loop
@select_timeout = ();
# Called once per pass of the main loop, before select()
$network->mock(cleanup_peers => sub {
    push @pass, {
        flood      => handled($flood, $flood_protocol),
        quiet      => handled($quiet),
        input_left => $flood->input_left,
        buffered   => length($flood->recvbuf),
        connected  => $flood->protocol ? 1 : 0,
    };
    if (@pass == 2) {
        # While its commands wait for their turn the peer sends one more and closes the connection
        syswrite($flood_client, $ping);
        close($flood_client);
    }
    die "done\n" if !$flood->protocol;
    die "too many passes\n" if @pass > 20;
});

alarm(SELECT_TIMEOUT * 3);
eval { QBitcoin::Network->main_loop() };
is($@, "done\n", "main loop was running until the first peer is disconnected");
alarm(0);

is($pass[1]->{flood}, PER_SLICE, "first pass: one time slice of the commands of the first peer is processed");
is($pass[1]->{quiet}, 1, "...and the command of the second peer too");
ok($pass[1]->{input_left}, "...the first peer has commands left");
is($select_timeout[1], 0, "the loop does not wait in select() then");
is($pass[2]->{flood}, 2 * PER_SLICE, "second pass: the next slice is processed with nothing new received");
is($pass[2]->{buffered}, length($ping) * PER_SLICE, "...and nothing more is read from the peer meanwhile");
is($select_timeout[2], 0, "the loop does not wait while commands are left");
is($pass[3]->{flood}, 3 * PER_SLICE, "third pass: the rest is processed");
ok(!$pass[3]->{input_left}, "...nothing is left");
cmp_ok($select_timeout[3], '>', 0, "the loop waits in select() again: it does not spin");
is($pass[4]->{flood}, 3 * PER_SLICE + 1, "the command sent meanwhile is processed after those");
ok($pass[4]->{connected}, "...before the peer is seen as disconnected");
ok(!$pass[5]->{connected}, "then it is disconnected");
is(scalar(@pass), 6, "all that took six passes");
ok($quiet->protocol, "the second peer stays connected");

done_testing();
