#! /usr/bin/env perl
use warnings;
use strict;

# A transaction sent by REST or RPC is not received from a peer: there is nobody to ask for
# its inputs or for the transactions of the pending blocks, and nobody to mark as the owner
# of a pending transaction. Its source (received_from) only continues the processing when
# the inputs arrive, and it outlives its connection.

use FindBin '$Bin';
use lib ("$Bin/../lib", "$Bin/lib");

use Test::More;
use Test::MockModule;
use HTTP::Response;
use Cpanel::JSON::XS;
use QBitcoin::Test::ORM;
use QBitcoin::Test::BlockSerialize;
use QBitcoin::Test::MakeTx;
use QBitcoin::Test::Send qw(send_block $connection);
use QBitcoin::Const;
use QBitcoin::Config;
use QBitcoin::Peer;
use QBitcoin::Connection;
use QBitcoin::Protocol;
use QBitcoin::Block;
use QBitcoin::Transaction;
use QBitcoin::HTTP;
use QBitcoin::REST; # not loaded by QBitcoin::Connection itself

#$config->{debug} = 1;
$config->{regtest} = 1;
$config->{fork_requests} = 0;

my @sent; # messages to the peers: [ command, data ]
my $protocol_module = Test::MockModule->new('QBitcoin::Protocol');
$protocol_module->mock('send_message', sub { push @sent, [ $_[1], $_[2] ]; 1 });
my $block_module = Test::MockModule->new('QBitcoin::Block');
$block_module->mock('static_reward', sub { 0 });

my %announced;
my $announce = \&QBitcoin::Transaction::announce;
my $transaction_module = Test::MockModule->new('QBitcoin::Transaction');
$transaction_module->mock('announce', sub { $announced{$_[0]->hash}++; $announce->(@_) });

# The response is kept instead of being written to the socket, and the connection is not closed by it
my $response;
my $rest_module = Test::MockModule->new('QBitcoin::REST');
$rest_module->mock('check_access', sub { undef });
$rest_module->mock('send', sub { $response = $_[1]; 0 });

my $JSON = Cpanel::JSON::XS->new;
my $zero_ip = "\x00"x16;
my $next_port = 40000;

# POST /api/tx by a new connection, as the main loop does.
# Returns the response and the connection, which is still open
sub post_tx {
    my ($tx) = @_;
    my $body = $JSON->encode({ hex => unpack("H*", $tx->serialize) });
    my $rest = QBitcoin::Connection->new(
        type_id   => PROTOCOL_REST,
        state     => STATE_CONNECTED,
        host      => "10.0.0.7",
        ip        => "10.0.0.7",
        addr      => IPV6_V4_PREFIX . pack("C4", 10, 0, 0, 7),
        port      => $next_port++,
        direction => DIR_IN,
    );
    $rest->recvbuf = "POST /api/tx HTTP/1.1\r\nContent-Type: application/json\r\n" .
        "Content-Length: " . length($body) . "\r\n\r\n" . $body;
    $response = undef;
    $rest->protocol->receive();
    return (HTTP::Response->parse($response // ""), $rest);
}

# Minimal RPC handler for testing cmd_* without the HTTP layer (see rpc-address-peer.t);
# it processes a transaction as QBitcoin::RPC does
{
    package TestRPC;
    use warnings;
    use strict;
    use parent -norequire, 'QBitcoin::HTTP';
    use QBitcoin::Accessors qw(mk_accessors);
    use Role::Tiny::With;
    with 'QBitcoin::RPC::Validate';
    with 'QBitcoin::RPC::Commands';
    mk_accessors(qw(cmd args _rpc_result _rpc_error));
    sub new { bless {}, shift }
    sub response_ok    { $_[0]->_rpc_result($_[1] // "ok"); 0 }
    sub response_error { $_[0]->_rpc_error($_[1]); -1 }
}

sub rpc {
    my ($cmd, @args) = @_;
    my $rpc = TestRPC->new;
    $rpc->cmd($cmd);
    $rpc->args(\@args);
    $rpc->validate(TestRPC->params($cmd)) == 0
        or return undef;
    my $func = "cmd_$cmd";
    $rpc->$func;
    return $rpc;
}

sub recv_tx {
    my ($tx, $conn) = @_;
    $conn //= $connection;
    $conn->protocol->command = "tx";
    return eval { $conn->protocol->cmd_tx($tx->serialize . $zero_ip) };
}

sub requested {
    my ($tx) = @_;
    return scalar grep { $_->[0] eq "sendtx" && $_->[1] eq $tx->hash } @sent;
}

sub is_known   { defined QBitcoin::Transaction->check_by_hash($_[0]->hash) }
sub is_pending { QBitcoin::Transaction->has_pending($_[0]->hash) }

my $genesis_tx = make_tx();
send_block(0, "a0", undef, 50, $genesis_tx);
recv_tx($genesis_tx);
is(QBitcoin::Block->blockchain_height, 0, "genesis block received");

subtest "REST transaction waits for its parent, the parent comes from a peer" => sub {
    my $parent = make_tx();
    my $child = make_tx($parent, 0);
    my ($res, $rest) = post_tx($child);
    is($res->code, 400, "transaction with an unknown input is not accepted");
    ok(is_pending($child), "and waits for its input");
    $rest->disconnect();
    undef $rest;
    is(recv_tx($parent), 0, "parent is received from the peer") or diag($@);
    ok(is_known($parent), "parent is in the mempool");
    ok(is_known($child) && !is_pending($child), "child is in the mempool");
    ok($announced{$child->hash}, "child is announced");
};

subtest "RPC transaction waits for its parent, the parent comes from a peer" => sub {
    my $parent = make_tx();
    my $child = make_tx($parent, 0);
    my $rpc = rpc("sendrawtransaction", unpack("H*", $child->serialize));
    ok($rpc && $rpc->_rpc_error, "transaction with an unknown input is not accepted");
    ok(is_pending($child), "and waits for its input");
    undef $rpc;
    is(recv_tx($parent), 0, "parent is received from the peer") or diag($@);
    ok(is_known($parent), "parent is in the mempool");
    ok(is_known($child) && !is_pending($child), "child is in the mempool");
    ok($announced{$child->hash}, "child is announced");
};

subtest "REST transaction completes a pending block" => sub {
    my $tx = make_tx($genesis_tx, 0);
    my $next_tx = make_tx($tx, 0);
    my $known_tx = make_tx();
    recv_tx($known_tx);
    # height, hash, prev_hash, weight, $tx
    send_block(1, "a1", "a0", 100, $tx);       # waits for its transaction
    send_block(2, "a2", "a1", 200, $next_tx);  # waits for the block and for its transaction
    send_block(2, "b2", "a1", 300, $known_tx); # waits for the block only
    ok(QBitcoin::Block->is_pending("a1") && QBitcoin::Block->is_pending("a2") && QBitcoin::Block->is_pending("b2"),
        "blocks are pending");
    @sent = ();
    my ($res, $rest) = post_tx($tx);
    is($res->code, 200, "transaction is accepted");
    is(eval { $JSON->decode($res->content)->{txid} }, unpack("H*", $tx->hash), "response has its hash");
    ok($announced{$tx->hash}, "transaction is announced");
    is(QBitcoin::Block->best_block->hash, "b2", "the pending branch is received");
    ok(requested($next_tx), "transaction of the next pending block is requested from the peer which sent the block");
    is(recv_tx($next_tx), 0, "this transaction is received from the peer") or diag($@);
    ok(!QBitcoin::Block->is_pending("a2") && QBitcoin::Block->block_pool("a2"), "its block is received");
};

subtest "REST transaction completes a pending block when its parent comes from a peer" => sub {
    my $parent = make_tx();
    my $child = make_tx($parent, 0);
    my $next_tx = make_tx();
    my ($res, $rest) = post_tx($child);
    ok(is_pending($child), "transaction waits for its input");
    # A side branch has less weight than the best one, its transactions are not validated on receive
    send_block(1, "c1", "a0", 60, $child);
    send_block(2, "c2", "c1", 70, $next_tx);
    ok(QBitcoin::Block->is_pending("c1") && QBitcoin::Block->is_pending("c2"), "blocks are pending");
    @sent = ();
    ok($child->hash && $rest->protocol->connection, "the connection of the client is still open");
    is(recv_tx($parent), 0, "parent is received from the peer") or diag($@);
    ok(is_known($child) && !is_pending($child), "child is processed");
    ok(QBitcoin::Block->block_pool("c1"), "its block is received");
    ok(requested($next_tx), "transaction of the next pending block is requested from the peer which sent the block");
};

subtest "pending transaction of a peer is dropped when the peer disconnects" => sub {
    my $peer = QBitcoin::Peer->new(type_id => PROTOCOL_QBITCOIN, ip => IPV6_V4_PREFIX . pack("C4", 127, 0, 0, 2));
    my $peer_connection = QBitcoin::Connection->new(state => STATE_CONNECTED, peer => $peer);
    my $parent = make_tx();
    my $child = make_tx($parent, 0);
    is(recv_tx($child, $peer_connection), 0, "transaction with an unknown input is received from the peer") or diag($@);
    ok(is_pending($child), "and waits for its input");
    ok(requested($parent), "the input is requested from the peer");
    ok($peer_connection->protocol->has_pending, "the peer has pending data");
    $peer_connection->disconnect();
    ok(!is_pending($child), "transaction is dropped with the connection");
};

done_testing();
