#!/usr/bin/env perl
use warnings;
use strict;

# The amount of a token output is unpacked from its data in the sql query, on SQLite by
# a function which is created on the connection. A snapshot worker (QBitcoin::Fork) opens
# its own connection there, and the function must be on it as well, also when the master
# has made such a query itself before the fork.

use FindBin '$Bin';
use lib ("$Bin/../lib", "$Bin/lib");

use File::Temp ();
use QBitcoin::Config;
my $DB_DIR;
BEGIN {
    # The workers open their own connections, so the database is a file. With a dsn given
    # from outside (a database server) the test runs on it
    if (!$config->{dsn}) {
        $DB_DIR = File::Temp->newdir();
        $config->{dsn} = "DBI:SQLite:$DB_DIR/qbitcoin.sqlite";
    }
}

use Test::More;
use Test::MockModule;
use HTTP::Response;
use Cpanel::JSON::XS;
use Time::HiRes ();
use List::Util qw(sum0);
use Socket qw(AF_UNIX SOCK_STREAM PF_UNSPEC);
use QBitcoin::Test::ORM;
use QBitcoin::Test::BlockSerialize;
use QBitcoin::Test::MakeTx;
use QBitcoin::Test::Send qw(send_block send_tx);
use QBitcoin::Test::Tokens qw(send_tokens_tx);
use QBitcoin::Const;
use QBitcoin::Connection qw(socket_set_blocking);
use QBitcoin::Block;
use QBitcoin::Transaction;
use QBitcoin::Network;
use QBitcoin::Fork;
use QBitcoin::ProtocolState qw(blockchain_synced mempool_synced);
use QBitcoin::Address qw(address_by_hash);
use QBitcoin::Utils qw(tokens_balance);

$config->{regtest} = 1;
$config->{snapshot_max_age} = 60;
$SIG{PIPE} = 'IGNORE'; # as in the main loop

my $JSON = Cpanel::JSON::XS->new;

my $protocol_module = Test::MockModule->new('QBitcoin::Protocol');
$protocol_module->mock('send_message', sub { 1 });
my $transaction_module = Test::MockModule->new('QBitcoin::Transaction');
$transaction_module->mock('validate_coinbase', sub { $_[0]->{min_tx_time} = $_[0]->{min_tx_block_height} = -1; return 0; });
$transaction_module->mock('coins_created', sub { $_[0]->{coins_created} //= @{$_[0]->in} ? 0 : sum0(map { $_->value } @{$_[0]->out}) });
$transaction_module->mock('serialize_coinbase', sub { "\x00" });
$transaction_module->mock('deserialize_coinbase', sub { unpack("C", shift->get(1)) });
my $block_module = Test::MockModule->new('QBitcoin::Block');
$block_module->mock('static_reward', sub { 0 });

my $next_port = 40000;

# Send the request of the token balance by a new connection, as the main loop does
sub balance_request {
    my ($address, $token_hash) = @_;
    my $body = $JSON->encode({ method => "gettokensbalance", params => [ $address, unpack("H*", $token_hash) ] });
    socketpair(my $client, my $server, AF_UNIX, SOCK_STREAM, PF_UNSPEC)
        or die "socketpair: $!";
    socket_set_blocking($server, 0);
    my $connection = QBitcoin::Connection->new(
        type_id   => PROTOCOL_RPC,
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
    $connection->recvbuf = "POST / HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: " . length($body) . "\r\n\r\n$body";
    $connection->protocol->receive();
    return { connection => $connection, client => $client };
}

# What the main loop does for the workers
sub pump {
    my ($rin, $win) = ("", "");
    QBitcoin::Fork->maintain_db_pool();
    QBitcoin::Fork->prepare_select(\$rin, \$win);
    select($rin, $win, undef, 0.05);
    QBitcoin::Fork->reap();
    QBitcoin::Fork->process_io($rin, $win);
}

# Wait for the response of the worker and return the balance in it, in the units of the token
sub balance_response {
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
    my $content = eval { $JSON->decode(HTTP::Response->parse($data)->content) };
    return ref($content) && defined($content->{result}) ? int($content->{result} * 10 ** TOKEN_DEFAULT_DECIMALS + 0.5) : undef;
}

sub transfer { TOKEN_TXO_TYPE_TRANSFER . pack("Q<", $_[0]) }

send_block(0, "a0", undef, 50, send_tx());
my $coinbase = send_tx(0, undef);
my $token = send_tokens_tx(undef, [ transfer(700), transfer(300) ], [ $coinbase->out->[0] ]);
ok($token, "token created");
send_block(1, "a1", "a0", 100, $coinbase, $token);
send_block($_, "a$_", "a" . ($_ - 1), 50 + $_ * 50, send_tx(0, undef)) foreach 2 .. 9;
blockchain_synced(1);
mempool_synced(1);
QBitcoin::Block->store_blocks();
QBitcoin::Block->cleanup_old_blocks();
ok(QBitcoin::Block->min_incore_height > 1, "the token is stored in the database");

my $address = address_by_hash($token->out->[0]->scripthash);

# The master answers by itself what it has no worker for: a request which is not
# read-only by its form, or any request when a worker cannot be started
is(tokens_balance($address, $token->hash, 1), 1000, "balance by the master");
ok(!QBitcoin::Fork->workers, "no worker yet");

my $request = balance_request($address, $token->hash);
ok($request->{connection}->protocol->in_worker, "the request is given to a worker");
is(balance_response($request), 1000, "balance by a worker forked after the query of the master");

QBitcoin::Fork->state_changed;
$request = balance_request($address, $token->hash);
ok($request->{connection}->protocol->in_worker, "the next request is given to a worker");
is(balance_response($request), 1000, "balance by the next worker");

QBitcoin::Fork->close_workers();

done_testing();
