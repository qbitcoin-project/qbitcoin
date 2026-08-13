#! /usr/bin/env perl
use warnings;
use strict;

# The token outputs of a wallet address are loaded from the database with their data.
# load_address_utxo puts the outputs of get_address_utxo into the txo cache, and the wallet
# keeps them there. A token output loaded without its data broke everything which met it
# later: the stored transaction of the output failed the "Incorrect hash for loaded
# transaction" check, so "sendtx" from any peer ended the node, and a valid spend of the
# tokens was rejected for "No correct token inputs".

use FindBin '$Bin';
use lib ("$Bin/../lib", "$Bin/lib");

use Test::More;
use Test::MockModule;
use List::Util qw(sum0);
use QBitcoin::Const;
use QBitcoin::Test::ORM;
use QBitcoin::Test::BlockSerialize;
use QBitcoin::Test::MakeTx;
use QBitcoin::Test::Send qw(send_block send_tx send_raw_tx $connection $last_tx);
use QBitcoin::Config;
use QBitcoin::Address qw(address_by_hash);
use QBitcoin::Protocol;
use QBitcoin::Block;
use QBitcoin::TXO;
use QBitcoin::Transaction;
use QBitcoin::Generate;
use QBitcoin::ProtocolState qw(blockchain_synced);
use QBitcoin::Script::OpCodes qw(:OPCODES);
use QBitcoin::Script qw(op_pushdata);
use QBitcoin::Crypto qw(hash160);
use QBitcoin::Utils qw(get_address_utxo);

#$config->{debug} = 1;
$config->{regtest} = 1;

my @sent; # [ command, data ]
my $protocol_module = Test::MockModule->new('QBitcoin::Protocol');
$protocol_module->mock('send_message', sub { push @sent, [ $_[1], $_[2] ]; 1 });

my $transaction_module = Test::MockModule->new('QBitcoin::Transaction');
$transaction_module->mock('validate_coinbase', sub { $_[0]->{min_tx_time} = $_[0]->{min_tx_block_height} = -1; return 0; });
$transaction_module->mock('coins_created', sub { $_[0]->{coins_created} //= @{$_[0]->in} ? 0 : sum0(map { $_->value } @{$_[0]->out}) });
$transaction_module->mock('serialize_coinbase', sub { "\x00" });
$transaction_module->mock('deserialize_coinbase', sub { unpack("C", shift->get(1)) });

my $block_module = Test::MockModule->new('QBitcoin::Block');
$block_module->mock('static_reward', sub { 0 });

blockchain_synced(1);

# A script spent with an empty siglist, as the scripts of QBitcoin::Test::MakeTx
sub script_nosig {
    my ($n) = @_;
    my $script = op_pushdata(pack("v", 10000 + $n)) . OP_DROP . OP_1;
    $SCRIPT{hash160($script)} = $script;
    return hash160($script);
}

sub transfer    { TOKEN_TXO_TYPE_TRANSFER . pack("Q<", $_[0]) }
sub permissions { TOKEN_TXO_TYPE_PERMISSIONS . pack("C", $_[0]) }

# inputs: txo; outputs: [ scripthash, value, data ]
sub tokens_tx {
    my ($token_hash, $inputs, $outputs) = @_;
    my @in;
    foreach my $txo (@$inputs) {
        $txo->{redeem_script} = $SCRIPT{$txo->scripthash} // die "Unknown redeem script\n";
        push @in, { txo => $txo, siglist => [] };
    }
    my $tx = QBitcoin::Transaction->new(
        in         => \@in,
        out        => [ map { QBitcoin::TXO->new_txo(scripthash => $_->[0], value => $_->[1], data => $_->[2] // "", num => 0) } @$outputs ],
        fee        => 0,
        tx_type    => TX_TYPE_TOKENS,
        token_hash => $token_hash,
    );
    $tx->calculate_hash;
    my $num = 0;
    foreach my $out (@{$tx->out}) {
        $out->tx_in = $tx->hash;
        $out->num = $num++;
        $out->token_hash = $token_hash || $tx->hash;
    }
    return $tx;
}

send_block(0, "a0", undef, 50, send_tx());
send_block(1, "a1", "a0", 100, send_tx());
my $coins = $last_tx;

my ($wallet, $other) = map { script_nosig($_) } 1, 2;
my $wallet_address = address_by_hash($wallet);

# The outputs of the wallet address, of each kind a tokens transaction has:
# 0: the creation output, the token attributes follow the permissions; 1: tokens with coins;
# 2: tokens without coins; 3: coins without tokens
my @wallet_data = (
    permissions(TOKEN_PERMISSION_MINT) . TOKEN_TXO_TYPE_DECIMALS . pack("C", 2) . TOKEN_TXO_TYPE_SYMBOL . pack("C", 3) . "TST",
    transfer(1000),
    transfer(500),
    "",
);
my $token = tokens_tx("", [ $coins->out->[0] ], [
    [ $wallet, 10, $wallet_data[0] ],
    [ $wallet, 30, $wallet_data[1] ],
    [ $wallet, 0,  $wallet_data[2] ],
    [ $wallet, 20, $wallet_data[3] ],
    [ $other,  $coins->out->[0]->value - 60, "" ],
]);
ok(send_raw_tx($token), "Token created");
ok(send_block(2, "a2", "a1", 150, $token), "Token confirmed");
my $token_hash = $token->hash;
my $token_raw  = $token->serialize;

# A spend of the tokens, as a peer will send it after the restart
my $spend_raw;
my $spend_hash;
{
    my $spend = tokens_tx($token_hash, [ $token->out->[1], $token->out->[2] ], [ [ $other, 30, transfer(1500) ] ]);
    $spend_raw  = $spend->serialize;
    $spend_hash = $spend->hash;
}

# The outputs as the blocks in memory describe them
my ($memory_utxo) = get_address_utxo($wallet_address);
is(scalar(grep { defined } @{$memory_utxo->{$token_hash} // []}), 4, "All the outputs of the address are found in memory");

send_block($_, "a$_", "a" . ($_ - 1), 50 + $_ * 50, send_tx(0, undef)) foreach 3 .. 14;
QBitcoin::Block->store_blocks();
QBitcoin::Block->cleanup_old_blocks();
undef $token;
undef $coins;
undef $last_tx;

# As after a restart: nothing of the token transaction is in memory
ok(QBitcoin::Block->min_incore_height > 2, "Token stored in the database");
ok(!QBitcoin::Transaction->get($token_hash), "Token transaction is not in memory");
ok(!(grep { QBitcoin::TXO->get({ tx_out => $token_hash, num => $_ }) } 0 .. 4), "Token outputs are not in memory");

# The same outputs are described the same way wherever they are taken from
my ($stored_utxo) = get_address_utxo($wallet_address);
is_deeply($stored_utxo->{$token_hash}, $memory_utxo->{$token_hash}, "Stored outputs are described as the outputs in memory");
is($stored_utxo->{$token_hash}->[$_]->{data}, $wallet_data[$_], "Stored output $_ has its data") foreach 0 .. 3;

my $my_address = FakeAddress->new(address => $wallet_address, scripthash => $wallet);
# load_address_utxo takes the registry roles from TXO::My->my_roles; mock it
# since the FakeAddress is not registered in the wallet
my $txo_module = Test::MockModule->new('QBitcoin::TXO');
$txo_module->mock('my_roles', sub { QBitcoin::Wallet::UTXO::UTXO_MY });
QBitcoin::Generate->load_address_utxo($my_address);
$txo_module->unmock('my_roles');
is(scalar(grep { $_->tx_in eq $token_hash } QBitcoin::TXO->my_utxo), 4, "All the outputs are loaded to the wallet");
foreach my $num (0 .. 3) {
    my $txo = QBitcoin::TXO->get({ tx_out => $token_hash, num => $num });
    is($txo && $txo->data, $wallet_data[$num], "Wallet output $num has its data");
    is($txo && $txo->token_hash, $token_hash, "Wallet output $num has its token");
}

# A peer requests the stored transaction
@sent = ();
$connection->protocol->command("sendtx");
my $res = eval { $connection->protocol->cmd_sendtx($token_hash) };
is($res, 0, "Request of the token transaction by a peer") or diag($@);
my ($reply) = grep { $_->[0] eq "tx" } @sent;
is($reply && substr($reply->[1], 0, length($token_raw)), $token_raw, "The token transaction is sent as it was received");

# A peer sends a spend of the tokens
$connection->protocol->command("tx");
is($connection->protocol->cmd_tx($spend_raw . "\x00"x16), 0, "Spend of the tokens is received");
my $spend = QBitcoin::Transaction->get($spend_hash);
ok($spend, "Spend of the tokens is accepted");
ok($spend && send_block(15, "a15", "a14", 850, $spend), "Block with the spend is accepted");
is($spend && $spend->block_height, 15, "Spend of the tokens is confirmed");

done_testing();

package FakeAddress;

sub new {
    my $class = shift;
    return bless { @_ }, $class;
}

sub address    { $_[0]->{address} }
sub scripthash { $_[0]->{scripthash} }
