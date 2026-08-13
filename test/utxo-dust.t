#! /usr/bin/env perl
use warnings;
use strict;

# Outputs which cost nothing to send must not displace the coins of an address.
# An output of zero value is valid, and a transaction without a fee carries about a thousand
# of them, so anyone can put more outputs to an address than a limit takes:
# - the wallet loaded the newest 1000 outputs of its address at start, so after a restart
#   the older coins were out of the balance and of the stake; it loads all the outputs now,
#   as it tracks all of them when they are confirmed while the node runs;
# - the list of the unspent outputs cut by the limit was of the newest ones, so the coins
#   were hidden from listunspent and from the REST utxo list; the cut list is of the
#   outputs of the largest value now.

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

use constant DUST_OUTPUTS => 1001;

my $protocol_module = Test::MockModule->new('QBitcoin::Protocol');
$protocol_module->mock('send_message', sub { 1 });

my $transaction_module = Test::MockModule->new('QBitcoin::Transaction');
$transaction_module->mock('validate_coinbase', sub { $_[0]->{min_tx_time} = $_[0]->{min_tx_block_height} = -1; return 0; });
$transaction_module->mock('coins_created', sub { $_[0]->{coins_created} //= @{$_[0]->in} ? 0 : sum0(map { $_->value } @{$_[0]->out}) });
$transaction_module->mock('serialize_coinbase', sub { "\x00" });
$transaction_module->mock('deserialize_coinbase', sub { unpack("C", shift->get(1)) });

my $block_module = Test::MockModule->new('QBitcoin::Block');
$block_module->mock('static_reward', sub { 0 });

blockchain_synced(1);

sub script_nosig {
    my ($n) = @_;
    my $script = op_pushdata(pack("v", 10000 + $n)) . OP_DROP . OP_1;
    $SCRIPT{hash160($script)} = $script;
    return hash160($script);
}

# outputs: [ scripthash, value ]
sub standard_tx {
    my ($txo, $outputs) = @_;
    $txo->{redeem_script} = $SCRIPT{$txo->scripthash} // die "Unknown redeem script\n";
    my $tx = QBitcoin::Transaction->new(
        in      => [ { txo => $txo, siglist => [] } ],
        out     => [ map { QBitcoin::TXO->new_txo(scripthash => $_->[0], value => $_->[1], data => "", num => 0) } @$outputs ],
        fee     => 0,
        tx_type => TX_TYPE_STANDARD,
    );
    $tx->calculate_hash;
    my $num = 0;
    foreach my $out (@{$tx->out}) {
        $out->tx_in = $tx->hash;
        $out->num = $num++;
    }
    return $tx;
}

my ($wallet, $other) = map { script_nosig($_) } 1, 2;
my $wallet_address = address_by_hash($wallet);

send_block(0, "a0", undef, 50, send_tx());
my $coins1 = $last_tx;
send_block(1, "a1", "a0", 100, send_tx(0, undef));
my $coins2 = $last_tx;

# The coins of the address, and after them the outputs of zero value sent by anyone
my $coin_value = $coins1->out->[0]->value;
my $coin = standard_tx($coins1->out->[0], [ [ $wallet, $coin_value ] ]);
ok(send_raw_tx($coin), "Coins sent to the address");
ok(send_block(2, "a2", "a1", 150, $coin), "Coins confirmed");
my $dust = standard_tx($coins2->out->[0], [ ( [ $wallet, 0 ] ) x DUST_OUTPUTS, [ $other, $coins2->out->[0]->value ] ]);
cmp_ok(length($dust->serialize), "<=", MAX_EMPTY_TX_SIZE, "Outputs of zero value fit a transaction without a fee");
ok(send_raw_tx($dust), "Outputs of zero value sent to the address");
ok(send_block(3, "a3", "a2", 200, $dust), "Outputs of zero value confirmed");
my $coin_hash = $coin->hash;
my $dust_hash = $dust->hash;

send_block($_, "a$_", "a" . ($_ - 1), 50 + $_ * 50, send_tx(0, undef)) foreach 4 .. 15;
QBitcoin::Block->store_blocks();
QBitcoin::Block->cleanup_old_blocks();
undef $_ foreach $coin, $dust, $coins1, $coins2, $last_tx;
ok(QBitcoin::Block->min_incore_height > 3, "Outputs stored in the database");

sub count_utxo {
    my ($utxo) = @_;
    return scalar grep { defined } map { @$_ } values %$utxo;
}

# The list cut by a limit keeps the coins
my ($all_utxo) = get_address_utxo($wallet_address);
is(count_utxo($all_utxo), DUST_OUTPUTS + 1, "All the outputs are listed below the limit");
my ($cut_utxo) = get_address_utxo($wallet_address, DUST_OUTPUTS - 1);
is(count_utxo($cut_utxo), DUST_OUTPUTS - 1, "The list is cut by the limit");
is($cut_utxo->{$coin_hash} && $cut_utxo->{$coin_hash}->[0]->{value}, $coin_value, "The cut list has the coins");

# The wallet loads all the outputs of its address
my $my_address = FakeAddress->new(address => $wallet_address, scripthash => $wallet);
# load_address_utxo takes the registry roles from TXO::My->my_roles; mock it
# since the FakeAddress is not registered in the wallet
my $txo_module = Test::MockModule->new('QBitcoin::TXO');
$txo_module->mock('my_roles', sub { QBitcoin::Wallet::UTXO::UTXO_MY });
QBitcoin::Generate->load_address_utxo($my_address);
$txo_module->unmock('my_roles');
my @my_utxo = QBitcoin::TXO->my_utxo;
is(scalar(@my_utxo), DUST_OUTPUTS + 1, "All the outputs of the address are loaded to the wallet");
is(sum0(map { $_->value } @my_utxo), $coin_value, "The coins are in the wallet");
is(scalar(grep { $_->tx_in eq $dust_hash } @my_utxo), DUST_OUTPUTS, "The outputs of zero value are in the wallet as well");

done_testing();

package FakeAddress;

sub new {
    my $class = shift;
    return bless { @_ }, $class;
}

sub address    { $_[0]->{address} }
sub scripthash { $_[0]->{scripthash} }
