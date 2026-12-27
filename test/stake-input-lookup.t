#! /usr/bin/env perl
use warnings;
use strict;

# The choice of stake inputs asks for the block (height and time) of each tracked output.
# It was a few database queries per output for each stake once the transaction of the
# output had left the memory, so the number of outputs anyone can send to a staking
# address was the work of the node per block. The block is kept on the tracked output:
# set when its transaction is confirmed, removed when it is unconfirmed, and looked up
# once for an output which came to the registry another way.

use FindBin '$Bin';
use lib ("$Bin/../lib", "$Bin/lib");

use Test::More;
use Test::MockModule;
use List::Util qw(sum0);
use QBitcoin::Const;
use QBitcoin::Test::ORM;
use QBitcoin::Test::BlockSerialize;
use QBitcoin::Test::Send qw(send_tx send_block);
use QBitcoin::Config;
use QBitcoin::BlockchainParams;
use QBitcoin::Protocol;
use QBitcoin::Block;
use QBitcoin::Transaction;
use QBitcoin::TXO;
use QBitcoin::MyAddress;
use QBitcoin::Generate;
use QBitcoin::Crypto qw(generate_keypair);
use QBitcoin::Address qw(wallet_import_format addresses_by_pubkey);
use QBitcoin::ProtocolState qw(blockchain_synced);

$config->{regtest}   = 1;
$config->{reward_to} = "union";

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

my $pk = generate_keypair(CRYPT_ALGO_ECDSA);
my ($address) = addresses_by_pubkey($pk->pubkey_by_privkey, CRYPT_ALGO_ECDSA);
my $myaddr = QBitcoin::MyAddress->create({
    private_key => wallet_import_format($pk->pk_serialize),
    address     => $address,
    staked      => 1,
});

sub block_time { GENESIS_TIME + $_[0] * BLOCK_INTERVAL * FORCE_BLOCKS }

# Lookups of a transaction by the hash, whatever they are for; an output of the transaction
# $stored_hash is answered as one of a transaction stored in the database at the height 0
my %lookup;
my $stored_hash = "\xdd" x 32;
my %stored = (
    check_by_hash => sub { "0e0" },
    type_by_hash  => sub { TX_TYPE_STANDARD },
    txo_height    => sub { 0 },
    txo_time      => sub { GENESIS_TIME },
);
foreach my $method (keys %stored) {
    my $original = QBitcoin::Transaction->can($method);
    $transaction_module->mock($method, sub {
        my $hash = ref($_[1]) ? $_[1]->tx_in : $_[1];
        $lookup{$hash}++;
        return $hash eq $stored_hash ? $stored{$method}->() : $original->(@_);
    });
}
sub input_keys { return [ sort map { $_->{txo}->key } @{$_[0]->in} ] }

# An output to the staking address is confirmed by a received block
my $coinbase = send_tx(0, undef);
send_block(0, "a0", undef, 50, $coinbase);
my $pay = send_tx(0, $coinbase, $myaddr->redeem_script);
send_block(1, "a1", "a0", 100, $pay);
is(QBitcoin::Block->blockchain_height, 1, "block a1 received");
my ($utxo) = QBitcoin::TXO->staked_utxo;
ok($utxo && $utxo->tx_in eq $pay->hash, "the output is tracked for staking");
is_deeply($utxo->confirmed, [ 1, block_time(1) ], "the tracked output has its block");

%lookup = ();
my $probe = QBitcoin::Generate::make_stake_tx("0e0", "", block_time(2), 1);
is_deeply(input_keys($probe), [ $utxo->key ], "the output is a stake input on top of its block");
is(scalar(keys %lookup), 0, "no lookup of its transaction for it");
$probe = QBitcoin::Generate::make_stake_tx("0e0", "", block_time(1), 0);
is_deeply(input_keys($probe), [], "it is not a stake input for a block of the height of its own block");

# Another branch without the transaction, and then with it two blocks higher
my $coinbase2 = send_tx(0, undef);
send_block(1, "b1", "a0", 200, $coinbase2);
is(QBitcoin::Block->best_block->hash, "b1", "block b1 replaced a1");
is($utxo->confirmed, undef, "the unconfirmed output has no block");
is(scalar(QBitcoin::TXO->staked_utxo), 0, "and it is not tracked for staking");
send_block(2, "b2", "b1", 300, send_tx(0, undef));
send_block(3, "b3", "b2", 400, $pay);
is(QBitcoin::Block->blockchain_height, 3, "block b3 received");
($utxo) = QBitcoin::TXO->staked_utxo;
is_deeply($utxo && $utxo->confirmed, [ 3, block_time(3) ], "the output confirmed again has the new block");
$probe = QBitcoin::Generate::make_stake_tx("0e0", "", block_time(3), 2);
is_deeply(input_keys($probe), [], "it is not a stake input below the new block");
$probe = QBitcoin::Generate::make_stake_tx("0e0", "", block_time(4), 3);
is_deeply(input_keys($probe), [ $utxo->key ], "it is a stake input on top of the new block");

# The outputs of an address loaded at the start get their block from the load itself
$utxo->del_my_utxo;
$utxo->confirmed = undef;
%lookup = ();
QBitcoin::Generate->load_address_utxo($myaddr);
is_deeply([ map { $_->key } QBitcoin::TXO->staked_utxo ], [ $utxo->key ], "the output is loaded for the address");
is_deeply($utxo->confirmed, [ 3, block_time(3) ], "the loaded output has its block");
$probe = QBitcoin::Generate::make_stake_tx("0e0", "", block_time(4), 3);
is_deeply(input_keys($probe), [ $utxo->key ], "it is a stake input");
is(scalar(keys %lookup), 0, "no lookup of its transaction for it");

# Outputs which came to the registry without their block (as one returned by a dropped
# mempool transaction), of a transaction which is not in the memory:
# looked up for the first stake, and not for the next ones
my @stored = map {
    QBitcoin::TXO->new_saved({
        tx_in => $stored_hash, num => $_, value => 1000 + $_,
        scripthash => scalar($myaddr->scripthash), data => "",
    })
} 0 .. 4;
$_->add_my_utxo foreach @stored;
my $all = [ sort map { $_->key } $utxo, @stored ];
%lookup = ();
$probe = QBitcoin::Generate::make_stake_tx("0e0", "", block_time(4), 3);
is_deeply(input_keys($probe), $all, "these outputs are stake inputs");
ok($lookup{$stored_hash}, "they are looked up for the first stake");
%lookup = ();
$probe = QBitcoin::Generate::make_stake_tx("0e0", "", block_time(4), 3);
my $stake = QBitcoin::Generate::make_stake_tx(10, "block_sign_data", block_time(4), 3);
is_deeply(input_keys($stake), $all, "and for the next one");
is(scalar(keys %lookup), 0, "with no lookup at all");

done_testing();
