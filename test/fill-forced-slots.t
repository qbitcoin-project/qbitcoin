#! /usr/bin/env perl
use warnings;
use strict;

# generate() may replace several last blocks of the best branch before it makes the block of
# the current slot: our block wins the contest for the lowest of them, or the branch rests on
# an equivocated stake and is dropped. Blocks in the slots of forced blocks may be among the
# replaced ones, and the next block is invalid without them ("Forced block missed"):
# - the node makes all of them itself;
# - if it may not stake in one of these slots, the best branch is not cut.
# The blocks of a peer are made by another process with the coins of its own.

use FindBin '$Bin';
use lib ("$Bin/../lib", "$Bin/lib");

use Test::More;
use Test::MockModule;
use QBitcoin::Test::ORM;
use QBitcoin::Const;
use QBitcoin::Config;
use QBitcoin::BlockchainParams;
use QBitcoin::Transaction;
use QBitcoin::TXO;
use QBitcoin::Block;
use QBitcoin::Coins;
use QBitcoin::Slashing;
use QBitcoin::Generate;
use QBitcoin::Generate::Control;
use QBitcoin::Crypto qw(generate_keypair);
use QBitcoin::Address qw(wallet_import_format addresses_by_pubkey);
use QBitcoin::MyAddress;
use QBitcoin::Peer;
use QBitcoin::Connection;
use QBitcoin::ProtocolState qw(blockchain_synced mempool_synced btc_synced);

$config->{regtest} = 1;
$config->{genesis} = 1;
$config->{genesis_reward} = 100_000_000_000;

my $protocol_module = Test::MockModule->new('QBitcoin::Protocol');
$protocol_module->mock('send_message', sub { 1 });
my $block_module = Test::MockModule->new('QBitcoin::Block');
$block_module->mock('static_reward', sub { 200_000_000 });
# The coins of the test come from the genesis block, and such coins may be exempt from slashing:
# here they are usual ones
my $coins_module = Test::MockModule->new('QBitcoin::Coins');
$coins_module->mock('genesis_scripthashes', sub { +{} });

sub new_address {
    my $pk = generate_keypair(CRYPT_ALGO_ECDSA);
    my ($address) = addresses_by_pubkey($pk->pubkey_by_privkey, CRYPT_ALGO_ECDSA);
    return QBitcoin::MyAddress->create({
        private_key => wallet_import_format($pk->pk_serialize),
        address     => $address,
        staked      => 1,
    });
}

my $our_address  = new_address();
my $peer_address = new_address();
QBitcoin::Coins->init();

# The genesis block: 5% of the coins for the peer, the rest is ours
$config->{reward_addr} = $peer_address->address . " 0.05";
$config->{reward_to}   = "join";
ok(QBitcoin::Generate->generate(GENESIS_TIME), "genesis block");
delete $config->{reward_addr};
delete $config->{reward_to};
$config->{genesis} = 0;

# Each of the two processes stakes the coins of its own address only
my $staker = $our_address;
my $txo_module = Test::MockModule->new('QBitcoin::TXO');
$txo_module->mock('staked_utxo', sub {
    return grep { $_->scripthash eq $staker->scripthash } $txo_module->original('staked_utxo')->(@_);
});

blockchain_synced(1);
mempool_synced(1);
btc_synced(1);

my $peer = QBitcoin::Peer->new(type_id => PROTOCOL_QBITCOIN, ip => IPV6_V4_PREFIX . pack("C4", 127, 0, 0, 1));
my $protocol = QBitcoin::Connection->new(state => STATE_CONNECTED, peer => $peer)->protocol;

sub slot_time { GENESIS_TIME + $_[0] * BLOCK_INTERVAL }
sub slot      { ($_[0]->time - GENESIS_TIME) / BLOCK_INTERVAL }

# The peer makes the blocks in these slots on top of our best block, and we receive them
sub peer_blocks {
    my @slots = @_;
    pipe(my $reader, my $writer) or die "pipe: $!\n";
    binmode($_) foreach $reader, $writer;
    my $pid = fork() // die "fork: $!\n";
    if (!$pid) {
        close($reader);
        $staker = $peer_address;
        QBitcoin::Generate::Control->generate_level(undef);
        QBitcoin::Generate::Control->start_slot(undef);
        foreach my $slot (@slots) {
            my $block = QBitcoin::Generate->generate(slot_time($slot))
                or last;
            foreach ([ block => $block->serialize ], map { [ tx => $_->serialize . "\x00" x 16 ] } @{$block->transactions}) {
                print $writer pack("A8N", $_->[0], length($_->[1])), $_->[1];
            }
        }
        close($writer);
        kill KILL => $$; # no END blocks of the test in this process
    }
    close($writer);
    while (read($reader, my $header, 12)) {
        my ($command, $length) = unpack("A8N", $header);
        read($reader, my $data, $length);
        my $method = "cmd_$command";
        $protocol->command($command);
        $protocol->$method($data);
    }
    waitpid($pid, 0);
}

# Slots of the blocks of the best branch from this height, those received from the peer with "p"
sub chain {
    my ($height) = @_;
    return join(" ", map { slot($_) . ($_->received_from ? "p" : "") }
        map { QBitcoin::Block->best_block($_) } $height .. QBitcoin::Block->blockchain_height);
}

# As the main loop does, it checks the slot by the best block before the generation
sub generate {
    my ($slot) = @_;
    my $time = slot_time($slot);
    $time <= QBitcoin::Generate->next_forced_slot(QBitcoin::Block->blockchain_time)
        or die "No generation in the slot $slot\n";
    local $@;
    eval { QBitcoin::Generate->generate($time); 1 }
        or diag("generate: $@");
}

subtest "next forced slot" => sub {
    is(QBitcoin::Generate->next_forced_slot(slot_time(0)), slot_time(FORCE_BLOCKS), "after the genesis block");
    is(QBitcoin::Generate->next_forced_slot(slot_time(FORCE_BLOCKS - 1)), slot_time(FORCE_BLOCKS), "just before a forced slot");
    is(QBitcoin::Generate->next_forced_slot(slot_time(FORCE_BLOCKS)), slot_time(2 * FORCE_BLOCKS), "after a forced block");
};

subtest "contest, the current slot is a forced one" => sub {
    peer_blocks(100, 200, 300);
    is(chain(1), "100p 200p 300p", "blocks of the peer");
    is(QBitcoin::Generate::Control->generate_level, 1, "the lowest one is to be contested");
    generate(400);
    is(chain(1), "100 200 300 400", "all of them are replaced by ours");
};

subtest "contest, the current slot is an ordinary one" => sub {
    peer_blocks(500, 600, 700);
    is(chain(4), "400 500p 600p 700p", "blocks of the peer");
    generate(705);
    is(chain(4), "400 500 600 700", "all of them are replaced by ours, no empty block in the current slot");
};

subtest "no contest if we have a stake in a slot to be filled" => sub {
    peer_blocks(800, 900, 1000);
    my $utxo = (QBitcoin::TXO->staked_utxo)[0];
    my $stake = QBitcoin::Transaction->new(in => [ { txo => $utxo } ], out => [], tx_type => TX_TYPE_STAKE, hash => "\x01" x 32);
    QBitcoin::Generate::Control->record_stake(slot_time(900), $stake);
    generate(1100);
    is(chain(7), "700 800p 900p 1000p 1100", "the branch is not cut, our block is on top of it");
    QBitcoin::Generate::Control->unrecord_stake(slot_time(900), $stake);
};

subtest "no contest if a slot to be filled is before the start of the node, a genesis one too" => sub {
    peer_blocks(1200, 1300, 1400);
    $config->{genesis} = 1;
    QBitcoin::Generate::Control->start_slot(slot_time(1350));
    generate(1500);
    is(chain(11), "1100 1200p 1300p 1400p 1500", "the branch is not cut, our block is on top of it");
    QBitcoin::Generate::Control->start_slot(undef);
    $config->{genesis} = 0;
};

# The staker of this block has signed another block in the same slot with the same coin
sub equivocate {
    my ($block) = @_;
    my $stake = $block->transactions->[0];
    my $txo = $stake->in->[0]->{txo};
    my $other = QBitcoin::Transaction->new(
        in              => [ { txo => $txo, siglist => [] } ],
        out             => [ QBitcoin::TXO->new_txo({ value => $txo->value, scripthash => $txo->scripthash, data => "" }) ],
        fee             => 0,
        tx_type         => TX_TYPE_STAKE,
        block_sign_data => "\x11" x 32 . pack("N", $block->time) . "\x22" x 32,
    );
    $other->sign_transaction;
    my $known = QBitcoin::Slashing->observe($other, $block->time)
        or return undef;
    return QBitcoin::Slashing->report_equivocation($other, $known);
}

my $slashing;
subtest "equivocated branch is kept if we may not stake in a slot to be filled" => sub {
    # not more than two forced blocks: older stakes are out of SLASHING_WINDOW
    peer_blocks(1600, 1700);
    QBitcoin::Generate::Control->generate_level(undef);
    $slashing = equivocate(QBitcoin::Block->best_block(16));
    ok($slashing, "slashing transaction for the block in the slot 1600");
    is(QBitcoin::Slashing->banned_height_in_best, 16, "the best branch rests on the equivocated stake");
    QBitcoin::Generate::Control->start_slot(slot_time(1650));
    generate(1705);
    is(chain(15), "1500 1600p 1700p", "the branch is not cut");
    QBitcoin::Generate::Control->start_slot(undef);
};

subtest "equivocated branch is replaced" => sub {
    generate(1706);
    is(chain(15), "1500 1600 1700", "all the forced blocks are made again");
    is($slashing->block_height, 16, "slashing transaction is in the first of them");
    is(QBitcoin::Slashing->banned_height_in_best, undef, "no equivocated stake in the best branch");
};

done_testing();
