package Bitcoin::Protocol;
use warnings;
use strict;
use feature 'state';

use parent 'QBitcoin::Protocol::Common';
use QBitcoin::Const;
use QBitcoin::Config;
use QBitcoin::BlockchainParams;
use QBitcoin::Log;
use QBitcoin::ValueUpgraded qw(upgradable);
use QBitcoin::Produce;
use QBitcoin::Coinbase;
use QBitcoin::Downgrade::Spv;
use QBitcoin::ORM::Transaction;
use QBitcoin::ProtocolState qw(btc_synced blockchain_synced);
use QBitcoin::ConnectionList;
use Bitcoin::Serialized;
use Bitcoin::Block;
use Bitcoin::Transaction;

use Role::Tiny::With;
with 'Bitcoin::Protocol::ProcessBlock';

use constant {
    PROTOCOL_VERSION    => 70011,
    #PROTOCOL_FEATURES   => 0x409,
    PROTOCOL_FEATURES   => 0x1,
    # https://en.bitcoin.it/wiki/Protocol_documentation#Message_structure
    MAGIC               => pack("V", 0xD9B4BEF9),
    MAGIC_TESTNET       => pack("V", 0x283F161C ),
    MAX_BTC_HEADERS     => 2000,
    MAX_BTC_LOCATORS    => 101,
    MAX_INV_SIZE        => 50000,
};

use constant {
    MSG_TX    => 1,
    MSG_BLOCK => 2,
};

use constant {
    REJECT_INVALID => 1,
};

sub type_id() { PROTOCOL_BITCOIN }

sub startup {
    my $self = shift;
    my $nonce = pack("vvvv", int(rand(0x10000)), int(rand(0x10000)), int(rand(0x10000)), int(rand(0x10000)));
    my ($last_block) = Bitcoin::Block->find(height => { "IS NOT" => undef }, -sortby => 'height DESC', -limit => 1);
    my $height = $last_block ? $last_block->height : -1;
    $self->have_block0(1) if $last_block;
    my $version = pack("VQ<Q<a26a26a8Cl<C", PROTOCOL_VERSION, PROTOCOL_FEATURES, time(),
        $self->pack_my_address, $self->pack_address, $nonce, 0, $height, 0);
    $self->send_message("version", $version);
    $self->syncing(1);
    return 0;
}

sub pack_my_address {
    my $self = shift;
    return pack("Q<a16n", PROTOCOL_FEATURES, IPV6_V4_PREFIX . $self->connection->my_addr, $self->connection->my_port);
}

sub pack_address {
    my $self = shift;
    return pack("Q<a16n", PROTOCOL_FEATURES, $self->connection->addr, $self->connection->port);
}

sub abort {
    my $self = shift;
    my ($reason) = @_;
    $self->send_message("reject", varstr($self->command) . pack("C", REJECT_INVALID) . varstr($reason // "general_error"));
}

sub request_btc_blocks {
    my $self = shift;
    my @blocks = Bitcoin::Block->find(height => { "IS NOT" => undef }, -sortby => 'height DESC', -limit => 10);
    my @locators = map { $_->hash } @blocks;
    if (@locators == 0) {
        if (Bitcoin::Block->genesis_hash) {
            Debugf("Request genesis block");
            $self->send_message("getdata", pack("CVa32", 1, MSG_BLOCK, Bitcoin::Block->genesis_hash));
            return;
        }
        @locators = (ZERO_HASH);
    }
    elsif ($blocks[-1]->height > 0) {
        my $step = 4;
        my $height = $blocks[-1]->height - $step;
        my @height;
        while ($height > 0) {
            push @height, $height;
            last if @height + @locators >= MAX_BTC_LOCATORS-1;
            $step *= 2;
            $step = 100000 if $step > 100000;
            $height -= $step;
        };
        push @height, 0;
        push @locators, map { $_->hash } Bitcoin::Block->find(-sortby => 'height DESC', height => \@height);
    }
    $self->send_message("getheaders", pack("V", PROTOCOL_VERSION) . varint(scalar(@locators)) . join("", @locators) . ZERO_HASH);
}

sub cmd_version {
    my $self = shift;
    my ($data) = @_;

    my ($version, $features, $time, $pack_address) = unpack("VQ<Q<a26", $data);
    # user_agent: var_str after two addresses and the nonce; 1-byte length covers all real-world agents
    my $software;
    if (length($data) > 4 + 8 + 8 + 26 + 26 + 8) {
        my $len = unpack("C", substr($data, 80, 1));
        if ($len < 0xfd && length($data) >= 81 + $len) {
            $software = substr($data, 81, $len);
            # the string is written to logs and to the database, keep only printable ascii
            $software =~ tr/\x20-\x7e//cd;
        }
    }
    Infof("Remote version %u, features 0x%x, software %s", $version, $features, $software // "unknown");
    if (defined($software) && ($self->peer->software // "") ne $software) {
        $self->peer->update(software => $software);
    }
    $self->send_message("verack", "");
    $self->greeted = 1;
    return 0;
}

sub cmd_verack {
    my $self = shift;
    $self->request_btc_blocks();
    return 0;
}

sub cmd_inv {
    my $self = shift;
    my ($payload) = @_;
    if (length($payload) == 0) {
        Errf("Incorrect params from peer %s cmd %s data length %u", $self->peer->id, $self->command, length($payload));
        $self->abort("incorrect_params");
        return -1;
    }
    my $data = Bitcoin::Serialized->new($payload);
    my $num = $data->get_varint();
    if (!defined($num) || $num > MAX_INV_SIZE || $data->length != 36*$num) {
        Errf("Incorrect params from peer %s cmd %s data length %u for %s records", $self->peer->id, $self->command, $data->length, $num // "unknown number of");
        $self->abort("incorrect_params");
        return -1;
    }
    my @hashes;
    for (my $i = 0; $i < $num; $i++) {
        my ($type, $hash) = unpack("Va32", $data->get(36));
        if ($type == MSG_TX) {
            # We do not need mempool transactions
            next;
        }
        if ($type == MSG_BLOCK) {
            push @hashes, $hash;
        }
        else {
            Debugf("Ignore inv type %u from peer %s", $type, $self->peer->id);
        }
    }
    # One query for a batch of the announced blocks and one request for all the unknown ones
    my %known;
    for (my $i = 0; $i < @hashes; $i += SQL_IN_LIMIT) {
        my $last = $i + SQL_IN_LIMIT - 1;
        $last = $#hashes if $last > $#hashes;
        $known{$_->hash} = 1 foreach Bitcoin::Block->find(hash => [ @hashes[$i .. $last] ]);
    }
    my @request = grep { !$known{$_}++ } @hashes;
    if (@request) {
        Debugf("Request %u blocks, the first is %s", scalar(@request), unpack("H*", scalar reverse $request[0]));
        $self->send_message("getdata", varint(scalar @request) . join("", map { pack("Va32", MSG_BLOCK, $_) } @request));
    }
    return 0;
}

sub cmd_headers {
    my $self = shift;
    my ($payload) = @_;
    if (length($payload) == 0) {
        Errf("Incorrect params from peer %s cmd %s data length %u", $self->peer->id, $self->command, length($payload));
        $self->abort("incorrect_params");
        return -1;
    }
    my $data = Bitcoin::Serialized->new($payload);
    my $num = $data->get_varint();
    if (!defined($num) || $num > MAX_BTC_HEADERS || $data->length != $num*81) {
        Errf("Incorrect params from peer %s cmd %s data length %u for %s headers", $self->peer->id, $self->command, $data->length, $num // "unknown number of");
        $self->abort("incorrect_params");
        return -1;
    }
    my $known_block;
    my $new_block;
    my $orphan_block;
    my $refused;
    my $bad_header;
    # One database transaction for the message: a commit for each header is the main cost of a long list
    my $db_transaction = QBitcoin::ORM::Transaction->new;
    for (my $i = 0; $i < $num; $i++) {
        my $block = Bitcoin::Block->deserialize($data);
        if (!$block || !$block->validate) {
            $bad_header = 1;
            last;
        }
        Debugf("Received btc block header: %s, prev_hash %s", $block->hash_hex, $block->prev_hash_hex);
        my $existing = Bitcoin::Block->find(hash => $block->hash);
        if ($existing) {
            $known_block = $existing;
        }
        else {
            my $accepted = $self->process_btc_block($block);
            if ($accepted) {
                $new_block = $block;
                $block->scanned = $block->time >= GENESIS_TIME ? 0 : 1;
                $block->create();
                $self->have_block0(1);
            }
            else {
                # The headers of a message are a chain, so the next ones have no accepted ancestor too
                defined($accepted) ? $refused = 1 : ($orphan_block = $block);
                last;
            }
        }
        my $tx_num = $data->get_varint(); # always 0
    }
    $db_transaction->commit;
    if ($bad_header) {
        $self->abort("bad_block_header");
        return -1;
    }
    # A header refused by the rules is not requested again: the answer would be the same header
    return 0 if $refused;
    if ($orphan_block) {
        if ($self->have_block0) {
            $self->request_btc_blocks();
        }
        else {
            # Is it genesis block? Request it
            Debugf("Request genesis block %s", $orphan_block->prev_hash_hex);
            $self->send_message("getdata",
                pack("CVa32", 1, MSG_BLOCK, $orphan_block->genesis_hash // $orphan_block->prev_hash));
        }
    }
    elsif ($new_block) {
        $self->request_btc_blocks();
    }
    elsif ($known_block && $num == MAX_BTC_HEADERS) {
        # All received block are known for us. Was it deep rollback?
        if (defined(my $start_height = $known_block->height)) {
            if (!$start_height) {
                my ($block) = Bitcoin::Block->find(height => { "IS NOT" => undef }, -sortby => 'height DESC', -limit => 1);
                $start_height = $block ? $block->height+1 : 0;
            }
            # No more than MAX_BTC_LOCATORS with the known block: a bitcoin node drops the connection for a longer list
            my @blocks = Bitcoin::Block->find(height => [ map { $start_height + $_*int(MAX_BTC_HEADERS*0.95) } 1 .. MAX_BTC_LOCATORS-1 ], -sortby => "height DESC");
            $self->send_message("getheaders", pack("V", PROTOCOL_VERSION) .
                varint(scalar(@blocks) + 1) . join("", map { $_->hash } @blocks) . $known_block->hash . ZERO_HASH);
        }
        else {
            # This block is not in our best brunch, request blocks started on it
            # We have no orphan btc blocks in our database
            my @hashes = ($known_block->hash);
            push @hashes, $known_block->prev_hash if $known_block->prev_hash ne ZERO_HASH;
            $self->send_message("getheaders", pack("V", PROTOCOL_VERSION) .
                varint(scalar(@hashes)) . join("", @hashes) . ZERO_HASH);
        }
    }
    else {
        $self->request_transactions();
    }
    return 0;
}

# Full btc blocks are requested and scanned (exclusive bound) for coinbase upgrades
# until the (locally known) upgrade stop, but also for pending downgrade payments
# regardless of the stop: a btc payment for a downgrade committed before the stop may
# arrive after the stop-utxo spend, and its SPV proof must still be recorded for the
# burn. The block with the stop-utxo spend itself is included: its transactions before
# the spending one are still converted.
sub btc_scan_height {
    my $first_stop = QBitcoin::Coinbase->first_stop
        or return UPGRADE_MAX_BLOCKS;
    return UPGRADE_MAX_BLOCKS if %{QBitcoin::Downgrade::Spv->pending_txids()};
    my $bound = $first_stop->{btc_block_height} + 1;
    return $bound < UPGRADE_MAX_BLOCKS ? $bound : UPGRADE_MAX_BLOCKS;
}

sub request_transactions {
    my $self = shift;

    my ($block) = Bitcoin::Block->find(scanned => 0, height => { "<" => btc_scan_height() }, -sortby => 'height ASC', -limit => 1);
    if ($block) {
        Debugf("Request block data: %s", $block->hash_hex);
        $self->send_message("getdata", pack("CVa32", 1, MSG_BLOCK, $block->hash));
        return 1;
    }
    else {
        if ($self->syncing) {
            $self->syncing(0);
        }
        if (!btc_synced()) {
            Infof("BTC syncing done");
            btc_synced(1);
            foreach my $connection (QBitcoin::ConnectionList->connected(PROTOCOL_QBITCOIN)) {
                blockchain_synced() ? $connection->protocol->request_mempool : $connection->protocol->request_new_block();
            }
        }
        return 0;
    }
}

sub cmd_getdata {
    my $self = shift;
    # We're slave node, ignore any data requests
    return 0;
}

sub cmd_notfound {
    my $self = shift;
    # do nothing
    return 0;
}

sub cmd_block {
    my $self = shift;
    my ($payload) = @_;

    my $block_data = Bitcoin::Serialized->new($payload);
    my $block = Bitcoin::Block->deserialize($block_data);
    if (!$block || !$block->validate) {
        $self->abort("bad_block_data");
        return -1;
    }

    Debugf("Received block: %s, prev_hash %s", $block->hash_hex, $block->prev_hash_hex);

    if (my $existing = Bitcoin::Block->find(hash => $block->hash)) {
        if ($existing->scanned) {
            Debugf("Received already scanned block %s, ignored", $block->hash_hex);
            return 0;
        }
        $block->height = $existing->height;
    }
    else {
        my $db_transaction = QBitcoin::ORM::Transaction->new;
        my $accepted = $self->process_btc_block($block);
        if (!$accepted) {
            $db_transaction->rollback;
            # A block refused by the rules is not requested again: the answer would be the same block
            $self->request_btc_blocks() if !defined($accepted) && $self->have_block0 && !$self->syncing;
            return 0;
        }
        $block->scanned = $block->time >= GENESIS_TIME ? 0 : 1;
        $block->create();
        $db_transaction->commit;
        $self->have_block0(1);
    }

    if (!$block->scanned && $block->height && $block->height < btc_scan_height()) {
        if (Bitcoin::Block->find(scanned => 0, height => { "<" => $block->height }, -limit => 1)) {
            Warningf("Received out-of-order block %s height %u, postpone scanning", $block->hash_hex, $block->height);
        }
        elsif ($self->process_transactions($block, $block_data)) {
            $self->abort("bad_block_data");
            return -1;
        }
    }

    if ($block->height) {
        $self->request_transactions();
    }
    else {
        $self->request_btc_blocks();
    }

    return 0;
}

sub add_coinbase($$$$) {
    my ($block, $tx_num, $out_num, $scripthash) = @_;
    my $tx = $block->transactions->[$tx_num];
    my $out = $tx->out->[$out_num];
    # As Transaction::validate_coinbase does for the transaction of an upgrade
    if (!upgradable($out->{value})) {
        Warningf("Ignore coinbase block %s tx %s with too small amount %lu", $block->hash_hex, $tx->hash_str, $out->{value});
        return;
    }
    Infof("Add coinbase: block %s tx %s value %lu", $block->hash_hex, $tx->hash_str, $out->{value});
    my $coinbase = QBitcoin::Coinbase->create(
        btc_block_height => $block->height,
        btc_block_hash   => $block->hash,
        btc_tx_num       => $tx_num,
        btc_out_num      => $out_num,
        btc_tx_hash      => $tx->hash,
        btc_tx_data      => $tx->data,
        merkle_path      => $block->merkle_path($tx_num),
        value_btc        => $out->{value},
        scripthash       => $scripthash,
    );
}

sub process_transactions {
    my $self = shift;
    my ($block, $tx_data) = @_;

    my $tx_num = $tx_data->get_varint();
    if (!defined($tx_num)) {
        Warningf("Incorrect input from %s peer %s", $self->type, $self->peer->id);
        return -1;
    }
    my @transactions;
    for (my $i = 0; $i < $tx_num; $i++) {
        my $tx = Bitcoin::Transaction->deserialize($tx_data);
        if (!defined($tx)) {
            Warningf("Incorrect input from %s peer %s", $self->type, $self->peer->id);
            return -1;
        }
        Debugf("process transaction: %s", $tx->hash_hex);
        push @transactions, $tx;
    }
    $block->transactions = \@transactions;
    if ($block->merkle_root ne $block->calculate_merkle_root) {
        Errf("Incorrect merkle root for block %s: %s != %s", $block->hash_hex,
            unpack("H*", $block->merkle_root), unpack("H*", $block->calculate_merkle_root));
        return -1;
    }
    # Pending downgrade payments to recognize in this block (committed btc txid).
    my $pending_downgrade = QBitcoin::Downgrade::Spv->pending_txids();
    # The upgrade stop boundary is a btc transaction: burns before the stop-utxo spending
    # transaction are converted (even in the same block); the spending transaction itself
    # (including its own burn outputs) and everything after it are not
    my $first_stop = QBitcoin::Coinbase->first_stop;
    my $stopped = $first_stop && $block->height > $first_stop->{btc_block_height} ? 1 : 0;
    for (my $i = 0; $i < $tx_num; $i++) {
        my $tx = $block->transactions->[$i];
        $stopped = 1 if $first_stop && $block->height == $first_stop->{btc_block_height} && $i >= $first_stop->{btc_tx_num};
        if (!$stopped && %{&UPGRADE_STOP_UTXO}) {
            for (my $in_num = 0; $in_num < @{$tx->in}; $in_num++) {
                my $in = $tx->in->[$in_num];
                my $utxo = UPGRADE_STOP_UTXO->{$in->{tx_out} . pack("V", $in->{num})}
                    or next;
                Warningf("Upgrade stop utxo %s spent in btc tx %s block %s height %u; btc->qbt conversion stops",
                    $utxo, $tx->hash_hex, $block->hash_hex, $block->height);
                QBitcoin::Coinbase->add_stop_spend($block, $i, $in_num);
                $stopped = 1;
                last;
            }
        }
        if (!$stopped) {
            for (my $num = 0; $num < @{$tx->out}; $num++) {
                if ($config->{produce}) {
                    # replace open_script to upgrade
                    QBitcoin::Produce->produce_coinbase($tx, $num);
                }
                if (my $scripthash = QBitcoin::Coinbase->get_scripthash($tx, $num)) {
                    add_coinbase($block, $i, $num, $scripthash);
                }
            }
        }
        # This BTC transaction funds a pending downgrade: record its SPV proof.
        # Not gated by the upgrade stop: the downgrade was committed earlier in the qbt chain.
        if (my $downgrade_tx_id = $pending_downgrade->{$tx->hash}) {
            Infof("Detected BTC payment for downgrade tx_id %u: btc tx %s", $downgrade_tx_id, $tx->hash_hex);
            QBitcoin::Downgrade::Spv->create(
                downgrade_tx_id  => $downgrade_tx_id,
                btc_block_height => $block->height,
                btc_block_hash   => $block->hash,
                btc_tx_num       => $i,
                btc_tx_hash      => $tx->hash,
                merkle_path      => $block->merkle_path($i),
                btc_tx_data      => $tx->data,
            );
        }
    }
    $block->update(scanned => 1);
    return undef;
}

sub cmd_mempool {
    my $self = shift;
    # Slave node, do not announce anything
    Debugf("Ignore mempool request");
    return 0;
}

sub cmd_tx {
    my $self = shift;
    # We do not need mempool transactions
    Debugf("Ignore received tx");
    return 0;
}

sub cmd_ping {
    my $self = shift;
    my ($data) = @_;
    $self->send_message("pong", $data);
    return 0;
}

sub cmd_pong {
    my $self = shift;
    my ($data) = @_;
    if ($self->last_cmd_ping && $data eq pack("Q", $self->last_cmd_ping)) {
        # There were no received messages since last our "ping" sent, so it's not syncing state
        $self->syncing(0);
    }
    $self->ping_sent = undef;
    $self->last_cmd_ping = undef;
    return 0;
}

sub cmd_reject {
    my $self = shift;
    Warningf("%s peer %s reject our request", $self->type, $self->peer->id);
    return 0;
}

sub cmd_alert {
    my $self = shift;
    my ($data) = @_;
    Warningf("%s peer %s sends alert: %s", $self->type, $self->peer->id, unpack("H*", $data));
    return 0;
}

sub cmd_addr {
    my $self = shift;
    return 0;
}

sub cmd_getheaders {
    my $self = shift;
    return 0;
}

sub cmd_sendheaders {
    my $self = shift;
    return 0;
}

sub cmd_sendcmpct {
    my $self = shift;
    return 0;
}

sub cmd_feefilter {
    my $self = shift;
    return 0;
}

sub keepalive {
    my $self = shift;
    my $time = time();
    if (!$self->ping_sent) {
        # Do not send ping directly after connect
        $self->ping_sent = $time;
    }
    elsif ($self->ping_sent + PEER_RECV_TIMEOUT < $time) {
        # Send "ping" after each PEER_RECV_TIMEOUT seconds even if there are other commands received from the peer
        # This needed to reset "syncing" state in case when remote periodically announce new blocks or transactions, or just "ping" us
        # Bitcoin node can ignore "getheaders" if it is in "initial block download" state,
        # and in this case protocol will remain in "syncing" state and do not request new blocks until "ping" response and reset "syncing"
        if ($self->last_cmd_ping) {
            # Timeout: no response for ping and no other commands received since ping was sent
            return 0;
        }
        $self->send_message("ping", pack("Q", $time));
        $self->ping_sent = $time;
        $self->last_cmd_ping = $time;
    }
    return 1;
}

1;
