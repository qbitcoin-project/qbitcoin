package QBitcoin::Generate;
use warnings;
use strict;
use feature 'state';

use List::Util qw(sum0);
use Time::HiRes;
use Cpanel::JSON::XS;
use QBitcoin::Const;
use QBitcoin::Log;
use QBitcoin::Config;
use QBitcoin::BlockchainParams;
use QBitcoin::Mempool;
use QBitcoin::Block;
use QBitcoin::RedeemScript;
use QBitcoin::TXO;
use QBitcoin::Coinbase;
use QBitcoin::Downgrade::Spv;
use QBitcoin::Downgrade::Burn;
use QBitcoin::Address qw(scripthash_by_address);
use QBitcoin::ProtocolState qw(blockchain_synced mempool_synced btc_synced);
use QBitcoin::MyAddress qw(my_address stake_address);
use QBitcoin::Delegation;
use QBitcoin::Wallet::UTXO ();
use QBitcoin::Transaction;
use QBitcoin::Crypto qw(hash256);
use QBitcoin::Slashing;
use QBitcoin::ValueUpgraded qw(level_by_total);
use QBitcoin::Utils qw(get_address_utxo);
use QBitcoin::Coins;
use QBitcoin::Setting;
use QBitcoin::Crypto qw(hash256);
use QBitcoin::Address qw(address_by_hash);
use QBitcoin::Generate::Control;

sub load_utxo {
    my $class = shift;
    foreach my $my_address (my_address()) {
        $class->load_address_utxo($my_address);
    }
    foreach my $delegation (QBitcoin::Delegation->list) {
        $class->load_address_utxo($delegation);
    }
}

# Accepts a QBitcoin::MyAddress or a QBitcoin::Delegation (both provide
# address and scripthash); the utxo registry roles come from TXO::My->my_roles,
# the same authority used when outputs enter the registry on confirm - it knows
# about own/staked addresses, delegations and stake-only genesis-reward coins
sub load_address_utxo {
    my $class = shift;
    my ($my_address) = @_;
    my $count = 0;
    my $value = 0;
    my $scripthash = $my_address->scripthash;
    my %block_time; # by height
    # All the outputs, as they are tracked when confirmed while the node runs
    my $chain_utxo = get_address_utxo($my_address->address, 0);
    foreach my $txid (keys %$chain_utxo) {
        for (my $vout = @{$chain_utxo->{$txid}}-1; $vout >= 0; $vout--) {
            my $utxo_data = $chain_utxo->{$txid}->[$vout] // next;
            my $utxo = QBitcoin::TXO->new_saved({
                tx_in      => $txid,
                num        => $vout,
                value      => $utxo_data->{value},
                scripthash => $scripthash,
                data       => $utxo_data->{data} // "",
                defined($utxo_data->{token_id}) ? ( token_hash => $utxo_data->{token_id} ) : (),
            });
            # The block and the type of the transaction are known here: leave them on the output as
            # Transaction::confirm does, so the choice of stake inputs does not look them up for each one
            my $height = $utxo_data->{block_height};
            if (my $time = $block_time{$height} //= block_time($height)) {
                $utxo->confirmed //= [ $height, $time ];
                $utxo->{stakeable} //= $utxo_data->{tx_type} eq TX_TYPES_NAMES->[TX_TYPE_SLASHING] ? 0 : 1;
            }
            QBitcoin::Wallet::UTXO::myutxo_add($utxo, $utxo->my_roles);
            $count++;
            $value += $utxo->value;
        }
    }
    Infof("My UTXO for %s loaded, found %u with amount %lu", $my_address->address, $count, $value);
    # Reclaim outputs are owned by a wallet pubkey; delegations and watch-only
    # rows without a stored pubkey have none to look for
    if ($my_address->can('pubkey') && defined(eval { $my_address->pubkey })) {
        $class->load_reclaim_utxo($my_address);
    }
}

# Load our trustless-downgrade reclaim outputs (freeze / downgrade-output scripts)
# as ordinary My UTXOs. They live at a shared protocol scripthash and are ours by
# reclaim_id = hash256(pubkey) in the output data, so we pick them out with the
# SQL-level data filter of get_address_utxo. All maturities are loaded; the CSV
# time-lock is applied at the point of use (staking / balance / listunspent) via
# is_immature_reclaim, so an output becomes visible automatically once it matures.
sub load_reclaim_utxo {
    my $class = shift;
    my ($my_address) = @_;
    my $reclaim_id = hash256($my_address->pubkey);
    foreach my $scripthash (QBT_FREEZE_SCRIPTHASH, QBT_DOWNGRADE_SCRIPTHASH) {
        my $chain_utxo = get_address_utxo(address_by_hash($scripthash), 0, $reclaim_id);
        foreach my $txid (keys %$chain_utxo) {
            for (my $vout = @{$chain_utxo->{$txid}} - 1; $vout >= 0; $vout--) {
                my $u = $chain_utxo->{$txid}->[$vout] // next;
                my $txo = QBitcoin::TXO->new_saved({
                    tx_in      => $txid,
                    num        => $vout,
                    value      => $u->{value},
                    scripthash => $scripthash,
                    data       => $u->{data} // "",
                });
                next unless $txo->unspent;
                $txo->add_my_utxo();
            }
        }
    }
}

sub block_time {
    my ($height) = @_;
    my $block = QBitcoin::Block->best_block($height) // QBitcoin::Block->find(height => $height)
        or return undef;
    return $block->time;
}

sub generated_time {
    my $class = shift;
    return QBitcoin::Generate::Control->generated_time;
}

sub gen_time {
    my $class = shift;
    my ($timeslot) = @_;
    return QBitcoin::Generate::Control->gen_time($timeslot);
}

# True if the pending contest target (generate_level) is a peer block in a slot earlier
# than $timeslot. Reacting to it must not wait for the randomized in-slot delay: the
# delay protects our own current-slot stake commitment from being made too early, while
# a filled past slot only loses ground while we wait - the peer branch grows on top of
# it, and the next received block displaces the pending (lower) target. The main loop
# generates immediately in this case; current-slot targets keep the usual delay.
sub contest_pending_past {
    my $class = shift;
    my ($timeslot) = @_;
    defined(my $level = QBitcoin::Generate::Control->generate_level)
        or return 0;
    my $filled = QBitcoin::Block->best_block($level)
        or return 0;
    return $filled->received_from && timeslot($filled->time) < $timeslot ? 1 : 0;
}

# A new fee-paying transaction can let us claim the current slot's reward: if the best
# block was received from a peer and carries no stake (a stake can only be the first tx),
# or the best block is ours (the new fee may be worth a rebuild or a sibling), trigger
# regeneration via generate_new(). Must be called for every transaction admitted to the
# mempool whatever its source: a peer (Protocol::process_tx), RPC sendrawtransaction
# (HTTP::process_tx) or the test producer. A locally-submitted transaction is announced
# to all peers, so every OTHER validator gets the chance to stake on it; the node it
# entered through must not be the only one that misses it (2026-08-26, h1855673: an
# RPC-submitted fee tx 150ms before the slot end was staked by a small validator while
# we kept the stakeless best block).
sub restake_for_tx {
    my $class = shift;
    my ($tx) = @_;
    return unless $tx->fee > 0 || $tx->up;
    return unless blockchain_synced() && mempool_synced();
    return unless QBitcoin::TXO->staked_utxo;
    my $best = QBitcoin::Block->best_block
        or return;
    if (!$best->received_from || !@{$best->transactions} || !$best->transactions->[0]->is_stake) {
        QBitcoin::Generate::Control->generate_new();
    }
}

# [ height, time ] of the block which confirmed my utxo in the best branch, undef for an unconfirmed one.
# Transaction::confirm leaves them on the output, so there is nothing to look up here for any number of
# tracked outputs. An output which came to the registry another way (loaded at the start, returned by a
# dropped mempool transaction) is looked up once: the answer stands until its transaction is unconfirmed
sub txo_block {
    my ($txo) = @_;
    return $txo->confirmed // do {
        my $block_height = QBitcoin::Transaction->check_by_hash($txo->tx_in)
            or die "No input transaction " . $txo->tx_in_str . " for my utxo\n";
        $block_height >= 0
            ? ( $txo->confirmed = [ $block_height + 0, QBitcoin::Transaction->txo_time($txo) ] )
            : undef;
    };
}

sub txo_confirmed {
    my ($txo, $max_height) = @_;
    my $block = txo_block($txo)
        or return 0;
    return $block->[0] <= $max_height;
}

sub txo_time {
    my ($txo) = @_;
    my $block = $txo->confirmed;
    return $block ? $block->[1] : QBitcoin::Transaction->txo_time($txo);
}

# Config "reward_addr <address> [<share>]": the share of the block reward sent
# to the reward address; the remainder is distributed to the staking addresses
# by weight, so a delegate keeps the share as its fee and the rest goes to the
# owners of the delegated addresses (under their covenant). No share means the
# whole reward goes to the reward address (the historic behavior).
# Returns [scripthash, share] or undef.
my %REWARD_CONF;
sub reward_conf {
    my $value = $config->{reward_addr}
        or return undef;
    return $REWARD_CONF{$value} //= do {
        my ($address, $share) = grep { length } split /\s+/, $value;
        $share //= 1;
        if ($share !~ /^(?:\d+\.?\d*|\.\d+)$/ || $share <= 0 || $share > 1) {
            Errf("Incorrect reward share %s in reward_addr config, sending the whole reward to %s", $share, $address);
            $share = 1;
        }
        [ scripthash_by_address($address), $share ];
    };
}

sub reward_addr {
    my $conf = reward_conf()
        or return undef;
    return $conf->[0];
}

# The node's genesis part label as it appears in the TXO data field: the genesis
# reward may be split into tagged parts (see splitstake), and each validator node
# stakes only the part matching its stake_tag config ("" - untagged - by default).
sub stake_tag {
    return defined($config->{stake_tag}) && $config->{stake_tag} ne ""
        ? TXO_DATA_TAG . $config->{stake_tag}
        : "";
}

# Pending stake-split spec { tag => amount-in-satoshi }: the next stake transaction
# spending this node's genesis part re-creates it as several tagged outputs. Set by
# the splitstake RPC command; persisted in the settings table to survive a restart;
# cleared automatically once the split is observed confirmed (stake_split_done).
use constant STAKE_SPLIT_SETTING => "stake_split";
my $STAKE_SPLIT;
my $STAKE_SPLIT_LOADED;
sub stake_split {
    my $class = shift;
    if (@_) {
        my ($split) = @_;
        if ($split && %$split) {
            QBitcoin::Setting->set(STAKE_SPLIT_SETTING, Cpanel::JSON::XS->new->canonical->encode($split));
        }
        else {
            QBitcoin::Setting->unset(STAKE_SPLIT_SETTING);
            $split = undef;
        }
        $STAKE_SPLIT = $split;
        $STAKE_SPLIT_LOADED = 1;
    }
    elsif (!$STAKE_SPLIT_LOADED) {
        my $stored = QBitcoin::Setting->get(STAKE_SPLIT_SETTING);
        $STAKE_SPLIT = $stored ? eval { Cpanel::JSON::XS->new->decode($stored) } : undef;
        $STAKE_SPLIT_LOADED = 1;
    }
    return $STAKE_SPLIT;
}

# Has the pending split been reached? For every tag in the spec the confirmed genesis
# UTXOs carrying that tag must sum to exactly the requested amount. The spec is
# cleared as soon as this holds; in the unlikely case a deep reorg unwinds the split
# block after that, re-issue the splitstake command.
# Only outputs confirmed in the prev_block chain count (see make_stake_tx): a split
# block above $prev_height is not part of the branch being built.
sub stake_split_done {
    my ($split, $genesis, $prev_height) = @_;
    my %sum;
    foreach my $txo (grep { $genesis->{$_->scripthash} && txo_confirmed($_, $prev_height) } QBitcoin::TXO->staked_utxo()) {
        $sum{$txo->data // ""} += $txo->value;
    }
    foreach my $tag (keys %$split) {
        my $data = $tag eq "" ? "" : TXO_DATA_TAG . $tag;
        ($sum{$data} // 0) == $split->{$tag}
            or return 0;
    }
    return 1;
}

# Outputs returning the staked genesis value: normally one output per scripthash
# carrying the node's own tag, so the part perpetuates itself. While a stake split is
# pending and its total matches the staked genesis amount exactly - one output per
# spec entry with the new tags instead.
sub make_genesis_out {
    my ($genesis_txo) = @_;
    my %genesis_sum;
    $genesis_sum{$_->scripthash} += $_->value foreach @$genesis_txo;
    if (my $split = QBitcoin::Generate->stake_split) {
        if (keys %genesis_sum == 1) {
            my ($scripthash) = keys %genesis_sum;
            my $split_total = sum0 values %$split;
            if ($split_total == $genesis_sum{$scripthash}) {
                return map {
                    QBitcoin::TXO->new_txo(
                        value      => $split->{$_},
                        scripthash => $scripthash,
                        data       => $_ eq "" ? "" : TXO_DATA_TAG . $_,
                    )
                } sort keys %$split;
            }
            state $warned_amount = -1;
            if ($warned_amount != $genesis_sum{$scripthash}) {
                Warningf("Pending stake split total %lu does not match the staked genesis amount %lu, split postponed",
                    $split_total, $genesis_sum{$scripthash});
                $warned_amount = $genesis_sum{$scripthash};
            }
        }
    }
    my $data = stake_tag();
    return map {
        QBitcoin::TXO->new_txo(
            value      => $genesis_sum{$_},
            scripthash => $_,
            data       => $data,
        )
    } sort keys %genesis_sum;
}

# Staked wallet addresses usable as a reward destination. Genesis-reward addresses are
# excluded: consensus forbids decreasing their balance (Transaction::check_genesis_balance),
# so a reward (and, in join mode, any joined coins) sent there would be locked forever.
# If the wallet has no other staked address, fall back to the full list with a warning -
# locking the reward is still better than not staking at all.
sub reward_address_candidates {
    my @address = stake_address();
    my $genesis = QBitcoin::Coins->genesis_scripthashes // {};
    return @address unless %$genesis && @address;
    my @non_genesis = grep { my $addr = $_; !grep { $genesis->{$_} } $addr->scripthash } @address;
    return @non_genesis if @non_genesis;
    state $warned;
    Warningf("All staked addresses hold the genesis reward, the block reward will be locked; set reward_addr or add another address")
        unless $warned++;
    return @address;
}

sub make_out_join {
    my ($reward, $my_txo) = @_;

    @$my_txo or $reward or return ();
    my @address = reward_address_candidates();
    my $my_address;
    if ($config->{sign_alg}) {
        foreach my $sign_alg (split(/\s+/, $config->{sign_alg})) {
            foreach my $addr (@address) {
                if (grep { $_ eq $sign_alg } $addr->algo) {
                    $my_address = $addr;
                    last;
                }
            }
            last if $my_address;
        }
    }
    $my_address //= $address[0]
        or return ();
    my $my_amount = sum0 map { $_->value } @$my_txo;
    return QBitcoin::TXO->new_txo(
        value      => $my_amount + $reward,
        scripthash => scalar($my_address->scripthash),
    );
}

sub my_txo_by_address {
    my ($my_txo, $timeslot) = @_;
    if (@$my_txo == 1) {
        # The most common case, only one my_txo
        # Weight is not important here, so use 1
        return [ $my_txo->[0]->owner_scripthash, $my_txo->[0]->value, 1 ];
    }
    my $time = $timeslot // timeslot(time());
    my %my;
    foreach my $my_txo (@$my_txo) {
        my $my = $my{$my_txo->owner_scripthash} //= [ 0, 0 ];
        my $value = $my_txo->value; # prevent convertion to float in case of large value
        $my->[0] += $value;
        $my->[1] += $value * ($time - txo_time($my_txo));
    }
    return (
        sort { $b->[2] <=> $a->[2] || $b->[1] <=> $a->[1] || $a->[0] cmp $b->[0] }
            map { [ $_, $my{$_}->[0], $my{$_}->[1] ] }
                keys %my
    );
}

sub make_out_separate {
    my ($reward, $my_txo, $timeslot) = @_;
    @$my_txo or return make_out_join($reward, $my_txo);
    my ($my_best) = my_txo_by_address($my_txo, $timeslot);
    @$my_txo = grep { $_->owner_scripthash eq $my_best->[0] } @$my_txo;
    return QBitcoin::TXO->new_txo(
        value      => $my_best->[1] + $reward,
        scripthash => $my_best->[0],
    );
}

sub make_out_union {
    my ($reward, $my_txo, $timeslot) = @_;
    @$my_txo or $reward or return ();
    my @my;
    if (!@$my_txo) {
        # Reward to all stake addresses in equal parts (genesis-reward addresses
        # excluded unless the wallet has no other, see reward_address_candidates)
        @my = map { [ scalar($_->scripthash), 0, 1 ] } reward_address_candidates();
    }
    else {
        @my = my_txo_by_address($my_txo, $timeslot);
    }
    my @out;
    my $total_weight = sum0 map { $_->[2] } @my;
    my $reward_remain = $reward;
    my %remove_scripthash;
    for (my $i = $#my; $i >= 0; $i--) {
        my $reward_part = $i > 0 ? int($reward * $my[$i]->[2] / $total_weight + 0.5) : $reward_remain;
        if ($reward > 0 && $reward_part == 0) {
            # Remove utxo related to this address from the @$my_txo list
            $remove_scripthash{$my[$i]->[0]} = 1;
            next;
        }
        $reward_remain -= $reward_part;
        push @out, QBitcoin::TXO->new_txo(
            value      => $my[$i]->[1] + $reward_part,
            scripthash => $my[$i]->[0],
        );
    }
    if (%remove_scripthash) {
        # Remove utxo related to this address from the @$my_txo list
        @$my_txo = grep { !$remove_scripthash{$_->owner_scripthash} } @$my_txo;
    }
    return @out;
}

# Periodic (DELEGATION_CLEANUP_PERIOD) housekeeping of the delegations, called
# from the main loop: load the UTXO of the delegations registered from the
# chain (so that a node with generation disabled does not see them as empty)
# and drop the ones empty for too long (Delegation::expire_empty)
my $last_delegation_cleanup_time = 0;
sub cleanup_delegations {
    my $class = shift;
    my $now = time();
    $now - $last_delegation_cleanup_time >= DELEGATION_CLEANUP_PERIOD
        or return;
    $last_delegation_cleanup_time = $now;
    $class->load_address_utxo($_) foreach QBitcoin::Delegation->take_pending_load;
    QBitcoin::Delegation->expire_empty($now);
}

# Upper bound for the stake transaction size. A function (not the constant
# inline) so that tests can lower it
sub max_stake_tx_size { MAX_TX_SIZE }

# The most UTXO spent by one stake transaction when the max_stake_inputs config
# option is not set. Each input is a signature made in the main loop within the
# slot (about a millisecond for ecdsa, more for some other algorithms), and
# anyone can send any number of outputs to a staking address
use constant MAX_STAKE_INPUTS_DEFAULT => 512;

sub max_stake_inputs {
    my $limit = $config->{max_stake_inputs} || MAX_STAKE_INPUTS_DEFAULT;
    return $limit > MAX_INPUTS_PER_TX ? MAX_INPUTS_PER_TX : $limit;
}

# Order the stakeable UTXOs by their stake weight (value * age, see
# Transaction::stake_weight) heaviest first, and cut the list to the
# max_stake_inputs config option. A node staking many delegated
# addresses cannot spend every UTXO in every block: the stake transaction
# would outgrow the size limit (post-quantum signatures are kilobytes each),
# and signing it would outlast the slot.
# Taking the heaviest ones loses the least block weight; a small UTXO is not
# starved, its age grows until it outweighs the big ones staked (and so
# renewed) in every block. Deterministic order: the two make_stake_tx calls
# per block (size probe and the real stake) must choose the same inputs.
sub select_stake_inputs {
    my ($my_txo, $timeslot) = @_;
    my $time = $timeslot // timeslot(time());
    # The value and the key are taken once for an output, not for each comparison: a lot of
    # outputs of the same weight and value (dust sent to our address) differ by the key only
    my @sorted = map { $_->[0] }
        sort { $b->[1] <=> $a->[1] || $b->[2] <=> $a->[2] || $a->[3] cmp $b->[3] }
        map {
            my $value = $_->value; # prevent conversion to float in case of large value
            [ $_, $value * ($time - (txo_time($_) // $time)), $value, $_->key ]
        } @$my_txo;
    my $limit = max_stake_inputs();
    if (@sorted > $limit) {
        Debugf("Stake %u heaviest UTXO of %u (max_stake_inputs)", $limit, scalar(@sorted));
        splice(@sorted, $limit);
    }
    return @sorted;
}

sub make_stake_tx {
    my ($reward, $block_sign_data, $timeslot, $prev_height) = @_;
    # Delegations registered from the chain since the last stake (see
    # Delegation::register_output) may have outputs confirmed before the
    # registering one; load the whole address (already loaded txo are the
    # same cached objects, so re-adding them is harmless)
    __PACKAGE__->load_address_utxo($_) foreach QBitcoin::Delegation->take_pending_load;
    # Skip reclaim outputs still inside their CSV time-lock: spending one before it
    # matures would make the stake transaction invalid. Maturity is judged against
    # the block's timeslot (the same reference valid_for_block uses) — NOT wall-clock
    # time() — so generating a block for a past timeslot, or a clock jump, can't pull
    # in an output that is not yet mature as of that block.
    # Exclude UTXOs we have already published a stake with in this timeslot: re-using
    # them would self-equivocate. The free (still-unused) UTXOs remain available, so in
    # "separate" reward mode a later call can build a second, independent stake with a
    # different address in the same slot - as if it were another node (see generate()).
    # Only UTXOs confirmed in the prev_block chain (height <= $prev_height) are
    # spendable: sibling and contest blocks replace the best blocks above that height,
    # so outputs confirmed there (e.g. our own just-published stake outputs) do not
    # exist in the branch being built. Including them also broke the reward split:
    # their age in the block's own slot is 0, making the total stake weight 0.
    # Slashing refunds are not stakeable (consensus, see Transaction::txo_stakeable): a
    # slashed node must stop staking these coins instead of building invalid blocks.
    # An output of zero value is not a stake source: it adds nothing to the stake weight
    # (value * age), and anyone can send any number of them to our address. With it out
    # and the age of a confirmed output positive, the weight of each address is positive
    # too, which the reward split relies on.
    my @my_txo = grep {
        $_->value > 0
            && !QBitcoin::Generate::Control->is_utxo_published($timeslot, $_->key)
            && txo_confirmed($_, $prev_height)
            && !$_->is_immature_reclaim($timeslot)
            && QBitcoin::Transaction->txo_stakeable($_)
    } QBitcoin::TXO->staked_utxo();
    # Genesis-reward UTXOs provide validation weight but their value must return to
    # the same scripthash (Transaction::check_genesis_balance), so keep them out of
    # the configured reward scheme and give them dedicated unchanged-value outputs.
    # Only the part carrying this node's own tag is staked: the genesis reward may be
    # split into tagged parts between validator nodes (splitstake), and a foreign
    # part must stay untouched even though the wallet holds its key.
    # A reclaim output of a genesis-reward key is not staked either: its value would
    # be paid to the genesis-reward address (see TXO::My::owner_scripthash) and stay there.
    my $genesis = QBitcoin::Coins->genesis_scripthashes // {};
    my @genesis_txo;
    if (%$genesis) {
        my $my_tag = stake_tag();
        @genesis_txo = grep { $genesis->{$_->scripthash} && ($_->data // "") eq $my_tag } @my_txo;
        @my_txo     = grep { !$genesis->{$_->owner_scripthash} } @my_txo;
        if (my $split = QBitcoin::Generate->stake_split) {
            if (stake_split_done($split, $genesis, $prev_height)) {
                Infof("Stake split completed, clear the pending spec");
                QBitcoin::Generate->stake_split(undef);
            }
        }
    }
    my $reward_to = $config->{reward_to} // "union";
    if ($reward_to eq "none") {
        return undef;
    }
    elsif ($reward_to ne "join" && $reward_to ne "separate" && $reward_to ne "union") {
        Errf("Unknown reward_to %s, disable block validation", $reward_to);
        $config->{reward_to} = "none";
        return undef;
    }

    @my_txo = select_stake_inputs(\@my_txo, $timeslot);
    # The size limit is applied before anything is signed, to the size probe: the
    # transaction with no reward (so no address is dropped for an empty reward part)
    # and with the longest signature of its algorithm in place of each one, which
    # is not shorter than the stake signed over the same inputs. When it exceeds
    # the limit, keep the heaviest inputs in proportion and rebuild. Each round
    # drops at least one input, so the loop terminates. The limit counts the
    # data of the spent outputs as well (Transaction::stake_size)
    my $probe = build_stake_tx("0e0", "", $timeslot, $reward_to, [ @my_txo ], \@genesis_txo, 1);
    while ($probe->stake_size > max_stake_tx_size() && @my_txo > 1) {
        my $keep = int(@my_txo * max_stake_tx_size() / $probe->stake_size);
        $keep = @my_txo - 1 if $keep >= @my_txo;
        $keep = 1 if $keep < 1;
        Infof("Stake tx size %u exceeds %u, keep %u heaviest UTXO of %u",
            $probe->stake_size, max_stake_tx_size(), $keep, scalar(@my_txo));
        splice(@my_txo, $keep);
        $probe = build_stake_tx("0e0", "", $timeslot, $reward_to, [ @my_txo ], \@genesis_txo, 1);
    }
    # No block to sign for: the caller asks for the size probe itself
    length($block_sign_data // "")
        or return $probe;
    # The inputs are chosen, so they are signed once
    return build_stake_tx($reward, $block_sign_data, $timeslot, $reward_to, [ @my_txo ], \@genesis_txo);
}

# The stake transaction over the given inputs (the list is trimmed by the
# output builders: an address without a reward part, or all but the best
# address in "separate" mode). The genesis-reward inputs are always spent in
# full, outside the input selection and the reward scheme (see make_stake_tx).
# With $reserve it is not signed, see Transaction::Signature::sign_transaction
sub build_stake_tx {
    my ($reward, $block_sign_data, $timeslot, $reward_to, $my_txo, $genesis_txo, $reserve) = @_;

    # The reward-address cut goes first; the remainder is distributed to the
    # staking addresses. Union and separate need no delegation special-casing:
    # each address gets a single output of its full input value plus its part
    # of the remainder, which satisfies the delegation covenant by itself.
    my @out;
    my $reward_rest = $reward;
    if (my $reward_conf = reward_conf()) {
        my ($reward_scripthash, $share) = @$reward_conf;
        my $reward_cut = $share >= 1 ? $reward : int($reward * $share + 0.5);
        push @out, QBitcoin::TXO->new_txo(
            value      => $reward_cut,
            scripthash => $reward_scripthash,
        );
        $reward_rest = $reward - $reward_cut;
    }

    if ($reward_to eq "join") {
        # Delegated outputs cannot be joined: the covenant requires each
        # delegated scripthash to receive its full input value back
        my @delegated_txo = grep { $_->is_delegated } @$my_txo;
        my @own_txo       = grep { !$_->is_delegated } @$my_txo;
        my @join_out = make_out_join($reward_rest, \@own_txo);
        if (@join_out) {
            push @out, @join_out;
            push @out, map {
                QBitcoin::TXO->new_txo(
                    value      => $_->[1],
                    scripthash => $_->[0],
                )
            } my_txo_by_address(\@delegated_txo, $timeslot);
            @$my_txo = (@own_txo, @delegated_txo);
        }
        else {
            # No own stake address to join to; distribute the remainder over
            # the delegated addresses so no part of the reward is lost
            push @out, make_out_union($reward_rest, $my_txo, $timeslot);
        }
    }
    elsif ($reward_to eq "separate") {
        push @out, make_out_separate($reward_rest, $my_txo, $timeslot);
    }
    else { # union
        push @out, make_out_union($reward_rest, $my_txo, $timeslot);
    }
    if (@$genesis_txo) {
        push @out, make_genesis_out($genesis_txo);
        push @$my_txo, @$genesis_txo;
    }

    my $tx = QBitcoin::Transaction->new(
        in              => [ map +{ txo => $_ }, @$my_txo ],
        out             => \@out,
        fee             => -$reward,
        tx_type         => TX_TYPE_STAKE,
        block_sign_data => $block_sign_data,
        received_time   => time(),
    );
    $tx->sign_transaction($reserve);
    $tx->size = length $tx->serialize;
    return $tx;
}

# Is there an uncommitted, weight-increasing transaction in the mempool? Only such a
# transaction (coinbase / burn / downgrade / slashing - not a plain fee) can make a
# sibling block built with a smaller free stake address outweigh our already-published
# block, so we build a sibling only when one is pending. $prev_block and $timeslot are
# those of the sibling block: a slashing transaction must be valid there.
sub _have_weight_tx {
    my ($prev_block, $timeslot) = @_;
    foreach my $tx (QBitcoin::Transaction->mempool_list()) {
        return 1 if $tx->is_coinbase || $tx->is_burn || $tx->is_downgrade;
        next unless $tx->is_slashing && !grep { $_->{txo}->tx_out } @{$tx->in};
        return 1 if !$prev_block || $prev_block->slashing_weight_ok($tx, $timeslot);
    }
    return 0;
}

# The slot of the first forced block after this time: the next block can not be in a later one,
# see "Forced block missed" in QBitcoin::Block::Validate
sub next_forced_slot {
    my $class = shift;
    my ($time) = @_;
    my $timeslot = timeslot($time);
    my $period = BLOCK_INTERVAL * FORCE_BLOCKS;
    return $timeslot - ($timeslot - GENESIS_TIME) % $period + $period;
}

# generate() may replace several last blocks of the best branch, and some of them may be in
# the slots of forced blocks. The branch is not valid without these blocks, and nobody but
# the genesis node would make them later, so the node makes them all itself, see
# fill_forced_slots(). Is it able to, from the forced slot $slot up to $timeslot, if the best
# branch is cut to $prev_block? To be checked before the branch is cut: with a stake published
# in one of these slots already, another one would be equivocation. The same for the slots up
# to the startup one, for the genesis node too: its exception in _generate() is for a stalled
# chain, and here the slots are filled.
sub can_fill_forced_slots {
    my $class = shift;
    my ($prev_block, $slot, $timeslot) = @_;
    return 1 if $slot >= $timeslot;
    if (QBitcoin::Block->block_reward($prev_block, 0, $slot)) {
        my $stake_tx = make_stake_tx("0e0", "", $slot, $prev_block->height);
        $stake_tx && @{$stake_tx->in}
            or return 0;
    }
    for (; $slot < $timeslot; $slot += BLOCK_INTERVAL * FORCE_BLOCKS) {
        return 0 if QBitcoin::Generate::Control->staked_slot($slot)
            || !QBitcoin::Generate::Control->may_stake_slot($slot);
    }
    return 1;
}

# Make the forced blocks missed between the best block and $timeslot. With $branch_only the
# transactions of the mempool are left for the block in $timeslot, see contest_level().
# Returns false if some of them is not made: then there can be no block in $timeslot.
sub fill_forced_slots {
    my $class = shift;
    my ($timeslot, $branch_only) = @_;
    while (my $best = QBitcoin::Block->best_block) {
        my $slot = $class->next_forced_slot($best->time);
        $slot < $timeslot
            or last;
        Debugf("Fill missed forced slot %u after block %s height %u", $slot, $best->hash_str, $best->height);
        $class->_generate($slot, $best->height + 1, $best, $branch_only);
        if (QBitcoin::Block->best_block->hash eq $best->hash) {
            Warningf("Can't generate block for missed forced slot %u, skip slot %u", $slot, $timeslot);
            # The decision stands until a new trigger (generate_new) or the next slot
            QBitcoin::Generate::Control->generated_time($timeslot);
            return 0;
        }
    }
    return 1;
}

sub generate {
    my $class = shift;
    my ($time) = @_;
    my $timeslot = timeslot($time);
    if ($timeslot < GENESIS_TIME) {
        Warningf("Genesis time " . GENESIS_TIME . " is in future");
        return;
    }
    # The clock the main loop has chosen the slot by, see there. Compared as an integer:
    # a comparison with a float would leave its float value in $timeslot, the block time
    if ($timeslot > int(Time::HiRes::time())) {
        Warningf("Clock jump detected, skip generating block for timeslot %u", $timeslot);
        return;
    }
    # A best-branch switch may have filled a slot that was empty before the current
    # timeslot with a block received from a peer (a weak validator can grab the smoothed
    # reward this way). Try once to generate our own block for that slot and height; if our
    # stake yields a heavier branch it switches over on weight, then we fall through and
    # build the block for the current timeslot on top of it.
    if (defined(my $level = QBitcoin::Generate::Control->generate_level)) {
        QBitcoin::Generate::Control->generate_level(undef); # one contest attempt per filled slot
        # When the filled slot is a past one, contest_level builds a block there and we fall
        # through to build the current-slot block on top. When it is the current slot,
        # contest_level builds our competing block directly in it (there is no separate top
        # block to add) and returns true so we stop here.
        return if $class->contest_level($level, $timeslot);
        # Our block may have replaced several blocks of the peer, not only the contested one
        $class->fill_forced_slots($timeslot, 1)
            or return;
    }
    # Slashing: if the best branch rests on an equivocated (banned) stake we hold
    # evidence for, that branch is invalid regardless of its weight. Drop the best
    # branch down to the offending block; the normal generation below then rebuilds on
    # the last valid block in the current slot, pulling the slashing tx from the mempool
    # (its slashed UTXO is free again). Skip while we have already staked this slot - we
    # would self-equivocate; the slashing tx waits in the mempool and we retry next slot.
    if (!QBitcoin::Generate::Control->staked_slot($timeslot)) {
        if (defined(my $banned_height = QBitcoin::Slashing->banned_height_in_best())) {
            my $valid = $banned_height > 0 ? QBitcoin::Block->best_block($banned_height - 1) : undef;
            if ($valid && $class->can_fill_forced_slots($valid, $class->next_forced_slot($valid->time), $timeslot)) {
                while (1) {
                    my $tip = QBitcoin::Block->blockchain_height;
                    last unless defined($tip) && $tip >= $banned_height;
                    my $bad = QBitcoin::Block->best_block($tip)
                        or last;
                    Debugf("Drop equivocated best block %s height %u for slashing", $bad->hash_str, $tip);
                    $bad->unconfirm();
                }
                # With the mempool: the slashing tx is for the first block, the stakes
                # of the next ones may outweigh it (see QBitcoin::Block::slashing_weight_ok)
                $class->fill_forced_slots($timeslot)
                    or return;
            }
            else {
                Debugf("Keep equivocated best block height %u: can't make the forced blocks instead of the dropped ones",
                    $banned_height);
            }
        }
    }
    my $prev_block;
    my $height = QBitcoin::Block->blockchain_height() // -1;
    if ($height >= 0) {
        $prev_block = QBitcoin::Block->best_block($height)
            or die "No prev block height $height for generate";
        if (timeslot($prev_block->time) >= $timeslot) {
            if ($height == 0) {
                Debugf("Skip regenerating genesis block");
                return;
            }
            if ($prev_block->next_block) {
                Infof("Skip generating block on too low height %u time %s", $height + 1, $time);
                return;
            }
            # If current best block is our with the same height than unconfirm it for use the same stake amount
            if (!$prev_block->received_from) {
                if (QBitcoin::Generate::Control->staked_slot($timeslot)) {
                    # Our block already occupies this slot (its stake is published).
                    # Regenerating it would re-sign the same (slot, UTXO) => self-
                    # equivocation, so we never unconfirm it. But if a new weight-
                    # increasing transaction (coinbase/burn/downgrade/slashing) has
                    # appeared, build a SIBLING competing block with a still-free stake
                    # address (make_stake_tx skips published UTXOs) - like a second
                    # independent validator - WITHOUT unconfirming the published block.
                    if (!_have_weight_tx(QBitcoin::Block->best_block($height - 1), $timeslot)) {
                        Debugf("Keep our published block %s height %u for slot %u, nothing new to add",
                            $prev_block->hash_str, $height, $timeslot);
                        # The decision stands until a new trigger (generate_new) or the next
                        # slot; without closing the gate here every main-loop pass would
                        # re-evaluate it and repeat the message for the rest of the slot
                        QBitcoin::Generate::Control->generated_time($timeslot);
                        return;
                    }
                    Debugf("Slot %u already staked; build a sibling block with a free address", $timeslot);
                    # fall through without unconfirm; make_stake_tx picks a free address
                }
                else {
                    Debugf("Unconfirming our block %s height %u for regenerating", $prev_block->hash_str, $height);
                    $prev_block->unconfirm();
                }
            }
            $height--;
            $prev_block = QBitcoin::Block->best_block($height)
                or die "No prev block height $height for generate";
            if (timeslot($prev_block->time) >= $timeslot) {
                Warningf("Skip generating blocks from far past, time %s", $time);
                return;
            }
        }
    }
    $height++;
    return $class->_generate($timeslot, $height, $prev_block);
}

# Try to generate our own block at the given height to contest a block that filled a slot
# which was effectively empty in our branch (no block, or only an empty/forced one that
# carried no stake). The contested block and its parent are taken from the current best
# branch. The block is built reusing only the contested branch's transactions (the $contest
# flag), not the mempool, so a fee-paying tx the contested branch consumed in that slot is
# available to us too - without it reward would be 0 and we could not stake at all. If the
# result is not a heavier branch, _generate() drops it.
#
# Returns true if it built our block in the CURRENT slot (so generate() must not also build
# a current-slot block on top), false otherwise (a past slot - generate() falls through and
# builds the current-slot block on top of the contested branch).
sub contest_level {
    my $class = shift;
    my ($level, $timeslot) = @_;
    $level >= 1
        or return 0; # genesis has no slot to contest
    my $contested = QBitcoin::Block->best_block($level)
        or return 0;
    my $prev_block = QBitcoin::Block->best_block($level - 1)
        or return 0;
    # Only contest a block received from a peer; our own block we would simply regenerate.
    $contested->received_from
        or return 0;
    my $contested_slot = timeslot($contested->time);
    if ($contested_slot < $timeslot) {
        # Past slot: generate in the latest past slot (the previous one), not the contested
        # block's own slot - a later slot gives our stake more weight and a better chance to
        # outweigh the branch. But cap it at the last slot of $prev_block's forced-block
        # window: a slot beyond that boundary would skip a forced block and make our block
        # invalid ("Forced block missed", see QBitcoin::Block::Validate). The mempool stays
        # free (we pass the $contest flag) for the current-timeslot block generate() builds on
        # top after we return; otherwise our branch could end up without a current-slot block
        # while the contested branch gets one and so weighs more.
        my $max_slot = $class->next_forced_slot($prev_block->time);
        my $build_slot = $timeslot - BLOCK_INTERVAL;
        $build_slot = $max_slot if $build_slot > $max_slot;
        # Our block replaces all the blocks above it too: the forced ones are to be made again
        if (!$class->can_fill_forced_slots($prev_block, $class->next_forced_slot($build_slot), $timeslot)) {
            Debugf("Do not contest block %s height %u: can't make the forced blocks after it",
                $contested->hash_str, $level);
            return 0;
        }
        Debugf("Contest block %s height %u from past slot %u, build at slot %u",
            $contested->hash_str, $level, $contested_slot, $build_slot);
        $class->_generate($build_slot, $level, $prev_block, 1);
        return 0; # fall through in generate() to build the current-slot block on top
    }
    # Current slot: the contested peer block occupies the current slot at our tip height. The
    # normal generation path cannot beat it - it would build on top of the contested block,
    # and that branch already consumed the slot's fee tx, so our block there would be
    # stakeless (reward 0) with weight +1. Build our competing block in the current slot at
    # the contested height instead, reusing the contested branch's transactions so the fee
    # tx is available and our stake applies. If it outweighs the contested block it switches
    # over and becomes the tip; we are already in the current slot, so no block on top.
    Debugf("Contest block %s height %u in current slot %u", $contested->hash_str, $level, $contested_slot);
    $class->_generate($timeslot, $level, $prev_block, 1);
    return 1; # we hold the current slot; generate() must not build another block on top
}

sub _generate {
    my $class = shift;
    my ($timeslot, $height, $prev_block, $contest) = @_;
    my $upgraded_total = $prev_block ? $prev_block->upgraded : 0;
    my $upgrade_level = level_by_total($upgraded_total);
    foreach my $coinbase (QBitcoin::Coinbase->get_new($timeslot)) {
        # Create new coinbase transaction and add it to mempool (if it's not there)
        QBitcoin::Transaction->new_coinbase($coinbase, $upgrade_level);
    }
    if (my $stop = QBitcoin::Coinbase->get_new_stop($timeslot)) {
        # A stop-utxo spend is confirmed in the btc blockchain: publish the upgrade stop
        QBitcoin::Transaction->new_upgrade_stop($stop);
    }
    # Generate burn transactions for downgrade payments confirmed on the BTC chain.
    QBitcoin::Downgrade::Burn->generate_burns($timeslot);
    my $prev_height = $prev_block ? $prev_block->height : -1;
    # The upper limit for the stake tx size: the transactions are chosen for the block
    # before the stake is signed (it signs them), and the signed stake must not turn
    # out larger, or the block could exceed MAX_BLOCK_SIZE with the chosen transactions.
    # Nothing is signed here, see make_stake_tx
    my $stake_tx = make_stake_tx("0e0", "", $timeslot, $prev_height);
    my $size = $stake_tx ? $stake_tx->size : 0;
    # True while the signed stake is known to have never left this node; lets us void
    # its (slot, UTXO) commitment if the generated block does not enter the best branch
    my $stake_private = 0;

    my @transactions = QBitcoin::Mempool->choose_for_block($size, $timeslot, $prev_block, $stake_tx && $stake_tx->in, $contest);
    if (!@transactions && ($timeslot - GENESIS_TIME) / BLOCK_INTERVAL % FORCE_BLOCKS != 0) {
        return;
    }

    my $fee = sum0 map { $_->fee } @transactions;
    my $reward = QBitcoin::Block->block_reward($prev_block, $fee, $timeslot);

    if ($reward) {
        $stake_tx or return;
        if (!@{$stake_tx->in}) {
            # Only the genesis block may have a stake without inputs
            if (!$config->{genesis} || $prev_block) {
                # The decision stands until a new trigger (generate_new) or the next
                # slot, as for our published block in generate(): without closing the
                # gate here every main-loop pass would choose the transactions again
                Debugf("Skip generating block for slot %u: no coins to stake for the reward %lu", $timeslot, $reward);
                QBitcoin::Generate::Control->generated_time($timeslot);
                return;
            }
        }
        if (UPGRADE_POW && $height == 0 && !$config->{regtest}) {
            if (GENESIS_COINBASE) {
                return unless btc_synced();
                my $coinbase_value = sum0 map { $_->up->value } grep { $_->is_coinbase } @transactions;
                next unless $coinbase_value >= GENESIS_COINBASE;
            }
            else {
                @transactions = grep { !$_->is_coinbase } @transactions;
            }
        }
        # Generate new stake_tx with correct output value. Must match Block::sign_data:
        # prev_hash . timeslot . hash256(concat of non-stake tx hashes). @transactions
        # here holds exactly the non-stake txs (the stake is unshifted to index 0 below).
        my $tx_hashes = "";
        $tx_hashes .= $_->hash foreach @transactions;
        my $block_sign_data = ($prev_block ? $prev_block->hash : ZERO_HASH) . pack("N", $timeslot) . hash256($tx_hashes);
        $stake_tx = make_stake_tx($reward, $block_sign_data, $timeslot, $prev_height);
        Infof("Generated stake tx %s with input amount %lu, consume %lu fee", $stake_tx->hash_str,
            sum0(map { $_->{txo}->value } @{$stake_tx->in}), -$stake_tx->fee);
        # Slashing self-guard (skip genesis / inputless stake): never (re)stake the
        # startup slot or earlier, and never publish a second, different stake for a
        # (slot, UTXO) we already committed - that would be self-equivocation.
        # Exception: the genesis node may stake skipped forced slots, otherwise a
        # restarted sole staker could never extend a stalled chain (the past-due forced
        # slot stays at or before every future startup slot). The equivocation risk is
        # minimal: if the network is alive these slots are already filled and our
        # lighter catch-up stakes never spread; if it stalled, there is no competing
        # stake to conflict with.
        if ($prev_block && @{$stake_tx->in}) {
            if (!QBitcoin::Generate::Control->may_stake_slot($timeslot)
                && !($config->{genesis} && ($timeslot - GENESIS_TIME) % (BLOCK_INTERVAL * FORCE_BLOCKS) == 0)) {
                Debugf("Skip stake for slot %u: at or before the startup slot %u",
                    $timeslot, QBitcoin::Generate::Control->start_slot // -1);
                return;
            }
            if (QBitcoin::Generate::Control->stake_conflicts($timeslot, $stake_tx)) {
                Warningf("Skip generating block: stake %s would equivocate an already-published stake for slot %u",
                    $stake_tx->hash_str, $timeslot);
                return;
            }
        }
        # It's possible that the $stake_tx has no my_txo, so it may be not unique, already received or pending
        # Ignore if already received or pending (pending means its output TXO is already in %TXO cache)
        if (QBitcoin::Transaction->check_by_hash($stake_tx->hash) ||
            QBitcoin::Transaction->has_pending($stake_tx->hash)) {
            Warningf("Generated stake tx %s already known, skip block generation", $stake_tx->hash_str);
            return;
        }
        $_->{txo}->spent_add($stake_tx) foreach @{$stake_tx->in};
        QBitcoin::TXO->save_all($stake_tx->hash, $stake_tx->out);
        $stake_tx->validate() == 0
            or die "Incorrect generated stake transaction\n";
        $stake_tx->save() == 0
            or die "Can't save stake transaction\n";
        # The signed stake now lives in the global caches: from here it can end up in a
        # block (ours or a peer's pending one via recv_pending_tx below) whether or not
        # our block becomes best. Record it immediately so we never sign a conflicting
        # stake for the same (slot, UTXO). Recording only when the block entered the
        # best branch left a hole: after a lost-on-weight block the next generation in
        # the same slot reused the UTXO with a different block_sign_data, and the
        # equivocation detector (which observes our own blocks too) slashed ourselves.
        QBitcoin::Generate::Control->record_stake($timeslot, $stake_tx);
        $stake_private = 1;
        $stake_tx->process_pending();
        # Our own stake transaction needs no delivery, it is for any pending block which waits for it
        if (QBitcoin::Block->stake_delivered($stake_tx->hash)) {
            # A pending peer block references this stake's hash: the stake is out (or at
            # least its hash is), so its commitment must stand whatever happens below
            $stake_private = 0;
        }
        if (my $block = QBitcoin::Block->recv_pending_tx($stake_tx)) {
            Infof("Generated stake tx %s is pending by a block, process it and skip new block generation", $stake_tx->hash_str);
            if (my $connection = $block->received_from) {
                $connection->syncing(0);
                $connection->request_new_block(undef, $block);
            }
            return;
        }
        unshift @transactions, $stake_tx;
    }
    my $generated = QBitcoin::Block->new({
        height       => $height,
        time         => $timeslot,
        prev_hash    => $prev_block ? $prev_block->hash : undef,
        transactions => \@transactions,
        $prev_block ? ( prev_block => $prev_block ) : (),
    });
    $generated->weight = $generated->self_weight + ( $prev_block ? $prev_block->weight : 0 );
    $generated->merkle_root = $generated->calculate_merkle_root();
    $generated->hash = $generated->calculate_hash();
    $generated->add_tx($_) foreach @transactions;
    QBitcoin::Generate::Control->generated_time($timeslot);
    Debugf("Generated block %s height %u weight %Lu, %u transactions",
        $generated->hash_str, $height, $generated->weight, scalar(@transactions));
    if ($generated->receive()) {
        die "Generated block " . $generated->hash_str . " is invalid\n";
    }
    # Remove the block from cache (and free my utxo) if it was not added as best block
    if (QBitcoin::Block->best_block->hash ne $generated->hash) {
        $generated->free();
        if ($stake_private) {
            # The losing block was never announced (receive() rejects it before the
            # announce path) and free() dropped its stake tx from all caches, so the
            # stake signature never left this node and can never become equivocation
            # evidence. Void its commitment and stop watching it: the same UTXOs may
            # safely (and profitably) stake a different block later in this timeslot
            QBitcoin::Generate::Control->unrecord_stake($timeslot, $stake_tx);
            QBitcoin::Slashing->forget_stake($stake_tx, $timeslot);
        }
    }
    return $generated;
}

1;
