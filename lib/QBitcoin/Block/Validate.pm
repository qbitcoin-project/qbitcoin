package QBitcoin::Block::Validate;
use warnings;
use strict;
use feature 'state';

# Check block chain
# Check block time
# Validate all transactions
# Total amount of all fees (except coinbase) should be equal to the (minus) reward for the block validation

use Time::HiRes;
use List::Util qw(sum0);
use QBitcoin::Const;
use QBitcoin::Config;
use QBitcoin::BlockchainParams;
use QBitcoin::ProtocolState qw(skip_scripts);
use QBitcoin::CheckPoints qw(checkpoint_hash);
use QBitcoin::ValueUpgraded qw(level_by_total downgrade_value);
use QBitcoin::Log;
use QBitcoin::Transaction;
use QBitcoin::Slashing;
use QBitcoin::MinFee qw(min_fee block_norm size_norm MIN_NORM);
use Role::Tiny;

# The checks which need nothing but the block as a peer sends it: the header and the list of the
# transaction hashes. A received block passes them before anything is stored or looked up for it
# (see QBitcoin::Protocol::cmd_block), so a list which is not for this header costs us nothing.
# The list of a block with this header has the merkle root of the header and no hash twice.
# Another list with the same root and without a repeat can only be made of inner nodes of the
# merkle tree of the block, so it is shorter than the list of the block (see cmd_block).
# A hash repeated at the end of the list gives the same root as the list without the repeat.
sub validate_header {
    my $block = shift;

    my $now = Time::HiRes::time();
    $now >= $block->time
        or return "Block time " . $block->time . " is too early for now";
    # Block time must be exactly on a timeslot boundary: the stake signature commits to
    # timeslot($block->time) (see Block::sign_data), so a sub-slot time would make the
    # signed slot ambiguous and break slashing's "same timeslot" attribution.
    $block->time == timeslot($block->time)
        or return "Block time " . $block->time . " is not aligned to a timeslot";
    my $merkle_root = $block->calculate_merkle_root;
    $block->merkle_root eq $merkle_root
        or return "Incorrect merkle root " . unpack("H*", $block->merkle_root) . " expected " . unpack("H*", $merkle_root);
    my %tx_in_block;
    foreach my $tx_hash (@{$block->tx_hashes}) {
        $tx_in_block{$tx_hash}++
            and return "Transaction " . QBitcoin::Transaction->hash_str($tx_hash) . " included in the block twice";
    }
    return "";
}

sub validate {
    my $block = shift;

    if (my $err = $block->validate_header) {
        return $err;
    }
    if (my $cp_hash = checkpoint_hash($block->height)) {
        $block->hash eq $cp_hash
            or return "Block hash at checkpoint height " . $block->height . " does not match checkpoint";
    }
    if (!$block->prev_hash || $block->prev_hash eq ZERO_HASH) {
        if (!$config->{regtest}) {
            $block->upgraded    = 0; # Genesis block has no upgrades
            $block->downgraded  = 0; # Genesis block has no downgrades
            $block->downgrade_pinned = 0;
            $block->upgrade_stopped  = 0;
            $block->reward_fund = 0;
            $block->size = sum0(map { $_->size } @{$block->transactions});
            $block->min_fee = 0;
            $block->norm = MIN_NORM;
            if (GENESIS_HASH) {
                $block->hash eq GENESIS_HASH
                    or return "Incorrect genesis block hash " . unpack("H*", $block->hash) . ", must be " . unpack("H*", GENESIS_HASH);
                return ""; # Not needed to validate genesis block with correct hash
            }
        }
    }
    if ($block->prev_block) {
        my $timeslot = int(($block->time - GENESIS_TIME) / BLOCK_INTERVAL);
        my $prev_timeslot = int(($block->prev_block->time - GENESIS_TIME) / BLOCK_INTERVAL);
        $timeslot > $prev_timeslot
            or return "Block time " . $block->time . " is not after previous block time " . $block->prev_block->time;
        int($prev_timeslot / FORCE_BLOCKS) == int(($timeslot - 1) / FORCE_BLOCKS)
            or return "Forced block missed";
    }
    if (!@{$block->transactions} && (timeslot($block->time) - GENESIS_TIME) / BLOCK_INTERVAL % FORCE_BLOCKS) {
        return "Empty block";
    }
    if (@{$block->transactions} > MAX_TX_IN_BLOCK) {
        return "Too many transactions in block: " . @{$block->transactions} . " (max " . MAX_TX_IN_BLOCK . ")";
    }
    my $block_size = sum0(map { $_->size } @{$block->transactions});
    if ($block_size > MAX_BLOCK_SIZE) {
        return "Block size is too big: $block_size (max " . MAX_BLOCK_SIZE . ")";
    }
    my $fee = 0;
    my $stake_reward = 0;
    my $low_fee_tx = 0;
    # min_fee and the norm of the size are for the transactions which pay for a place in the block
    my $fee_size = sum0(map { $_->size } grep { $_->is_standard || $_->is_tokens } @{$block->transactions});
    my $min_fee = min_fee($block->prev_block, $fee_size);
    # A block above the norm has no transaction below min_fee
    my $low_fee_max = $fee_size > size_norm($block->prev_block) ? 0 : MAX_EMPTY_TX_IN_BLOCK;
    my $upgraded   = $block->prev_block ? $block->prev_block->upgraded   // 0 : 0;
    my $downgraded = $block->prev_block ? $block->prev_block->downgraded // 0 : 0;
    my $downgrade_pinned = $block->prev_block ? $block->prev_block->downgrade_pinned // 0 : 0;
    my $upgrade_stopped  = $block->prev_block ? $block->prev_block->upgrade_stopped  // 0 : 0;
    my $was_standard;
    my $was_slashing;
    my $was_burn;
    my $was_downgrade;
    my $was_upgrade_stopped;
    for (my $num = 0; $num < @{$block->transactions}; $num++) {
        my $transaction = $block->transactions->[$num];
        if ($transaction->is_stake && $num > 0) { # Check this before valid_for_block() which calls check_input_script()
            return "Stake transaction " . $transaction->hash_str . " must be the first transaction in the block";
        }
        if ($transaction->valid_for_block($block) != 0) {
            return "Transaction " . $transaction->hash_str . " can't be included in block " . $block->height;
        }
        if (UPGRADE_POW && $transaction->coins_created) {
            if ($upgraded >= UPGRADE_MAX_VALUE) {
                return "Coinbase transaction " . $transaction->hash_str . " rejected: upgrade threshold reached";
            }
            if ($upgrade_stopped) {
                return "Coinbase transaction " . $transaction->hash_str . " rejected: upgrade stopped";
            }
            if ($transaction->upgrade_level != level_by_total($upgraded += $transaction->up->value_btc)) {
                return "Incorrect upgrade level for transaction " . $transaction->hash_str;
            }
        }
        # NB: we do not check that the $txin is unspent in this branch;
        # we will check this on include this block into the best branch
        if ($transaction->is_coinbase) {
            $fee += $transaction->fee;
            if ($was_standard && !$config->{regtest}) {
                return "Coinbase transaction " . $transaction->hash_str . " must not be after standard transaction $was_standard";
            }
            if ($was_burn && !$config->{regtest}) {
                return "Coinbase transaction " . $transaction->hash_str . " must not be after burn transaction $was_burn";
            }
            if ($was_downgrade && !$config->{regtest}) {
                return "Coinbase transaction " . $transaction->hash_str . " must not be after downgrade transaction $was_downgrade";
            }
            if ($was_slashing && !$config->{regtest}) {
                return "Coinbase transaction " . $transaction->hash_str . " must not be after slashing transaction $was_slashing";
            }
        }
        elsif ($transaction->is_upgrade_stop) {
            if (!UPGRADE_POW) {
                return "Upgrade stop transaction " . $transaction->hash_str . " rejected: no upgrade";
            }
            if ($upgrade_stopped) {
                return "Duplicate upgrade stop transaction " . $transaction->hash_str;
            }
            if ($was_burn && !$config->{regtest}) {
                return "Upgrade stop transaction " . $transaction->hash_str . " must not be after burn transaction $was_burn";
            }
            if ($was_downgrade && !$config->{regtest}) {
                return "Upgrade stop transaction " . $transaction->hash_str . " must not be after downgrade transaction $was_downgrade";
            }
            if ($was_slashing && !$config->{regtest}) {
                return "Upgrade stop transaction " . $transaction->hash_str . " must not be after slashing transaction $was_slashing";
            }
            if ($was_standard && !$config->{regtest}) {
                return "Upgrade stop transaction " . $transaction->hash_str . " must not be after standard transaction $was_standard";
            }
            $upgrade_stopped = 1;
            $was_upgrade_stopped = $transaction->hash_str;
        }
        elsif ($transaction->is_burn) {
            if ($was_standard && !$config->{regtest}) {
                return "Burn transaction " . $transaction->hash_str . " must not be after standard transaction $was_standard";
            }
            if ($was_slashing && !$config->{regtest}) {
                return "Burn transaction " . $transaction->hash_str . " must not be after slashing transaction $was_slashing";
            }
            # Burn finalizes a downgrade: the freeze value is destroyed and the
            # corresponding BTC is released from the peg. upgraded uses the full
            # (fee-free) downgrade_value; the service fee only reduces what the user
            # actually receives, checked separately against the SPV output value.
            my $value = sum0 map { $_->{txo}->value } @{$transaction->in};
            my $btc_value = downgrade_value($value, $upgraded);
            $upgraded   -= $btc_value;
            $downgraded += $btc_value;
            $was_burn = $transaction->hash_str;
        }
        elsif ($transaction->is_downgrade) {
            # The downgrade only pins the branch (heavy weight) and reserves the
            # conversion; the peg total changes when the matching burn is included
            # (or is left unchanged if the user later reclaims).
            if ($was_standard && !$config->{regtest}) {
                return "Downgrade transaction " . $transaction->hash_str . " must not be after standard transaction $was_standard";
            }
            if ($was_slashing && !$config->{regtest}) {
                return "Downgrade transaction " . $transaction->hash_str . " must not be after slashing transaction $was_slashing";
            }
            # New downgrades stop together with upgrades; burns for downgrades committed
            # before the stop remain valid (the BTC side is already paid)
            if ($upgrade_stopped) {
                return "Downgrade transaction " . $transaction->hash_str . " rejected: upgrade stopped";
            }
            if ($upgraded >= UPGRADE_MAX_VALUE) {
                return "Downgrade transaction " . $transaction->hash_str . " rejected: upgrade threshold reached";
            }
            $downgrade_pinned += sum0(map { $_->value } @{$transaction->out});
            $was_downgrade = $transaction->hash_str;
        }
        elsif ($transaction->is_slashing) {
            $fee += $transaction->fee;
            if ($was_standard && !$config->{regtest}) {
                return "Slashing transaction " . $transaction->hash_str . " must not be after standard transaction $was_standard";
            }
            $was_slashing = $transaction->hash_str;
        }
        elsif ($transaction->is_standard || $transaction->is_tokens) {
            $fee += $transaction->fee;
            my $tx_fee_per_kb = int($transaction->fee * 1024 / $transaction->size);
            if ($tx_fee_per_kb < $min_fee || $transaction->fee == 0) {
                # Not below the last checkpoint: the rule of min_fee may have changed since those blocks
                if (++$low_fee_tx > $low_fee_max && !skip_scripts()) {
                    return $low_fee_max ? "Too many low-fee transactions" :
                        "Low-fee transaction " . $transaction->hash_str . " in a block above the norm";
                }
            }
            $was_standard = $transaction->hash_str;
        }
        elsif ($transaction->is_stake) {
            # Equivocated stake: we hold a slashing tx proving this UTXO signed another
            # block in this timeslot. Such a block is invalid no matter how heavy its
            # branch is, so we never select it (and drop it if already best). Unless the
            # slashing tx can not be included in a block instead of this one: its stake is
            # too light to win a block (see QBitcoin::Block::slashing_weight_ok).
            my @slashing = skip_scripts() ? () : QBitcoin::Slashing->is_banned_stake($transaction, timeslot($block->time));
            foreach my $slashing (@slashing) {
                # A slashing tx which is not in the memory was confirmed and stored: the ban
                # of a dropped one is removed with it (QBitcoin::Slashing::unban_tx)
                my $slashing_tx = QBitcoin::Transaction->get($slashing);
                if (!$slashing_tx || $block->slashable($slashing_tx)) {
                    return "Stake transaction " . $transaction->hash_str . " is equivocated (slashed); block invalid";
                }
            }
            $stake_reward = -$transaction->fee; # fee is negative for stake transactions
        }
        else {
            return "Transaction " . $transaction->hash_str . " is not a coinbase, downgrade, burn, stake or standard transaction";
        }
        # The coins of the genesis block come from nowhere, any other stake must spend some
        if (!@{$transaction->in} && !$transaction->coins_created && !$transaction->is_upgrade_stop && ($num > 0 || $block->prev_block)) {
            return "Transaction " . $transaction->hash_str . " has no inputs";
        }
    }
    # After UPGRADE_FINISHED we can have no btc blocks, so the coinbase-dependent part of the
    # reward (the reward fund) can't be verified; trust the stake reward in this case (until checkpoint)
    my $block_reward = skip_scripts() ? $stake_reward : (ref $block)->block_reward($block->prev_block, $fee, $block->time);
    $stake_reward == $block_reward
        or return "Incorrect stake reward for block " . $block->height . ": $stake_reward, expected $block_reward";
    $block->upgraded   = $upgraded;
    $block->downgraded = $downgraded;
    $block->downgrade_pinned = $downgrade_pinned;
    $block->upgrade_stopped  = $upgrade_stopped;
    my $static_reward = $block_reward ? (ref $block)->static_reward($block->prev_block, $block->time) : 0;
    $block->reward_fund = $block->prev_block ? $block->prev_block->reward_fund + $fee + $static_reward - $block_reward : 0;
    $block->size = $block_size;
    $block->min_fee = $min_fee;
    $block->norm = block_norm($block->prev_block, $fee_size);
    return "";
}

# Check a branch which is not the best one yet by its own contents, before the best branch is
# unwound for it: the branch is chosen by the weight its blocks declare, and nothing signs it.
# Nothing is changed here. $block is the first block of the branch above the fork, the next
# ones are linked by next_block.
# A transaction is confirmed in the branch by the best branch up to the fork or by a block of
# the branch itself, and so an output is spent there. The conditions are those validate_chain()
# fails on after the unwind, for all the weight is made of: each transaction is counted, a stake
# and a slashing transaction are weighed by their inputs. The rest (an input of a transaction
# without weight is not confirmed in the branch, the order of upgrades, a slashing of a light
# stake) is left to validate_chain(): a branch gets there with the weight it really has.
# Returns the first incorrect block of the branch.
sub validate_branch {
    my $block = shift;

    my %branch = ( fork_height => $block->height - 1, blocks => {} );
    my %included; # transactions of the branch
    my %spent;    # outputs spent in the branch
    for (; $block; $block = $block->next_block) {
        # the transactions of the block are confirmed for its weight, as in validate_chain()
        $branch{blocks}->{$block->hash} = $block;
        foreach my $tx (@{$block->transactions}) {
            if ($included{$tx->hash}++ || (defined($tx->block_height) && $tx->block_height <= $branch{fork_height})) {
                Warningf("Transaction %s of block %s height %u is already included in its branch",
                    $tx->hash_str, $block->hash_str, $block->height);
                return $block;
            }
            next if skip_scripts();
            foreach my $txo (map { $_->{txo} } @{$tx->in}) {
                my $spent = $spent{$txo->key};
                if (!$spent && $txo->tx_out && $txo->tx_out ne $tx->hash) {
                    # Spent in the best branch; up to the fork it is the branch of the block too
                    my $height;
                    if (my $tx_out = QBitcoin::Transaction->get($txo->tx_out)) {
                        $height = $tx_out->block_height;
                    }
                    elsif (my ($tx_hashref) = QBitcoin::Transaction->fetch(hash => $txo->tx_out)) {
                        $height = $tx_hashref->{block_height};
                    }
                    $spent = $txo->tx_out if defined($height) && $height <= $branch{fork_height};
                }
                if ($spent) {
                    Warningf("Double spend for transaction output %s:%u: first in transaction %s, second in %s, block %s from %s",
                        $txo->tx_in_str, $txo->num, $block->hash_str($spent), $tx->hash_str, $block->hash_str,
                        $block->received_from ? $block->received_from->peer->id : "me");
                    return $block;
                }
                $spent{$txo->key} = $tx->hash;
            }
        }
        next if skip_scripts();
        my $self_weight = $block->self_weight(\%branch)
            // return $block; # an input of the stake or of a slashing is not confirmed in the branch
        my $prev_weight = $block->prev_block ? $block->prev_block->weight : 0;
        if ($self_weight + $prev_weight != $block->weight) {
            Warningf("Incorrect weight for block %s: %Lu != %Lu", $block->hash_str, $block->weight, $self_weight + $prev_weight);
            return $block;
        }
    }
    return undef;
}

sub validate_chain {
    my $block = shift;

    my $fail_tx;
    for (my $num = 0; $num < @{$block->transactions}; $num++) {
        my $tx = $block->transactions->[$num];
        if (defined($tx->block_height) && $tx->block_height != $block->height) {
            Warningf("Transaction %s included in blocks %u and %u", $tx->hash_str, $tx->block_height, $block->height);
            $fail_tx = $tx->hash;
            last;
        }
        if (my $coinbase = $tx->up) {
            if ($coinbase->tx_out && $coinbase->tx_out ne $tx->hash) {
                Warningf("Coinbase transaction %s has already been spent in %s", $tx->hash_str, $coinbase->tx_out_str);
                $fail_tx = $tx->hash;
                last;
            }
            # Strict coinbase ordering: previous coinbase in BTC order must be already included
            # in this branch. The upgrade stop record shares the table and is ordered before
            # every coinbase of its (and any later) btc transaction, so the stop requires all
            # earlier coinbases confirmed, and anything (a coinbase or a second stop) whose
            # predecessor is the stop is simply invalid: nothing follows the stop.
            if (!skip_scripts() && (my $prev = $coinbase->prev())) {
                if ($prev->{upgrade_stop}) {
                    Warningf("Coinbase %u:%u:%u follows the upgrade stop %u:%u; no upgrades after the stop",
                        $coinbase->btc_block_height, $coinbase->btc_tx_num, $coinbase->btc_out_num,
                        $prev->{btc_block_height}, $prev->{btc_tx_num});
                    $fail_tx = $tx->hash;
                    last;
                }
                if (!$prev->{confirmed}) {
                    Warningf("Coinbase %u:%u:%u has predecessor %u:%u:%u but it's not included in this branch",
                        $coinbase->btc_block_height, $coinbase->btc_tx_num, $coinbase->btc_out_num,
                        $prev->{btc_block_height}, $prev->{btc_tx_num}, $prev->{btc_out_num});
                    $fail_tx = $tx->hash;
                    last;
                }
            }
        }
        if (!skip_scripts()) {
            foreach my $in (@{$tx->in}) {
                my $txo = $in->{txo};
                # It's possible that $txo->tx_out already set for rebuild blockchain loaded from local database
                if ($txo->tx_out && $txo->tx_out ne $tx->hash) {
                    # double-spend; drop this branch, return to old best branch and decrease reputation for peer $block->received_from
                    Warningf("Double spend for transaction output %s:%u: first in transaction %s, second in %s, block from %s",
                        $txo->tx_in_str, $txo->num, $txo->tx_out_str, $tx->hash_str,
                        $block->received_from ? $block->received_from->peer->id : "me");
                    $fail_tx = $tx->hash;
                    last;
                }
                elsif (my $tx_in = QBitcoin::Transaction->get($txo->tx_in)) {
                    # Transaction with this output must be already confirmed (in the same best branch)
                    # Stored (not cached) transactions are always confirmed, not needed to load them
                    if (!defined($tx_in->block_height)) {
                        Warningf("Unconfirmed input %s:%u for transaction %s, block from %s",
                            $txo->tx_in_str, $txo->num, $tx->hash_str,
                            $block->received_from ? $block->received_from->peer->id : "me");
                        $fail_tx = $tx->hash;
                        last;
                    }
                }
            }
        }
        last if $fail_tx;
        $tx->confirm($block, $num) if $tx->is_cached;
    }

    if (!$fail_tx && !skip_scripts()) {
        my $self_weight = $block->self_weight;
        if (!defined($self_weight)) {
            $fail_tx = "block"; # does not match any transaction hash
        }
        elsif ($self_weight + ( $block->prev_block ? $block->prev_block->weight : 0 ) != $block->weight) {
            Warningf("Incorrect weight for block %s: %Lu != %Lu", $block->hash_str,
                $block->weight, $self_weight + ( $block->prev_block ? $block->prev_block->weight : 0 ));
            $fail_tx = "block";
        }
        elsif ($block->prev_block) {
            # The weights are known here only: a stake and the outputs of a slashing
            # transaction are weighed by the blocks they are confirmed in
            foreach my $tx (grep { $_->is_slashing } @{$block->transactions}) {
                next if $block->prev_block->slashing_weight_ok($tx, $block->time);
                Warningf("Slashing transaction %s in block %s punishes a stake too light to win a block",
                    $tx->hash_str, $block->hash_str);
                $fail_tx = "block";
                last;
            }
        }
    }
    if ($fail_tx) {
        # It's not possible to include a tx twice in the same block, it's checked on block validation
        foreach my $tx (@{$block->transactions}) { # TODO: Do we need reverse order for unconfirm here?
            last if $fail_tx eq $tx->hash;
            $tx->unconfirm($block) if $tx->is_cached;
        }
    }
    return $fail_tx;
}

1;
