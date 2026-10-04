package QBitcoin::Block;
use warnings;
use strict;
use feature 'state';

use QBitcoin::Const;
use QBitcoin::BlockchainParams;
use QBitcoin::ORM qw(dbh :types);
use QBitcoin::Accessors qw(mk_accessors new);
use QBitcoin::Config;
use QBitcoin::ProtocolState qw(skip_scripts);
use QBitcoin::Transaction;
use QBitcoin::Coinbase;
use QBitcoin::CheckPoints qw(max_checkpoint_height);
use QBitcoin::ValueUpgraded qw(level_by_total upgrade_value);
use QBitcoin::Crypto qw(hash256);
use Bitcoin::Block;

use Role::Tiny::With;
with 'QBitcoin::Block::Receive';
with 'QBitcoin::Block::Validate';
with 'QBitcoin::Block::Serialize';
with 'QBitcoin::Block::Stored';
with 'QBitcoin::Block::MerkleTree';
with 'QBitcoin::Block::Pending';

use constant PRIMARY_KEY => 'height';

use constant FIELDS => {
    height      => NUMERIC,
    time        => NUMERIC,
    hash        => BINARY,
    size        => NUMERIC,
    weight      => NUMERIC,
    upgraded    => NUMERIC,
    downgraded  => NUMERIC,
    downgrade_pinned => NUMERIC, # cumulative qbtc value pinned by downgrade txs (for reorg-penalty weight accounting)
    reward_fund => NUMERIC,
    min_fee     => NUMERIC,
    prev_hash   => BINARY,
    merkle_root => BINARY,
};

use constant ATTR => qw(
    next_block
    received_from
    rcvd
    attached_stake
);

mk_accessors(keys %{&FIELDS});
mk_accessors(ATTR);

sub branch_height {
    my $self = shift;
    while ($self->next_block) {
        $self = $self->next_block;
    }
    return $self->height;
}

# 1 if the branch contains a confirmed TX_TYPE_UPGRADE_STOP transaction at this height
# or below; it permanently stops the btc->qbt conversion (and new downgrades) in the
# branch. Derived attribute, not stored in the database: block validation propagates it
# from the previous block, and for blocks loaded from the database it is derived from
# the height of the stored marker transaction (the database keeps only the best branch).
sub upgrade_stopped :lvalue {
    my $self = $_[0];
    if (@_ == 1 && !defined $self->{upgrade_stopped}) {
        my $stop_height = QBitcoin::Coinbase->stop_confirmed_height;
        $self->{upgrade_stopped} = defined($stop_height) && $self->height >= $stop_height ? 1 : 0;
    }
    @_ == 2 ? $self->{upgrade_stopped} = $_[1] : $self->{upgrade_stopped};
}

# Feerate (satoshi per kb) of the cheapest fee-paying standard or tokens transaction
# in the block, undef if there are no such transactions.
# It is the market anchor for the next block min_fee (see QBitcoin::MinFee).
# Derived attribute, not stored in the database: computed from the in-memory
# transactions (block validation caches it), or fetched by a single query
# for blocks loaded from the database (deep reorg beyond incore levels).
sub min_tx_fee {
    my $self = shift;
    unless (exists $self->{min_tx_fee}) {
        my $min_tx_fee;
        if ($self->{transactions}) {
            foreach my $transaction (@{$self->{transactions}}) {
                next unless ($transaction->is_standard || $transaction->is_tokens) && $transaction->fee > 0;
                my $fee_per_kb = int($transaction->fee * 1024 / $transaction->size);
                $min_tx_fee = $fee_per_kb if !defined($min_tx_fee) || $fee_per_kb < $min_tx_fee;
            }
        }
        elsif ($self->{tx_by_hash}) {
            die "Get min_tx_fee from not-loaded block\n";
        }
        else {
            # MIN() and FLOOR() commute (floor is monotone), so the aggregate can floor
            # on the sql side. (fee*1024 - fee*1024 % size) is divisible by size, which
            # makes the division exact in both mysql and sqlite: plain fee*1024/size
            # would be ROUNDED decimal division in mysql (may cross an integer boundary
            # upwards) but truncated integer division in sqlite, and FLOOR() may be
            # missing in sqlite builds
            ($min_tx_fee) = dbh->selectrow_array(
                "SELECT MIN((fee*1024 - fee*1024 % size) / size) FROM `" . QBitcoin::Transaction->TABLE . "`" .
                " WHERE block_height = ? AND fee > 0 AND tx_type IN (" . join(",", TX_TYPE_STANDARD, @{&TOKENS_TX_TYPES}) . ")",
                undef, $self->height);
            # mysql returns the decimal division result as a string like "11.0000"
            $min_tx_fee = int($min_tx_fee) if defined $min_tx_fee;
        }
        $self->{min_tx_fee} = $min_tx_fee;
    }
    return $self->{min_tx_fee};
}

# $branch is the known part of the branch of the block if the branch is not the best one yet
# (see QBitcoin::Block::Validate::validate_branch): the stake and slashing inputs are weighed by
# the blocks which confirm them in this branch. Without it they are weighed by the best branch.
sub self_weight {
    my $self = shift;
    my ($branch) = @_;
    if (!defined $self->{self_weight}) {
        # The weight of a block below the last checkpoint (skip_scripts) or loaded from the
        # database is taken from its header: the chain there is settled or was verified when
        # stored, the rules may have changed since (hardfork), and the transactions with their
        # inputs may be no longer cached. A received block above the checkpoint and a block we
        # generate (no header weight yet) get the weight from the contents.
        my $header_weight = skip_scripts() || (!$self->received_from && defined($self->weight));
        if ($header_weight) {
            my $prev = $self->prev_block_load;
            $self->{self_weight} = $self->weight - ($prev ? $prev->weight : 0);
        }
        elsif (@{$self->transactions}) {
            if (defined(my $stake_weight = $self->transactions->[0]->stake_weight($self, $branch))) {
                my $weight = $stake_weight + @{$self->transactions};
                my $ok = 1;
                # coinbase increases block weight
                my $coinbase_btc = 0;
                foreach my $transaction (@{$self->transactions}) {
                    if ($transaction->is_coinbase) {
                        $weight += $transaction->coinbase_weight($self->time);
                        $coinbase_btc += $transaction->up->value_btc if $transaction->up;
                    }
                    elsif ($transaction->is_upgrade_stop) {
                        # weighs as an upgrade of the whole remaining quota; the quota is
                        # counted before the marker: prev block plus coinbases of this block
                        # (burns of the same block are ignored by definition)
                        my $upgraded = ($self->prev_block ? $self->prev_block->upgraded // 0 : 0) + $coinbase_btc;
                        $weight += $transaction->upgrade_stop_weight($self->time, $upgraded);
                    }
                    elsif ($transaction->is_slashing) {
                        # The slashed stake inputs count toward block weight exactly like
                        # stake inputs, so a slashing tx can outweigh the stake it punishes.
                        my $w = $transaction->slashing_weight($self->time, $self, $branch);
                        if (!defined $w) {
                            $ok = 0;
                            last;
                        }
                        $weight += $w;
                    }
                    elsif ($transaction->is_burn) {
                        $weight += $transaction->burn_weight($self->time);
                    }
                    elsif ($transaction->is_downgrade) {
                        $weight += $transaction->downgrade_weight($self->time);
                    }
                    else {
                        last if $transaction->fee >= 0;
                        next;
                    }
                }
                # $ok false => a slashing input is not yet confirmed; leave self_weight
                # undef and recalculate next time (same as an unknown stake input).
                $self->{self_weight} = $weight if $ok;
            }
            # otherwise we have unknown input in stake transaction; return undef and calculate next time
        }
        else {
            $self->{self_weight} = 0;
        }
        # The forced block bonus is already a part of the header weight
        if (!$header_weight && defined($self->{self_weight}) && (timeslot($self->time) - GENESIS_TIME) / BLOCK_INTERVAL % FORCE_BLOCKS == 0) {
            $self->{self_weight} += 1;
        }
    }
    return $self->{self_weight};
}

# The weight of the lightest of the last SLASHING_BARRIER_STAKES stakes in the branch ending
# with this block; blocks without a stake transaction are skipped. The block must be in the
# best branch or being added to it: a stake is weighed by the blocks its inputs are
# confirmed in. Undef if a stake can not be weighed.
sub min_stake_weight {
    my $self = shift;
    my $min;
    my $stakes = 0;
    for (my $block = $self; $block; $block = $block->prev_block_load) {
        my $stake = $block->transactions->[0];
        $stake && $stake->is_stake
            or next;
        my $weight = $block->{stake_weight} //= $stake->stake_weight($block)
            // return undef;
        $min = $weight if !defined($min) || $weight < $min;
        last if ++$stakes >= SLASHING_BARRIER_STAKES; # do not load one more block
    }
    return $min // 0;
}

# May the slashing transaction be included in a block of the given time built on this one?
# Only if the stake it punishes could win a block, i.e. the outputs it spends are less than
# SLASHING_BARRIER_MARGIN times lighter than the lightest recent stake. Undef if the
# weights are not known.
sub slashing_weight_ok {
    my $self = shift;
    my ($tx, $time) = @_;
    my $weight = $tx->slashing_weight($time)
        // return undef;
    my $min = $self->min_stake_weight
        // return undef;
    return $weight * SLASHING_BARRIER_MARGIN >= $min;
}

# May the slashing transaction be included in a block built instead of this one? The block
# of an equivocated stake is rejected, or dropped from the best branch, only if it may:
# otherwise there would be nothing to replace the block with. Stakes are weighed in the
# best branch, so a block on top of another branch is not rejected.
sub slashable {
    my $self = shift;
    my ($tx) = @_;
    my $prev = $self->prev_block_load
        or return 1;
    my $best = (ref $self)->best_block($prev->height);
    $best && $best->hash eq $prev->hash
        or return 0;
    return $prev->slashing_weight_ok($tx, $self->time);
}

sub add_tx {
    my $self = shift;
    my ($tx) = @_;
    $self->{tx_by_hash} //= {};
    $self->{tx_by_hash}->{$tx->hash} = $tx;
    $tx->add_to_block($self);
    delete $self->{pending_tx}->{$tx->hash} if $self->pending_tx;
}

sub pending_tx {
    my $self = shift;
    my ($tx_hash) = @_;
    if ($tx_hash) {
        $self->{pending_tx} //= {};
        $self->{pending_tx}->{$tx_hash} = 1;
        return 1;
    }
    else {
        my $pending = $self->{pending_tx};
        $pending && %$pending
            or return ();
        # The list is in the order of the block, where a transaction goes after those which
        # create its inputs: the transactions are requested and come in this order, so none
        # of them waits for its input from the same block. The number of them in scalar context
        return wantarray ? grep { $pending->{$_} } @{$self->tx_hashes} : scalar(keys %$pending);
    }
}

sub compact_tx {
    my $self = shift;
    if ($self->{transactions}) {
        die "Call compact_tx with already defined transactions for block " . $self->hash_str . " height " . $self->height . "\n";
    }
    $self->{transactions} = [ map { $self->{tx_by_hash}->{$_} } @{$self->{tx_hashes}} ];
    delete $self->{tx_by_hash};
}

sub free_tx {
    my $self = shift;
    # works for pending block too
    if ($self->{transactions}) {
        foreach my $tx (@{$self->{transactions}}) {
            $tx->del_from_block($self);
        }
    }
    elsif ($self->{tx_by_hash}) {
        foreach my $tx (values %{$self->{tx_by_hash}}) {
            $tx->del_from_block($self);
        }
    }
}

# The stake transaction of the block, undef if the block has none: it is the first transaction.
# For a block which is not in memory only this transaction is loaded
sub stake_tx {
    my $self = shift;
    my $tx;
    if ($self->{transactions}) {
        $tx = $self->{transactions}->[0];
    }
    elsif (defined(my $tx_hash = $self->tx_hashes->[0])) {
        $tx = QBitcoin::Transaction->get_by_hash($tx_hash);
    }
    return $tx && $tx->is_stake ? $tx : undef;
}

# Data signed by the block's stake transaction. To keep slashing evidence small we
# commit to the transaction list via a single hash256 (not the full list) and we sign
# the timeslot explicitly: equivocation == the same stake UTXO signing two different
# blocks (different prev_hash/digest) in the same timeslot. The first tx (the stake
# itself) is excluded because its hash depends on this very signature.
sub sign_data {
    my $self = shift;
    my $data = ($self->prev_hash // ZERO_HASH) . pack("N", timeslot($self->time));
    my $num = 0;
    my $tx_hashes = "";
    foreach (@{$self->tx_hashes}) {
        $tx_hashes .= $_ if $num++;
    }
    return $data . hash256($tx_hashes);
}

sub hash_str {
    my $arg  = pop;
    my $hash = ref($arg) ? $arg->hash : $arg;
    return unpack("H*", substr($hash, 0, 4));
}

sub reward {
    my $class = shift;
    my ($prev_block, $fee, $time) = @_;
    if ($prev_block) {
        my $reward = 0;
        if (my $reward_fund = $prev_block->reward_fund + $fee) {
            $reward = int($reward_fund / REWARD_DIVIDER) || 1;
        }
        $reward += $class->static_reward($prev_block, $time);
        return $reward;
    }
    else {
        return $config->{regtest} ? $config->{genesis_reward} // 0 : GENESIS_REWARD;
    }
}

# The reward of a block by the fee of its transactions, the stake aside: one rule for the
# generator and for the validator. No fee, no reward, unless the slot is a forced one.
sub block_reward {
    my $class = shift;
    my ($prev_block, $fee, $time) = @_;
    return 0 if !$fee && (timeslot($time) - GENESIS_TIME) / BLOCK_INTERVAL % FORCE_BLOCKS;
    return $class->reward($prev_block, $fee, $time);
}

# Is the static block reward accrued for a block in $timeslot built on $prev_block?
# True once the btc->qbt conversion is stopped in the branch: by the converted value,
# by the UPGRADE_STOP marker (both per branch) or by the btc chain height (global).
sub static_reward_started {
    my $class = shift;
    my ($prev_block, $timeslot) = @_;
    return 1 if !UPGRADE_POW;
    return 1 if Bitcoin::Block->upgrade_stopped($timeslot);
    return ($prev_block->upgraded // 0) >= UPGRADE_MAX_VALUE || $prev_block->upgrade_stopped ? 1 : 0;
}

# Timeslot of the first block with the static reward in the best branch: the base of
# the reward halving epochs. It is a single value for the branch, not a block attribute:
# the halving matters only REWARD_HALVING blocks after the stop, when no reorg can cross
# the stop point anymore, so a few slots of difference between competing branches around
# the stop are harmless (both are in epoch 0). Set when the first such block is confirmed
# (reset when it is unconfirmed), or derived from the stored best branch on demand after
# a restart. After the upgrade is finished the value is hardcoded as UPGRADE_FINISHED, as
# a node started without btc blocks cannot derive the btc-height stop from the database.
my $STATIC_START;        # timeslot
my $STATIC_START_HEIGHT; # height of the block which defined it (undef for UPGRADE_FINISHED)

sub static_start {
    my $class = shift;
    return $STATIC_START if defined $STATIC_START;
    if (UPGRADE_FINISHED) {
        return $STATIC_START = UPGRADE_FINISHED;
    }
    # Derive from the stored best branch (the database keeps only the best branch).
    # The stored tip is queried, not taken from max_db_height: that counter is not
    # maintained in the standalone revalidation of the stored blocks.
    my ($tip) = $class->find(-sortby => 'height DESC', -limit => 1)
        or return undef;
    return undef if $tip->height < 1;
    my $height = $class->first_static_height($tip)
        // return undef;
    my ($block) = $height == $tip->height ? $tip : $class->find(height => $height)
        or return undef;
    $STATIC_START_HEIGHT = $height;
    return $STATIC_START = timeslot($block->time);
}

# Called when a block (its stake transaction) is confirmed in the best branch
sub set_static_start {
    my $class = shift;
    my ($block) = @_;
    return if defined $STATIC_START || UPGRADE_FINISHED;
    my $prev_block = $block->prev_block
        or return;
    my $timeslot = timeslot($block->time);
    return unless $class->static_reward_started($prev_block, $timeslot);
    $STATIC_START_HEIGHT = $block->height;
    $STATIC_START = $timeslot;
    Infof("Static block reward started at block %u, timeslot %u", $block->height, $timeslot);
}

# Called when a block is unconfirmed (removed from the best branch)
sub unset_static_start {
    my $class = shift;
    my ($block) = @_;
    return unless defined $STATIC_START_HEIGHT && $block->height == $STATIC_START_HEIGHT;
    $STATIC_START = undef;
    $STATIC_START_HEIGHT = undef;
}

# The lowest height at which the static reward becomes non-zero in the stored best
# branch, or undef if the upgrade is not finished even at the $tip. Binary search relies
# on the condition being monotonic by height.
sub first_static_height {
    my $class = shift;
    my ($tip) = @_;
    return undef unless _static_started_stored($tip);
    my $lo = 1;
    my $hi = $tip->height;
    while ($lo < $hi) {
        my $mid = int(($lo + $hi) / 2);
        my ($block) = $class->find(height => $mid);
        if ($block && _static_started_stored($block)) {
            $hi = $mid;
        }
        else {
            $lo = $mid + 1;
        }
    }
    return $lo;
}

# static_reward_started() for a stored block, with its previous block loaded from the database
sub _static_started_stored {
    my ($block) = @_;
    return 1 if !UPGRADE_POW;
    my $timeslot = timeslot($block->time);
    return 1 if Bitcoin::Block->upgrade_stopped($timeslot);
    return 0 if $block->height < 1;
    my ($prev) = QBitcoin::Block->find(height => $block->height - 1)
        or return 0;
    return QBitcoin::Block->static_reward_started($prev, $timeslot);
}

sub static_reward {
    my $class = shift;
    my ($prev_block, $time) = @_;
    my $static_reward = 0;
    if ($prev_block) {
        my $timeslot = timeslot($time);
        if ($class->static_reward_started($prev_block, $timeslot)) {
            # Halving epochs are counted from the first block with the static reward;
            # if it is not confirmed yet, this is that block (epoch 0)
            my $start = $class->static_start // $timeslot;
            $static_reward = int(STATIC_REWARD / 2**int(($timeslot - $start) / BLOCK_INTERVAL / REWARD_HALVING));
            $static_reward *= ($timeslot - timeslot($prev_block->time)) / BLOCK_INTERVAL;
        }
    }
    return $static_reward;
}

# Multiplier of the branch weight needed to revert a branch of this length (in timeslots)
sub reorg_coef {
    my ($reorg_blocks) = @_;

    # It's not consensus rule, so we're able to use floating point arithmetic here
    # It should be overweight twice for revert last 16 blocks, 4 times for 32 blocks, 8 times for 64 blocks, 16 times for 128 blocks, 32 times for 256 blocks
    # But then decrease for prevent split-brain: 32 times for 900; 16 times for 3600; 8 times for 14400 blocks (~1 day), 4 times for 57600 blocks, 2 times for 230400 blocks, and no penalty for 921600 blocks (~3 months)
    return $reorg_blocks < 248    ? $reorg_blocks / 8 + 1
         : $reorg_blocks < 900    ? 32
         : $reorg_blocks < 921600 ? 960 / sqrt($reorg_blocks)
         : 1;
}

# Penalty for revert of the blocks after $branch_start up to $self.
# $best_block is the last block of our branch if it is above $self, i.e. if there are our own blocks
# after $self. They are not protected, but the time of the split is counted up to $best_block:
# the longer the split lasts, the less the penalty is. They never increase the penalty.
sub reorg_penalty {
    my $self = shift;
    my ($branch_start, $best_block) = @_;

    if (!$branch_start) {
        Warningf("No reorg penalty for change genesis block");
        return 0;
    }
    return 0 if $self->height - $branch_start->height < INCORE_LEVELS;
    my $reorg_blocks = (timeslot($self->time) - timeslot($branch_start->time)) / BLOCK_INTERVAL - FORCE_BLOCKS;
    return 0 if $reorg_blocks <= 0;
    my $upgraded_btc   = $self->upgraded   - $branch_start->upgraded;
    my $downgraded_btc = ($self->downgraded // 0) - ($branch_start->downgraded // 0);
    my $coinbase_btc   = $upgraded_btc + $downgraded_btc; # gross BTC from coinbases
    if ($self->upgrade_stopped && !$branch_start->upgrade_stopped) {
        # The upgrade stop marker in the segment weighs as an upgrade of the whole
        # remaining quota; account it so the estimate matches the actual branch weight
        # (remaining quota at the marker approximated by the segment end state)
        $coinbase_btc += UPGRADE_MAX_VALUE - $self->upgraded if UPGRADE_MAX_VALUE > $self->upgraded;
    }
    my $level_end   = level_by_total($self->upgraded);
    my $level_start = level_by_total($branch_start->upgraded);
    my $coinbase_qbtc = sqrt(upgrade_value($coinbase_btc, $level_end) * upgrade_value($coinbase_btc, $level_start)); # not fully accurate, but good enough for penalty calculation
    my $burn_qbtc     = sqrt(upgrade_value($downgraded_btc, $level_end) * upgrade_value($downgraded_btc, $level_start));
    # Downgrade txs carry the same age-independent weight as burns; exclude it from
    # stake_weight so the reorg penalty does not eat the anti-reorg pinning weight.
    my $downgrade_qbtc = ($self->downgrade_pinned // 0) - ($branch_start->downgrade_pinned // 0);
    my $coinbase_weight = ($coinbase_qbtc * COINBASE_WEIGHT_TIME + ($burn_qbtc + $downgrade_qbtc) * QBT_BURN_VIRT_AGE) / BLOCK_INTERVAL;
    my $stake_weight = $self->weight - $branch_start->weight - $coinbase_weight;
    return 0 if $stake_weight <= 0;
    my $coef = reorg_coef($reorg_blocks);
    if ($best_block) {
        my $split_blocks = (timeslot($best_block->time) - timeslot($branch_start->time)) / BLOCK_INTERVAL - FORCE_BLOCKS;
        if ($split_blocks > $reorg_blocks) {
            my $split_coef = reorg_coef($split_blocks);
            $coef = $split_coef if $split_coef < $coef;
        }
    }
    Debugf("Reorg penalty for block %s height %u (%u reorg blocks, %u seconds): %.2f%%, %.0f",
        $self->hash_str, $self->height, $self->height - $branch_start->height,
        $self->time - $branch_start->time, ($coef - 1) * 100, ($coef - 1) * $stake_weight);
    return ($coef - 1) * $stake_weight;
}

sub delete_since_height {
    my ($class, $height) = @_;
    # The stored marker transaction may be deleted with its block
    QBitcoin::Coinbase->reset_stop_confirmed;
    my $tx_class = 'QBitcoin::Transaction';
    my @coinbase_tx_id;
    # Load and unconfirm transactions from stored blocks to restore UTXO state
    foreach my $tx_hashref ($tx_class->fetch( block_height => { '>=', $height }, -sortby => 'block_height DESC, block_pos DESC')) {
        push @coinbase_tx_id, $tx_hashref->{id} if $tx_hashref->{tx_type} == TX_TYPE_COINBASE;
        my $tx = $tx_class->get($tx_hashref->{hash});
        if ($tx) {
            # A stored block may be still in memory, and such a block is unwound there with its
            # transactions by the caller: only the records of these transactions are deleted here
            defined($tx->block_height) or next;
        }
        else {
            $tx_class->pre_load($tx_hashref);
            $tx = $tx_class->new($tx_hashref);
            if ($tx->validate_hash) {
                foreach my $in (@{$tx->in}) {
                    $in->{txo}->spent_del($tx);
                }
                next;
            }
            $tx->add_to_cache;
        }
        $tx->unconfirm();
    }
    # Blocks below the last checkpoint were validated only partially, and so were the coinbase
    # records of their transactions. Deleting a transaction leaves its record as an unpublished
    # upgrade (tx_out set to NULL) which our own coinbase transaction would be built from
    # (Coinbase::get_new): delete such records, a genuine upgrade is stored again with its
    # transaction received from peers.
    if (@coinbase_tx_id && $height <= max_checkpoint_height()) {
        QBitcoin::Coinbase->delete_by(tx_out => \@coinbase_tx_id);
    }
    # Delete blocks from DB in one query (cascades to transactions)
    $class->delete_by(height => { '>=' => $height });
}

1;
