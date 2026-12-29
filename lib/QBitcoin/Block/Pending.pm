package QBitcoin::Block::Pending;
use warnings;
use strict;

use Tie::IxHash;
use List::Util qw(first);
use QBitcoin::Const;
use QBitcoin::Log;
use Role::Tiny;

my %PENDING_BLOCK;
tie(%PENDING_BLOCK, 'Tie::IxHash'); # Ordered by age
# $tx_hash => { $block_hash => $delivered }: the pending blocks which wait for the transaction;
# $delivered is true when a stake transaction has been delivered for this block (see stake_delivered)
my %PENDING_TX_BLOCK;
my %PENDING_BLOCK_BLOCK;
# A pending block is not verified, it costs its sender nothing, so the limits of the pool are
# for each holder apart: a peer has room for its own blocks only, and neither takes the room
# of other peers nor has their blocks dropped. The holder of a block is the peer it was received
# from; the blocks left when their sender was swept (see drop_all_pending) have one common holder.
# $holder => [ number of the pending blocks, number of the transaction hashes in their lists ]
my %HOLDER;
use constant COMMON_HOLDER => "";

sub hold_pending {
    my $self = shift;
    my ($holder) = @_;

    $self->{pending_holder} = $holder;
    my $held = $HOLDER{$holder} //= [ 0, 0 ];
    $held->[0]++;
    $held->[1] += @{$self->tx_hashes};
    # The oldest blocks of the holder give place to the new one, with the blocks which wait for them
    while ($PENDING_BLOCK{$self->hash} && ($held->[0] > MAX_PENDING_BLOCKS || $held->[1] > MAX_PENDING_BLOCK_TX)) {
        my $oldest = first { $_->{pending_holder} eq $holder } values %PENDING_BLOCK;
        last if $oldest->hash eq $self->hash;
        $oldest->drop_pending();
    }
}

sub unhold_pending {
    my $self = shift;

    my $holder = delete $self->{pending_holder};
    my $held = $HOLDER{$holder};
    $held->[1] -= @{$self->tx_hashes};
    delete $HOLDER{$holder} unless --$held->[0];
}

# Remove the block from the pool
sub del_pending {
    my $class = shift;
    my ($hash) = @_;

    my $block = delete $PENDING_BLOCK{$hash}
        or return undef;
    $block->unhold_pending();
    return $block;
}

sub add_pending {
    my $self = shift;

    if (!$PENDING_BLOCK{$self->hash}) {
        $PENDING_BLOCK{$self->hash} = $self;
        $self->hold_pending($self->received_from ? $self->received_from->peer->id : COMMON_HOLDER);
    }
    $self->received_from->has_pending(1) if $self->received_from;
}

sub add_pending_block {
    my $self = shift;
    $PENDING_BLOCK_BLOCK{$self->prev_hash}->{$self->hash} = 1;
    $self->add_pending();
}

# Request the missing transactions of the block which waits for its ancestor.
# They are requested once: either with the block itself, when its ancestor is in the same
# batch (see cmd_blocks), or when the ancestor chain connects (see process_pending);
# the request is repeated only if the peer which was asked is gone
sub request_pending_tx {
    my $self = shift;
    my ($peer) = @_;
    $peer->request_tx($self->pending_tx);
    $self->{pending_tx_requested} = $peer;
}

sub pending_descendants {
    my $self = shift;

    if (my $pending = $PENDING_BLOCK_BLOCK{$self->hash}) {
        return map { $PENDING_BLOCK{$_} } keys %$pending;
    }
    else {
        return ();
    }
}

sub drop_pending {
    my $self = shift;
    # and drop all blocks pending by this one
    no warnings 'recursion'; # recursion may be deeper than perl default 100 levels

    foreach my $next_block ($self->pending_descendants()) {
        $next_block->drop_pending();
    }
    $self->forget_pending();
}

# Remove the block from the pending pool; the blocks which wait for it are left there
sub forget_pending {
    my $self = shift;

    if ($PENDING_BLOCK{$self->hash}) {
        Debugf("Drop pending block %s", $self->hash_str);
        if ($self->pending_tx) {
            foreach my $tx_hash ($self->pending_tx) {
                delete $PENDING_TX_BLOCK{$tx_hash}->{$self->hash};
                if (!%{$PENDING_TX_BLOCK{$tx_hash}}) {
                    delete $PENDING_TX_BLOCK{$tx_hash};
                }
            }
        }
        if ($self->prev_hash && $PENDING_BLOCK_BLOCK{$self->prev_hash}) {
            delete $PENDING_BLOCK_BLOCK{$self->prev_hash}->{$self->hash};
            if (!%{$PENDING_BLOCK_BLOCK{$self->prev_hash}}) {
                delete $PENDING_BLOCK_BLOCK{$self->prev_hash};
            }
        }
        $self->free_tx();
        $self->del_as_descendant();
    }
    $self->del_pending($self->hash);
}

sub process_pending {
    my $self = shift;
    my ($peer) = @_; # protocol which triggered the processing, the current driver of the branch
    no warnings 'recursion'; # recursion may be deeper than perl default 100 levels

    # change recursion to loop by chain of pending blocks to avoid too deep recursion
    my $block = $self;
    while (1) {
        my $pending = delete $PENDING_BLOCK_BLOCK{$block->hash}
            or return $block;
        my @hashes = keys %$pending;
        my $block_next;
        while (my $hash = pop @hashes) {
            my $pending_block = $PENDING_BLOCK{$hash};
            $pending_block->prev_block($block);
            $pending_block->add_as_descendant();
            if ($pending_block->take_stake() != 0) {
                $pending_block->drop_pending();
                next;
            }
            if ($pending_block->pending_tx) {
                my $asked = $pending_block->{pending_tx_requested};
                if (!$asked || !$asked->connection) {
                    my $from = $peer && $peer->connection ? $peer
                        : $pending_block->received_from && $pending_block->received_from->connection
                            ? $pending_block->received_from : undef;
                    $pending_block->request_pending_tx($from) if $from;
                }
                next;
            }
            $pending_block->del_pending($hash);
            Debugf("Process block %s height %u pending for received %s", $pending_block->hash_str, $pending_block->height, $block->hash_str);
            $pending_block->compact_tx();
            if ($pending_block->receive() == 0) {
                if ($block_next) {
                    $pending_block->process_pending($peer); # recursve
                }
                else {
                    $block_next = $pending_block;
                }
            }
            else {
                $pending_block->drop_pending();
            }
        }
        return $block unless $block_next;
        $block = $block_next;
    }
}

sub is_pending {
    my $self = shift;
    return !!$PENDING_BLOCK{$_[0] // $self->hash};
}

sub pending_block {
    my $class = shift;
    my ($hash) = @_;
    return $PENDING_BLOCK{$hash};
}

# Is the transaction awaited by a pending block?
sub awaits_tx {
    my $class = shift;
    my ($tx_hash) = @_;
    return exists $PENDING_TX_BLOCK{$tx_hash};
}

# The scripts of a stake transaction are executed for each block it is included in, unless it signs the same
# data there (see Transaction::valid_for_block), so the transaction is a part of its block: a block takes it only when
# it is delivered for this block, and one delivery is for one block. Then each execution of the scripts
# is paid by the delivery of the transaction, a small block can not have a large stake transaction
# checked again for free.
# The transaction delivered by the peer is for a pending block which waits for it and was received from
# this peer, or has its transactions requested from this peer. Our own stake transaction (no peer)
# is for all the blocks which wait for it.
# Returns the number of the blocks the transaction is delivered for.
sub stake_delivered {
    my $class = shift;
    my ($tx_hash, $peer) = @_;
    my $blocks = $PENDING_TX_BLOCK{$tx_hash}
        or return 0;
    # A block the transaction was already delivered for waits for nothing more while the transaction
    # waits for its inputs; if the transaction was lost (dropped) since then, the block needs it again
    my $waits_inputs = QBitcoin::Transaction->has_pending($tx_hash);
    my $delivered = 0;
    foreach my $block_hash (grep { !($blocks->{$_} && $waits_inputs) } keys %$blocks) {
        if ($peer) {
            my $block = $PENDING_BLOCK{$block_hash};
            grep { $_ && $_->peer->id eq $peer->peer->id } $block->received_from, $block->{pending_tx_requested}
                or next;
        }
        $blocks->{$block_hash} = 1;
        $delivered++;
        last if $peer;
    }
    return $delivered;
}

# $peer is the peer which delivered the transaction, if any.
# Returns the last block received with this transaction (the top of the chain of pending blocks
# processed after it), undef if no block is received, -1 if a block of this peer is incorrect
sub recv_pending_tx {
    my $class = shift;
    my ($tx, $peer) = @_;
    my $received;
    my $failed;
    if (my $blocks = $PENDING_TX_BLOCK{$tx->hash}) {
        # A stake transaction is taken only by the blocks it was delivered for,
        # the others go on waiting for their own delivery
        my @block_hashes = grep { !$tx->is_stake || $blocks->{$_} } keys %$blocks;
        delete @$blocks{@block_hashes};
        delete $PENDING_TX_BLOCK{$tx->hash} unless %$blocks;
        foreach my $block_hash (@block_hashes) {
            my $block = $PENDING_BLOCK{$block_hash};
            if (!$block) {
                # In rare cases the block may be dropped by previous iteration of this loop
                Debugf("Block %s pending for received tx %s not found (was already dropped?)",
                    QBitcoin::Block->hash_str($block_hash), $tx->hash_str);
                next;
            }
            Debugf("Block %s is pending received tx %s", $block->hash_str, $tx->hash_str);
            $block->add_tx($tx);
            if (!$block->pending_tx && (!$block->prev_hash || !$PENDING_BLOCK_BLOCK{$block->prev_hash})) {
                $block->del_pending($block->hash);
                $block->compact_tx();
                my $sender = $block->received_from;
                if ($block->receive() == 0) {
                    # The branch is driven by the peer which delivered the transaction, if any
                    $block = $block->process_pending($peer);
                    $received = $block if !$received || $received->height < $block->height;
                }
                else {
                    # The block is incorrect, and its sender is punished for it (see receive).
                    # It is an error of the peer which delivered the transaction only if the block
                    # is its own: a peer has nothing to do with the block of another peer which
                    # names the same transaction. The other blocks which wait for it go on
                    $block->drop_pending();
                    $failed = 1 if $peer && $sender && $sender == $peer;
                }
            }
        }
    }
    return $failed ? -1 : $received;
}

# The stake transaction which came with the block (see QBitcoin::Protocol::deserialize_block) is for this
# block only, as a stake transaction delivered for a block is (see stake_delivered). It is taken when the
# ancestor of the block is received: its inputs are confirmed in the branch of the block, so all of them
# are known then, and the block is incorrect if one is not.
# The transaction is checked for the block at once (its scripts and locks, see Transaction::valid_for_block):
# all it needs is the header and the list of the block, so a block with an incorrect one is refused
# before its other transactions are requested, and the scripts are not executed again for this block.
# Returns 0 if the block has the transaction or came without one, -1 if the block is incorrect:
# its sender is punished as for any incorrect block (see receive)
sub take_stake {
    my $self = shift;
    my $stake = delete $self->{attached_stake}
        or return 0;
    my $err;
    if (my $known = QBitcoin::Transaction->get_by_hash($stake->hash)) {
        # It is the stake transaction of another block as well
        $known->add_to_cache() unless $known->is_cached;
        $stake = $known;
    }
    else {
        $err = _receive_stake($stake, $self);
    }
    if (!$err) {
        $self->add_tx($stake);
        if ($stake->valid_for_block($self) != 0) {
            $err = "does not fit the block";
            # The transaction is dropped unless another block has it
            delete $self->{tx_by_hash}->{$stake->hash};
            $stake->del_from_block($self);
        }
    }
    if ($err) {
        Warningf("Incorrect stake transaction %s of block %s from %s: %s", $stake->hash_str, $self->hash_str,
            $self->received_from ? $self->received_from->peer->id : "me", $err);
        $self->received_from->abort("invalid_block") if $self->received_from && $self->received_from->connection;
        return -1;
    }
    return 0;
}

# Receive the stake transaction which came with the $block as a transaction received from the peer is.
# Returns the error, an empty string if there is none
sub _receive_stake {
    my ($stake, $block) = @_;
    # The same transaction delivered for another block (see stake_delivered) still waits for its inputs
    QBitcoin::Transaction->has_pending($stake->hash)
        and return "unknown input";
    # The transaction has no sender yet, so its unknown inputs are not requested
    $stake->load_txo()
        or return "incorrect input";
    if ($stake->is_pending) {
        $stake->drop();
        return "unknown input";
    }
    $stake->received_from = $block->received_from;
    $stake->rcvd = $block->rcvd;
    $stake->receive() == 0
        or return "incorrect transaction";
    return "";
}

sub load_transactions {
    my $self = shift;
    if (!$self->pending_tx) {
        # The stake transaction which came with the block is not looked for: it is either taken already
        # or will be when the ancestor of the block is received (see take_stake)
        my $stake_hash = $self->attached_stake ? $self->attached_stake->hash : undef;
        # One database query for the transactions which are not in the memory, not one for each:
        # nothing is known about the block yet but that its list fits its header
        my $tx_types = QBitcoin::Transaction->types_by_hash(@{$self->tx_hashes});
        foreach my $tx_hash (@{$self->tx_hashes}) {
            next if $self->{tx_by_hash} && $self->{tx_by_hash}->{$tx_hash};
            next if defined($stake_hash) && $tx_hash eq $stake_hash;
            # A known stake transaction is not taken from the cache or the database,
            # the block waits for its own delivery of the transaction (see stake_delivered)
            my $tx_type = $tx_types->{$tx_hash};
            my $transaction = defined($tx_type) && $tx_type != TX_TYPE_STAKE ? QBitcoin::Transaction->get_by_hash($tx_hash) : undef;
            if ($transaction) {
                $transaction->add_to_cache() unless $transaction->is_cached;
                $self->add_tx($transaction);
            }
            else {
                $self->pending_tx($tx_hash);
                $PENDING_TX_BLOCK{$tx_hash}->{$self->hash} = 0;
                Debugf("Set pending_tx %s block %s time %u", unpack("H*", substr($tx_hash, 0, 4)), $self->hash_str, $self->time);
            }
        }
        if ($self->pending_tx) {
            $self->add_pending();
        }
    }
    return ();
}

sub drop_all_pending {
    my $class = shift;
    my ($connection) = @_;
    # without $connection: drop all pending blocks
    foreach my $block_hash (keys %PENDING_BLOCK) {
        my $block = $PENDING_BLOCK{$block_hash}
            or next; # already dropped?
        if (!$connection) {
            $block->drop_pending();
            next;
        }
        $block->received_from->peer->id eq $connection->peer->id
            or next;
        # Do not drop a block which has a pending ancestor (not necessarily direct)
        # received from another peer: the block is part of a branch which is downloaded
        # via that peer (this peer only received its new blocks announced meanwhile and
        # stood down), so it will be processed when the branch connects. No leak here:
        # if that ancestor is dropped, this block is dropped with it as a dependent.
        my $foreign_ancestor;
        for (my $ancestor = $block->prev_hash ? $PENDING_BLOCK{$block->prev_hash} : undef;
            $ancestor;
            $ancestor = $ancestor->prev_hash ? $PENDING_BLOCK{$ancestor->prev_hash} : undef)
        {
            if ($ancestor->received_from->peer->id ne $connection->peer->id) {
                $foreign_ancestor = 1;
                last;
            }
        }
        if (!$foreign_ancestor) {
            $block->drop_pending();
        }
        elsif ($block->{pending_holder} ne COMMON_HOLDER) {
            # The peer is swept and has its room in the pool again; what is left of it is held
            # in common, within the same limits. Otherwise each new address of a peer would
            # add as much to the pool as one peer may hold
            $block->unhold_pending();
            $block->hold_pending(COMMON_HOLDER);
        }
    }
}

1;
