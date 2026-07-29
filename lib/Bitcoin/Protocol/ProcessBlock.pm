package Bitcoin::Protocol::ProcessBlock;
use warnings;
use strict;
use feature 'state';

use Role::Tiny;
use QBitcoin::Const;
use QBitcoin::Log;
use QBitcoin::Config;
use QBitcoin::BlockchainParams;
use QBitcoin::ProtocolState qw(btc_synced);
use QBitcoin::ConnectionList;
use QBitcoin::Coinbase;
use QBitcoin::Transaction;
use QBitcoin::Downgrade::Spv;
use Bitcoin::Block;

# these values shared between QBitcoin::Protocol and Bitcoin::Protocol, they are related to btc blockchain, not to protocol
sub have_block0 :lvalue {
    my $self = shift;
    state $have_block0 = Bitcoin::Block->find(height => 0) ? 1 : 0;
    $have_block0 = $_[0] if @_;
    return $have_block0;
}

# Returns the block if it is accepted, undef if its previous block is unknown,
# 0 if it is refused: such a block must not be requested again
sub process_btc_block {
    my $self = shift;
    my ($block) = @_;

    state $LAST_BLOCK;
    state $CHAINWORK;
    state $RULES; # Bitcoin::Block::rules_context of the last block the rules were asked for
    my $rules;
    # https://bitcoin.stackexchange.com/questions/26869/what-is-chainwork
    my $chainwork = $block->difficulty * 4295032833; # it's 0x0100010001, avoid perl warning about too large hex number
    if ($block->prev_hash eq ZERO_HASH) {
        if ($block->genesis_hash && $block->genesis_hash ne $block->hash) {
            Warningf("Genesis block hash mismatch, expected %s, got %s", $block->genesis_hash_hex, $block->hash_hex);
            return undef;
        }
        $block->height = 0;
        $CHAINWORK = $block->chainwork = $chainwork;
    }
    else {
        my $prev_block;
        $prev_block = $LAST_BLOCK if $LAST_BLOCK && $LAST_BLOCK->hash eq $block->prev_hash;
        $prev_block //= Bitcoin::Block->find(hash => $block->prev_hash);
        if ($prev_block) {
            if (Bitcoin::Block->rules) {
                # The proofs of btc transactions rest on the work of the headers above them,
                # so a header is taken only by the rules of bitcoin for its difficulty and time
                $RULES = $prev_block->rules_context if !$RULES || $RULES->{hash} ne $prev_block->hash;
                $rules = $RULES;
                my $reason = $block->check_rules($rules);
                if ($reason) {
                    Warningf("Btc block %s after %s does not fit the rules: %s", $block->hash_hex, $block->prev_hash_hex, $reason);
                    # A header from the future is a matter of the clocks, it fits later
                    $self->abort("bad_block_header") if $reason ne "time-too-new";
                    return 0;
                }
            }
            $block->chainwork = $prev_block->chainwork + $chainwork;
            $CHAINWORK //= (map { $_->chainwork } Bitcoin::Block->find(height => { "IS NOT" => undef }, -sortby => 'height DESC', -limit => 1))[0];
            if ($block->chainwork > $CHAINWORK) {
                my $start_block = $prev_block;
                my $new_height = 1;
                while (!defined $start_block->height) {
                    $start_block = Bitcoin::Block->find(hash => $start_block->prev_hash)
                        or die "Bitcoin blockchain consistensy broken\n";
                    $new_height++;
                }
                my $revert_height;
                foreach my $revert_block (Bitcoin::Block->find(height => { '>' => $start_block->height }, -sortby => 'height DESC')) {
                    if (!$revert_height) {
                        $revert_height = $revert_block->height;
                        Noticef("Revert blockchain height %u-%u", $start_block->height+1, $revert_height);
                        # Explicitly delete coinbase b/c "on delete cascade" doesn't work for update reference key
                        # TODO: rollback QBT blocks if reverted blocks contain generated QBT coinbase
                        QBitcoin::Coinbase->delete_by(btc_block_height => { '>' => $start_block->height });
                        # Drop not-yet-burned downgrade SPVs in the reverted range;
                        # confirmed burns keep their proof (rollback is a TODO, as for coinbase).
                        QBitcoin::Downgrade::Spv->delete_pending_above($start_block->height);
                        # Reverted blocks may contain stop-utxo spends (their upgrade_stop
                        # records were just deleted together with the coinbases; the new
                        # branch is rescanned); recompute the local upgrade stop height
                        QBitcoin::Coinbase->reset_stop_cache;
                        Bitcoin::Block->reset_upgrade_stopped()
                            if $revert_height >= UPGRADE_MAX_BLOCKS + COINBASE_CONFIRM_BLOCKS;
                    }
                    $revert_block->update(height => undef, $revert_block->time >= GENESIS_TIME ? (scanned => 0) : ());
                }
                $block->height = $start_block->height + $new_height--;
                my @new_blocks;
                for (my $cur_block = $prev_block; !defined $cur_block->height;) {
                    $cur_block->update(height => $start_block->height + $new_height--);
                    push @new_blocks, $cur_block;
                    $cur_block = Bitcoin::Block->find(hash => $cur_block->prev_hash)
                        or die "Can't find prev block, check bitcoin blockchain consistensy\n";
                }
                $CHAINWORK = $block->chainwork;
                # The upgrades in memory which were proven or confirmed by the blocks reverted above;
                # their records are deleted there
                QBitcoin::Transaction->btc_reorg($start_block->height) if $revert_height;
                foreach my $new_block (reverse @new_blocks) {
                    $self->announce_btc_block_to_peers($new_block);
                }
            }
        }
        else {
            # The missed blocks are requested by the handler of the message, once for all its blocks
            Warningf("Received orphan block %s, prev hash %s", $block->hash_hex, $block->prev_hash_hex);
            return undef;
        }
    }
    if (defined $block->height) {
        $LAST_BLOCK = $block;
        $self->announce_btc_block_to_peers($block);
        $block->update_btc_stopped;
    }
    $RULES = $block->next_context($rules) if $rules;
    return $block;
}

sub announce_btc_block_to_peers {
    my $self = shift;
    my ($block) = @_;

    if (btc_synced()) {
        foreach my $connection (QBitcoin::ConnectionList->connected(PROTOCOL_QBITCOIN)) {
            next if $connection->peer->id eq $self->peer->id && $self->type_id == PROTOCOL_QBITCOIN;
            next unless $connection->protocol->can('announce_btc_block');
            next unless $connection->protocol->greeted;
            $connection->protocol->announce_btc_block($block);
        }
    }
}

1;
