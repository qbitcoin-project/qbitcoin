package QBitcoin::MinFee;
use warnings;
use strict;

use QBitcoin::Const;

use Exporter qw(import);
our @EXPORT_OK = qw(min_fee block_norm size_norm MIN_FEE MIN_NORM SURGE_FEE);

use constant {
    TINY_BLOCK_SIZE => 256,   # Less than this size: any fee is allowed
    MIN_FEE         => 10,    # 10 satoshi/kb -- less fee allowed, but only MAX_EMPTY_TX_IN_BLOCK per block
    MIN_NORM        => 65536, # The norm of the size is not less than this
    SURGE_FEE       => 320,   # satoshi/kb for a block of the size of the norm if it were above it
    NORM_FACTOR     => 2,     # The norm moves towards this many sizes of the block
    NORM_GROW       => 100,   # ...by one of this many parts of the way with a block above the norm
    NORM_REDUCE     => 60480, # ...and of this many with a block which is small for it
};

# The fee rate (satoshi per 1024 bytes) which a block needs from its transactions, and the
# norm of the size which it depends on.
#
# The size here is the size of the transactions which pay for a place in the block: the
# standard and the tokens ones. A stake, a coinbase or a slashing transaction is not counted.
#
# Each block has the norm for the block after it. A block not above the norm needs MIN_FEE,
# a larger one needs SURGE_FEE and more in proportion to its size, from every transaction
# (see Block::Validate for the only one which may be below). Nothing else of the previous
# blocks is counted: neither their min_fee nor the rates of their transactions.
#
# The norm grows only with a block above it, that is with the transactions which paid the
# surge rate, and whatever fills the blocks up to the norm at a lower rate does not move it.
# It reduces slowly while the blocks are less than its half.

# The norm for the block after $prev_block
sub size_norm {
    my ($prev_block) = @_;
    return $prev_block ? $prev_block->norm : MIN_NORM;
}

sub min_fee {
    my ($prev_block, $size) = @_;
    # Any fee is allowed in a tiny block, not only one transaction below MIN_FEE
    return 0 if $size < TINY_BLOCK_SIZE;
    my $norm = size_norm($prev_block);
    return MIN_FEE if $size <= $norm;
    # Integer result of the same operands on any system, as the nodes must agree on it
    return int(SURGE_FEE * $size / $norm);
}

# The norm for the block after a block of $size built on $prev_block
sub block_norm {
    my ($prev_block, $size) = @_;
    my $norm = size_norm($prev_block);
    my $target = NORM_FACTOR * $size;
    if ($size > $norm) {
        $norm += int(($target - $norm) / NORM_GROW);
    }
    elsif ($target < $norm) {
        $norm -= int(($norm - $target) / NORM_REDUCE);
    }
    return $norm < MIN_NORM ? MIN_NORM : $norm > MAX_BLOCK_SIZE ? MAX_BLOCK_SIZE : $norm;
}

1;
