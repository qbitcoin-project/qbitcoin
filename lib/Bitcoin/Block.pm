package Bitcoin::Block;
use warnings;
use strict;

use QBitcoin::Log;
use QBitcoin::Accessors qw(new mk_accessors);
use QBitcoin::Const;
use QBitcoin::Config;
use QBitcoin::BlockchainParams;
use QBitcoin::ORM qw(:types fetch find create update delete);
use QBitcoin::Crypto qw(hash256);
use Math::BigInt;
use Role::Tiny::With;
with 'QBitcoin::Block::MerkleTree';

use constant TABLE => 'btc_block';

use constant FIELDS => {
    version     => NUMERIC,
    height      => NUMERIC,
    time        => NUMERIC,
    bits        => NUMERIC,
    nonce       => NUMERIC,
    chainwork   => NUMERIC,
    scanned     => NUMERIC,
    hash        => BINARY,
    prev_hash   => BINARY,
    merkle_root => BINARY,
};
use constant PRIMARY_KEY => 'hash';

# Rules of the bitcoin blockchain for a header by its place in the chain
use constant {
    RETARGET_INTERVAL => 2016,        # blocks in a period of one difficulty
    TARGET_TIMESPAN   => 14*24*3600,  # the time a period is expected to take
    TARGET_SPACING    => 600,
    MEDIAN_TIME_SPAN  => 11,
    MAX_FUTURE_TIME   => 2*3600,
    MAX_TIMEWARP      => 600,
    POW_LIMIT_BITS    => 0x1d00ffff,  # the minimal difficulty
};

# The blockchains these rules are known for, by the genesis block. A blockchain which is not here
# (regtest, the pow blockchain of another coin) has no rules for a header by its place in the chain.
#   testnet4   - a block later than 20 minutes after the previous one has the minimal difficulty,
#                the difficulty of a period is counted from the bits of its first block, and the first
#                block of a period is not earlier than 10 minutes before the previous block (BIP94)
#   checkpoint - height and hash of a block of the blockchain: a branch has this block at this height,
#                and no branch starts below it once the block is known
use constant CHAIN_RULES => {
    # bitcoin
    scalar(reverse pack("H*", "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f")) => {
        checkpoint => [ 966143, scalar reverse pack("H*", "00000000000000000000748969ec33043c0e52a763c6dd5193861f559f2c72e3") ],
    },
    # bitcoin testnet4
    scalar(reverse pack("H*", "00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043")) => {
        testnet4   => 1,
        checkpoint => [ 151604, scalar reverse pack("H*", "0000000021df65b91665a342e26ceb05e54826ad7d8fcd40316230058fa3b865") ],
    },
};

mk_accessors(keys %{&FIELDS});
mk_accessors(qw(transactions));

sub genesis_hash() {
    my $self = shift;
    return $config->{regtest} ? undef : BTC_GENESIS;
}

sub genesis_hash_hex {
    my $self = shift;
    return $self->genesis_hash ? unpack("H*", scalar reverse $self->genesis_hash) : undef;
}

sub calculate_hash {
    my $self = shift;
    my $data = pack("V", $self->version) . $self->prev_hash . $self->merkle_root .
        pack("VVV", $self->time, $self->bits, $self->nonce);
    return hash256($data);
}

sub deserialize {
    my $class = shift;
    my ($data) = @_;

    if ($data->length < 80) {
        Warningf("Incorrect serialized block header, length %u < 80", $data->length);
        return undef;
    }
    my ($version, $prev_block, $merkle_root, $timestamp, $bits, $nonce) = unpack("Va32a32VVV", $data->get(80));
    my $block = $class->new(
        version     => $version,
        prev_hash   => $prev_block,
        merkle_root => $merkle_root,
        time        => $timestamp,
        bits        => $bits,
        nonce       => $nonce,
    );
    $block->hash = $block->calculate_hash;
    return $block;
}

sub serialize {
    my $self = shift;
    return pack("Va32a32VVV",
        $self->version, $self->prev_hash, $self->merkle_root, $self->time, $self->bits, $self->nonce);
}

sub difficulty {
    my $self = shift;
    # https://bitcoin.stackexchange.com/questions/5838/how-is-difficulty-calculated
    # https://www.oreilly.com/library/view/mastering-bitcoin/9781491902639/ch08.html#difficulty_bits
    # difficulty = difficulty_1_target / current_target = (0xffff/coef) * 256^(29-expo)
    # Use floating-point 2**N rather than integer "1 << N": for high-difficulty blocks
    # (small exponent) the shift count reaches >= 64 and "1 << N" silently overflows to 0
    # on a 64-bit perl, which would make a real bitcoin block contribute zero chainwork;
    # for a large exponent the divisor "1 << N" becomes 0 and crashes with division by zero.
    my $coef = $self->bits & 0xffffff;
    my $expo = $self->bits >> 24;
    return $coef ? 0xffff / $coef * 2**(8*(29 - $expo)) : 0;
}

sub validate {
    my $self = shift;
    # compare hash with bits
    my $bits_coef = $self->bits & 0xffffff;
    my $bits_expo = $self->bits >> 24;
    # Reject nonsensical "bits" before using them to index into the hash below.
    # A valid bitcoin target keeps the coefficient within 32 bytes and is non-zero;
    # the checks below read a 4-byte window at offset (32-expo-4), which only stays
    # inside the 32-byte hash for 4 <= expo <= 31. Out-of-range values are garbage
    # (and would otherwise read past the string / compare against an empty pattern).
    if ($bits_coef == 0 || $bits_expo < 4 || $bits_expo > 31) {
        Warningf("PoW bits out of range: block hash %s, bits %u, coef %u, expo %u", unpack("H*", reverse $self->hash), $self->bits, $bits_expo, $bits_coef);
        return 0;
    }
    my $zero_bytes = 32-$bits_expo;
    # hash must have first 8*(32-$bits_expo) zero bits
    if (substr($self->hash, -$zero_bytes) ne "\x00" x $zero_bytes) {
        Warningf("PoW bytes: block hash %s, bits %u, coef %u, expo %u", unpack("H*", reverse $self->hash), $self->bits, $bits_expo, $bits_coef);
        return 0;
    }
    if (unpack("V", substr($self->hash, -$zero_bytes-4, 4)) >= $bits_coef * 256) {
        Warningf("PoW value fail: block hash %s, bits %u, coef %u, expo %u", unpack("H*", reverse $self->hash), $self->bits, $bits_expo, $bits_coef);
        return 0;
    }
    return 1;
}

# The rules below are the rules of Bitcoin Core for a header by its place in the chain:
# GetNextWorkRequired() and CalculateNextWorkRequired() of pow.cpp, ContextualCheckBlockHeader() of validation.cpp.
# validate() compares the hash of a header with its own bits only, so without these rules
# the sender of a header chooses how much work the header costs.

# Rules of the blockchain the headers are of, undef if there are none
sub rules {
    my $class = shift;
    my $genesis = $class->genesis_hash
        or return undef;
    return CHAIN_RULES->{$genesis};
}

sub bits_to_target {
    my ($bits) = @_;
    my $size = $bits >> 24;
    my $target = Math::BigInt->new($bits & 0x7fffff);
    return $size <= 3 ? $target->brsft(8*(3 - $size)) : $target->blsft(8*($size - 3));
}

sub target_to_bits {
    my ($target) = @_;
    return 0 if $target->is_zero;
    my $size = length($target->as_hex) - 1 >> 1; # bytes; as_hex is "0x" and the digits
    my $bits = $size <= 3 ? $target->numify << 8*(3 - $size) : $target->copy->brsft(8*($size - 3))->numify;
    # The highest bit of the mantissa is the sign
    if ($bits & 0x800000) {
        $bits >>= 8;
        $size++;
    }
    return $bits | $size << 24;
}

# Bits of the first block of a period by the first and the last block of the previous one
sub retarget_bits {
    my $class = shift;
    my ($first_time, $first_bits, $last_time, $last_bits) = @_;
    my $timespan = $last_time - $first_time;
    $timespan = TARGET_TIMESPAN/4 if $timespan < TARGET_TIMESPAN/4;
    $timespan = TARGET_TIMESPAN*4 if $timespan > TARGET_TIMESPAN*4;
    my $target = bits_to_target($class->rules->{testnet4} ? $first_bits : $last_bits);
    $target->bmul($timespan);
    $target->bdiv(TARGET_TIMESPAN);
    my $limit = bits_to_target(POW_LIMIT_BITS);
    return target_to_bits($target > $limit ? $limit : $target);
}

# What the rules for the next header depend on, for a stored block:
#   hash, height, time, bits - of the block itself
#   times                    - time of the last blocks of its branch, at most MEDIAN_TIME_SPAN, the block is the last
#   period_time, period_bits - of the first block of its period
#   base_bits                - bits of its period which are not the minimal difficulty exception of the testnet
#   checkpoint               - the block of the checkpoint is in its branch (for a block not below the checkpoint)
sub rules_context {
    my $self = shift;
    # Blocks of a side branch have no height: go down to the best branch
    my @side;
    my $fork = $self;
    while (!defined $fork->height) {
        push @side, $fork;
        $fork = __PACKAGE__->find(hash => $fork->prev_hash)
            or die "No previous block for btc block " . $fork->hash_hex . "\n";
    }
    my $height = $fork->height + @side;
    my $best_blocks = sub {
        my ($from, $to) = @_;
        $to = $fork->height if $to > $fork->height;
        return $from > $to ? () : $from == $fork->height ? ($fork) :
            __PACKAGE__->find(height => { '>=' => $from, '<=' => $to }, -sortby => 'height ASC');
    };
    my $times_from = $height >= MEDIAN_TIME_SPAN ? $height - MEDIAN_TIME_SPAN + 1 : 0;
    my @last = ($best_blocks->($times_from, $height), reverse @side);
    splice(@last, 0, @last - MEDIAN_TIME_SPAN) if @last > MEDIAN_TIME_SPAN;
    my $period_height = $height - $height % RETARGET_INTERVAL;
    my ($period_block) = $period_height > $fork->height ? $side[$height - $period_height] : $best_blocks->($period_height, $period_height)
        or die "No btc block at height $period_height\n";
    my $base_bits = $period_block->bits;
    if (__PACKAGE__->rules->{testnet4}) {
        my ($base_block) = grep { $_->bits != POW_LIMIT_BITS } @side[0 .. ($height - $period_height < @side ? $height - $period_height : @side) - 1];
        ($base_block) = __PACKAGE__->find(
            height  => { '>' => $period_height, '<=' => $fork->height },
            bits    => { '!=' => POW_LIMIT_BITS },
            -sortby => 'height DESC',
            -limit  => 1,
        ) if !$base_block && $fork->height > $period_height;
        $base_bits = $base_block->bits if $base_block;
    }
    my $checkpoint = __PACKAGE__->rules->{checkpoint};
    my $has_checkpoint;
    if ($checkpoint && $height >= $checkpoint->[0]) {
        my ($block) = $checkpoint->[0] > $fork->height ? $side[$height - $checkpoint->[0]] : $best_blocks->($checkpoint->[0], $checkpoint->[0]);
        $has_checkpoint = $block && $block->hash eq $checkpoint->[1] ? 1 : 0;
    }
    return {
        hash        => $self->hash,
        height      => $height,
        time        => $self->time,
        bits        => $self->bits,
        times       => [ map { $_->time } @last ],
        period_time => $period_block->time,
        period_bits => $period_block->bits,
        base_bits   => $base_bits,
        checkpoint  => $has_checkpoint,
    };
}

# The block of the checkpoint is stored: its branch is known up to it, and there is nothing to accept below
my $checkpoint_known;
sub checkpoint_known {
    my ($checkpoint) = @_;
    return $checkpoint_known //= __PACKAGE__->find(hash => $checkpoint->[1]) ? 1 : 0;
}

# The same for a new block by the context of its previous one; the block is accepted and is being stored
sub next_context {
    my $self = shift;
    my ($prev) = @_;
    my $height = $prev->{height} + 1;
    my $checkpoint = __PACKAGE__->rules->{checkpoint};
    my $is_checkpoint = $checkpoint && $height == $checkpoint->[0] && $self->hash eq $checkpoint->[1];
    $checkpoint_known = 1 if $is_checkpoint;
    my @times = (@{$prev->{times}}, $self->time);
    shift @times if @times > MEDIAN_TIME_SPAN;
    my $first = $height % RETARGET_INTERVAL == 0;
    return {
        hash        => $self->hash,
        height      => $height,
        time        => $self->time,
        bits        => $self->bits,
        times       => \@times,
        period_time => $first ? $self->time : $prev->{period_time},
        period_bits => $first ? $self->bits : $prev->{period_bits},
        base_bits   => $first || $self->bits != POW_LIMIT_BITS ? $self->bits : $prev->{base_bits},
        checkpoint  => $is_checkpoint ? 1 : $prev->{checkpoint},
    };
}

sub required_bits {
    my $self = shift;
    my ($prev) = @_;
    if (($prev->{height} + 1) % RETARGET_INTERVAL == 0) {
        return __PACKAGE__->retarget_bits($prev->{period_time}, $prev->{period_bits}, $prev->{time}, $prev->{bits});
    }
    return $prev->{bits} unless __PACKAGE__->rules->{testnet4};
    return $self->time > $prev->{time} + TARGET_SPACING*2 ? POW_LIMIT_BITS : $prev->{base_bits};
}

# Returns the reason if the header does not fit the rules after the previous block with this context
sub check_rules {
    my $self = shift;
    my ($prev) = @_;
    $self->bits == $self->required_bits($prev)
        or return "bad-diffbits";
    my @times = sort { $a <=> $b } @{$prev->{times}};
    $self->time > $times[@times >> 1]
        or return "time-too-old";
    if (__PACKAGE__->rules->{testnet4} && ($prev->{height} + 1) % RETARGET_INTERVAL == 0) {
        $self->time >= $prev->{time} - MAX_TIMEWARP
            or return "time-timewarp";
    }
    my $checkpoint = __PACKAGE__->rules->{checkpoint};
    if ($checkpoint) {
        my $height = $prev->{height} + 1;
        ($height < $checkpoint->[0] ? !checkpoint_known($checkpoint) :
            $height == $checkpoint->[0] ? $self->hash eq $checkpoint->[1] : $prev->{checkpoint})
            or return "checkpoint";
    }
    # This one is by the local clock, the header fits later
    $self->time <= time() + MAX_FUTURE_TIME
        or return "time-too-new";
    return undef;
}

sub hash_hex {
    my $self = shift;
    return unpack("H*", scalar reverse $self->hash);
}

sub prev_hash_hex {
    my $self = shift;
    return unpack("H*", scalar reverse $self->prev_hash);
}

sub tx_hashes {
    my $self = shift;
    return [ map { $_->hash } @{$self->transactions} ];
}

my $upgrade_stopped_block;

# The static (UPGRADE_MAX_BLOCKS) upgrade stop only. The dynamic stop on a spend of an
# UPGRADE_STOP_UTXO output is a consensus event committed to the qbt blockchain as a
# TX_TYPE_UPGRADE_STOP transaction and tracked per branch as $block->upgrade_stopped;
# it must not depend on the local btc scan state.
sub upgrade_stopped {
    my $class = shift;
    my ($timeslot) = @_;
    # UPGRADE_FINISHED is the timeslot of the first block with the static reward
    # (whatever the stop condition was), so the blocks before it are not stopped
    return $timeslot >= UPGRADE_FINISHED ? 1 : 0 if UPGRADE_FINISHED;
    $upgrade_stopped_block //= __PACKAGE__->find(height => UPGRADE_MAX_BLOCKS + COINBASE_CONFIRM_BLOCKS) // 0;
    return 0 unless $upgrade_stopped_block;
    return $timeslot >= $upgrade_stopped_block->time + COINBASE_CONFIRM_TIME;
}

sub update_btc_stopped {
    my $self = shift;
    if ($self->height == UPGRADE_MAX_BLOCKS + COINBASE_CONFIRM_BLOCKS) {
        $upgrade_stopped_block = $self;
    }
}

# Called on btc blockchain reorg around the static stop height
sub reset_upgrade_stopped {
    $upgrade_stopped_block = undef;
}

1;
