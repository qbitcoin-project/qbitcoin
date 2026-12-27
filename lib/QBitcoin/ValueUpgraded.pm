package QBitcoin::ValueUpgraded;
use warnings;
use strict;

use QBitcoin::Config;
use QBitcoin::Log;
use QBitcoin::Accessors qw(mk_accessors new);
use QBitcoin::Const;
use QBitcoin::ORM qw(find create :types);
use QBitcoin::ValueUpgraded::PriceByLevel qw(@price_by_level);

use Exporter qw(import);
our @EXPORT_OK = qw(level_by_total upgrade_value upgradable);

use constant TABLE => 'value_upgraded';

use constant PRIMARY_KEY => 'block_height';

use constant FIELDS => {
    block_height => NUMERIC,
    value        => NUMERIC,
    total        => NUMERIC,
};

mk_accessors(keys %{&FIELDS});

sub level_by_total {
    my ($total) = @_;

    return int($total * 5000 / MAX_VALUE);
}

sub price_by_level {
    my ($level) = @_;

    # return 0.999**$level;
    # Avoid floating point arithmetic
    return $price_by_level[$level];
}

sub upgrade_value {
    my ($value, $level) = @_;

    return int($value * $price_by_level[$level] / 1000000);
}

# The level of the lowest price: the price of a blockchain may not fall with each level
my ($lowest_price_level) = sort { $price_by_level[$a] <=> $price_by_level[$b] } 0 .. $#price_by_level;

# A btc value which is upgraded to a positive value at any level, so at the level of the lowest
# price. A smaller btc output is not an upgrade: its transaction would create no coins at some
# level, and by the strict order of the upgrades no later one could be confirmed
sub upgradable {
    my ($value) = @_;

    return upgrade_value($value, $lowest_price_level) > 0;
}

1;
