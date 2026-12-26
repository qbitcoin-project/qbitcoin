package QBitcoin::Password::Throttle;
use warnings;
use strict;

# Brute-force protection for the wallet password: per-source failure counters
# with exponential backoff, kept in the master process memory and used by the
# master only: it rejects a request of a locked out source before the password
# is checked anywhere, see QBitcoin::HTTP::receive. The check itself (PBKDF2)
# runs in a snapshot worker when there are workers, and the worker reports the
# result to the master with its response, see QBitcoin::Fork.

use Exporter qw(import);
our @EXPORT_OK = qw(
    throttle_key
    throttle_delay
    throttle_attempt
    throttle_failure
    throttle_success
    throttle_message
);

use QBitcoin::Const;
use QBitcoin::Log;

use constant {
    BASE_DELAY  => 1,    # seconds of lockout after the first failure, doubled by each next one
    MAX_DELAY   => 600,  # cap for the exponential backoff
    FORGET_TIME => 3600, # drop the failure history this long after the last failure
    MAX_KEYS    => 4096, # bound the memory an address-rotating attacker can consume
};

# $FAILED{$key} = { count => failures in a row, last => last failure time, until => locked until }
my %FAILED;

sub _now { time() }

# Key for the failure counter: an IPv4 address (stored IPv6-mapped) as its 4
# address bytes; a real IPv6 address by its /64 prefix - a host usually has a
# whole /64, so rotating addresses within it must not evade the limit
sub throttle_key {
    my ($addr) = @_;
    length($addr) == 16
        or return $addr;
    return substr($addr, 0, length(IPV6_V4_PREFIX)) eq IPV6_V4_PREFIX
        ? substr($addr, length(IPV6_V4_PREFIX))
        : substr($addr, 0, 8);
}

# Seconds until the next password attempt from this source is allowed, 0 if it
# is not locked out
sub throttle_delay {
    my ($key) = @_;
    my $entry = $FAILED{$key}
        or return 0;
    my $time = _now();
    if ($time - $entry->{last} > FORGET_TIME) {
        delete $FAILED{$key};
        return 0;
    }
    return $entry->{until} > $time ? $entry->{until} - $time : 0;
}

sub _delay {
    my ($count) = @_;
    return $count >= 10 ? MAX_DELAY : BASE_DELAY << ($count - 1);
}

# A password of this source is going to be checked. The check takes time and may
# run in a worker, so a source with failures pays for the attempt right now, as if
# it has failed already: the requests which come before the result are locked out
# and do not get an attempt each. throttle_failure() confirms that, throttle_success()
# cancels. A source without failures is not limited, its requests are checked in
# parallel; each of those which fail is counted
sub throttle_attempt {
    my ($key) = @_;
    my $entry = $FAILED{$key}
        or return;
    $entry->{until} = _now() + _delay($entry->{count} + 1);
    return;
}

# Register a failed password attempt and extend the lockout; $ip is the
# printable source address, used only for logging
sub throttle_failure {
    my ($key, $ip) = @_;
    my $time = _now();
    my $entry = $FAILED{$key};
    if (!$entry || $time - $entry->{last} > FORGET_TIME) {
        _make_room($time);
        $entry = $FAILED{$key} = { count => 0 };
    }
    my $count = ++$entry->{count};
    my $delay = _delay($count);
    $entry->{last}  = $time;
    $entry->{until} = $time + $delay;
    Warningf("Incorrect wallet password from %s: %u failed attempts, next attempt allowed in %u seconds",
        $ip, $count, $delay);
    return $delay;
}

# Reset the failure history after a successful password check
sub throttle_success {
    my ($key) = @_;
    delete $FAILED{$key};
    return;
}

sub throttle_message {
    my ($delay) = @_;
    return "Too many failed wallet password attempts, next attempt allowed in $delay seconds";
}

# The table is full: drop the expired entries, then the oldest ones if still needed
sub _make_room {
    my ($time) = @_;
    keys(%FAILED) >= MAX_KEYS
        or return;
    delete @FAILED{ grep { $time - $FAILED{$_}{last} > FORGET_TIME } keys %FAILED };
    my $extra = keys(%FAILED) - MAX_KEYS + 1;
    if ($extra > 0) {
        delete @FAILED{ (sort { $FAILED{$a}{last} <=> $FAILED{$b}{last} } keys %FAILED)[0 .. $extra - 1] };
    }
    return;
}

1;
