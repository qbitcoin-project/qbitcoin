package QBitcoin::Password;
use warnings;
use strict;

# Single shared "wallet password" that guards the /admin/* and /wallet/* REST API.
# Stored hashed (PBKDF2) in the `setting` table; never kept in plaintext.

use Crypt::KeyDerivation qw(pbkdf2);
use Crypt::Digest::SHA256 qw(sha256);
use Crypt::PRNG qw(random_bytes);
use MIME::Base64 qw(encode_base64 decode_base64);
use QBitcoin::Setting;

use constant SETTING_NAME => 'wallet_password';

use constant {
    PBKDF2_HASH => 'SHA256',
    PBKDF2_ITER => 600_000, # https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html#pbkdf2
    SALT_LEN    => 16,
    DK_LEN      => 32,
    MAX_LEN     => 1024, # of a password to set and of a password to check
    HMAC_BLOCK  => 64,   # of SHA256
};

# In-memory cache of the stored hash string (the node is a single long-running
# process, so we can safely invalidate the cache whenever we change it ourselves).
my $CACHE;        # stored encoded hash, or undef if no password is set
my $CACHE_LOADED; # whether $CACHE reflects the database
my $CHANGES = 0;  # how many times the password was stored by this process, see changes()

sub _stored {
    if (!$CACHE_LOADED) {
        $CACHE = QBitcoin::Setting->get(SETTING_NAME);
        $CACHE_LOADED = 1;
    }
    return $CACHE;
}

sub _store {
    my ($value) = @_;
    if (defined $value) {
        QBitcoin::Setting->set(SETTING_NAME, $value);
    }
    else {
        QBitcoin::Setting->unset(SETTING_NAME);
    }
    $CACHE = $value;
    $CACHE_LOADED = 1;
    $CHANGES++;
    return;
}

sub is_set {
    my $class = shift;
    return defined(_stored()) ? 1 : 0;
}

# A password check which was started (in a snapshot worker, see QBitcoin::HTTP) while
# this number was different is not a check of the current password
sub changes { $CHANGES }

# HMAC replaces a key longer than its block by the hash of the key, so PBKDF2 of such
# a password is PBKDF2 of its hash. The library hashes the long key again on each of
# the iterations, and the time of the check grows with the length of the password;
# hashed here once, it does not
sub _hmac_key {
    my ($plain, $algo) = @_;
    return $algo eq 'SHA256' && length($plain) > HMAC_BLOCK ? sha256($plain) : $plain;
}

sub set_password {
    my $class = shift;
    my ($plain) = @_;
    my $salt = random_bytes(SALT_LEN);
    my $dk   = pbkdf2(_hmac_key($plain, PBKDF2_HASH), $salt, PBKDF2_ITER, PBKDF2_HASH, DK_LEN);
    my $encoded = sprintf("pbkdf2-%s\$%d\$%s\$%s",
        lc(PBKDF2_HASH), PBKDF2_ITER, encode_base64($salt, ""), encode_base64($dk, ""));
    _store($encoded);
    return 1;
}

sub check_password {
    my $class = shift;
    my ($plain) = @_;
    my $stored = _stored()
        // return 0;
    # Such a password could not be set: it is longer than the limit, or it has
    # a character which is not a byte (the key derivation dies on those).
    # Checked before the key derivation, the time of which is what the limit is for
    defined($plain) && length($plain) <= MAX_LEN && utf8::downgrade($plain, 1)
        or return 0;
    my ($algo, $iter, $salt_b64, $hash_b64) = $stored =~ /^pbkdf2-(\w+)\$(\d+)\$([^\$]+)\$([^\$]+)\z/
        or return 0;
    my $salt   = decode_base64($salt_b64);
    my $expect = decode_base64($hash_b64);
    my $dk = pbkdf2(_hmac_key($plain, uc($algo)), $salt, $iter + 0, uc($algo), length($expect));
    return _const_eq($dk, $expect);
}

sub reset_password {
    my $class = shift;
    _store(undef);
    return 1;
}

# Constant-time comparison to avoid leaking the hash via timing
sub _const_eq {
    my ($a, $b) = @_;
    return 0 if length($a) != length($b);
    my $diff = 0;
    $diff |= ord(substr($a, $_, 1)) ^ ord(substr($b, $_, 1)) for 0 .. length($a) - 1;
    return $diff == 0 ? 1 : 0;
}

1;
