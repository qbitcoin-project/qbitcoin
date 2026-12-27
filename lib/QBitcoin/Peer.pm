package QBitcoin::Peer;
use warnings;
use strict;

use List::Util qw(max);
use QBitcoin::IP qw(ip_str parse_addr_port host_to_ips is_ip_literal);
use QBitcoin::Const;
use QBitcoin::Config;
use QBitcoin::BlockchainParams;
use QBitcoin::Log;
use QBitcoin::Const;
use QBitcoin::Accessors qw(mk_accessors);
use QBitcoin::ORM qw(create :types);

use constant DEFAULT_INCREASE =>    1; # receive good new message (not empty block or transaction)
use constant DEFAULT_DECREASE =>  100; # one incorrect message is as 100 correct
use constant MIN_REPUTATION   => -400; # ban the peer if reputation less than this limit (after 4 bad message)
use constant REPUTATION_DECAY_TIME => 3600*24*14; # reputation decreases in e times during 2 weeks

use constant TABLE => 'peer';
use constant PRIMARY_KEY => qw(type_id ip);
use constant FIELDS => {
    type_id           => NUMERIC,
    status            => NUMERIC,
    ip                => BINARY,
    port              => NUMERIC,
    create_time       => NUMERIC,
    update_time       => NUMERIC,
    software          => STRING,
    hostname          => STRING,  # self-announced in the "version" message; cosmetic, never used in logic
    hostname_verified => NUMERIC, # the hostname resolves to the peer's address (see QBitcoin::Resolver)
    hostname_check_time => NUMERIC, # last hostname verification attempt (successful or not)
    features          => NUMERIC,
    ping_min_ms       => NUMERIC,
    ping_avg_ms       => NUMERIC,
    reputation        => NUMERIC,
    failed_connects   => NUMERIC,
    last_success_time => NUMERIC, # last successful outgoing handshake; NULL == never verified reachable
    last_fail_time    => NUMERIC, # last failed outgoing connect
    hidden            => NUMERIC, # configured "hidden-peer": reachable from us but not public, never announced
    pinned            => NUMERIC,
};

mk_accessors(grep { $_ ne "reputation" } keys %{FIELDS()});
mk_accessors(qw(in_db)); # true when the peer is stored in the database (not a transient incoming-connection peer)
mk_accessors(qw(nonce));
mk_accessors(qw(config_name)); # the name the peer is configured by ("peer"/"hidden-peer" options), when it is a DNS name

# The registry of known peers, by type_id and ip. A record is either stored in the database
# (in_db) or kept in memory only: an address named by another peer (see learn()) is just a
# candidate for a dial until we reach it ourselves.
my @PEERS;

sub new {
    my $class = shift;
    my $attr = @_ == 1 ? $_[0] : { @_ };
    $attr->{status} //= PEER_STATUS_ACTIVE;
    return bless $attr, $class;
}

sub type { PROTOCOL2NAME->{shift->type_id} }

sub load {
    my $class = shift;
    if (!@PEERS) {
        @PEERS[$_] = {} foreach (PROTOCOL_QBITCOIN, PROTOCOL_BITCOIN);
        foreach my $peer (QBitcoin::ORM::find($class)) {
            $peer->{in_db} = 1;
            $PEERS[$peer->type_id]->{$peer->ip} = $peer;
        }
    }
}

sub default_port {
    my ($type_id) = @_;
    return getservbyname(lc PROTOCOL2NAME->{$type_id}, 'tcp') //
        ($type_id == PROTOCOL_QBITCOIN ? PORT : BTC_PORT);
}

# For the configuration and for our own connections only. An address named by another peer
# goes to learn(): it must never change a known record.
sub get_or_create {
    my $class = shift;
    my $args = @_ == 1 ? $_[0] : { @_ };
    $args->{ip} //= IPV6_V4_PREFIX . $args->{ipv4} if $args->{ipv4};
    my @ip;
    if ($args->{ip}) {
        @ip = ( $args->{ip} );
    }
    elsif ($args->{host}) {
        my ($addr, $port) = parse_addr_port($args->{host});
        @ip = host_to_ips($addr);
        if (!@ip) {
            Errf("Cannot resolve peer address %s", $addr);
            return ();
        }
        $args->{port} = $port;
        $args->{config_name} = $addr unless is_ip_literal($addr);
    }
    else {
        Errf("Neither peer ip nor host is specified");
        return ();
    }
    # The port of a known peer is changed only by a caller that names it: the configuration
    # (a host, its port is the default one if not specified) or an explicit port. A caller that
    # only has the address (an incoming connection) knows nothing about the listening port,
    # and must not reset the stored one to the default.
    my $port_named = defined($args->{port}) || defined($args->{host});
    my $port = $args->{port} // default_port($args->{type_id});
    $class->load();
    my @peers;
    foreach my $ip (@ip) {
        if (my $peer = $PEERS[$args->{type_id}]->{$ip}) {
            $peer->update(port => $port) if $port_named && $peer->port != $port;
            $peer->update(pinned => $args->{pinned}) if defined($args->{pinned}) && $args->{pinned} != $peer->pinned;
            $peer->update(hidden => $args->{hidden}) if defined($args->{hidden}) && $args->{hidden} != $peer->hidden;
            # A learned address is kept in memory only; once it is named by the configuration it is stored
            $peer->persist() if !$peer->in_db && !$args->{transient};
            push @peers, $peer;
        }
        elsif ($args->{transient}) {
            # Incoming connection from an unknown peer: keep it in memory only.
            # It is stored in the database (via persist()) only after a successful greeting, so
            # random unsuccessful incoming connects do not pollute the peer table.
            push @peers, $class->new(
                type_id         => $args->{type_id},
                ip              => $ip,
                port            => $port,
                create_time     => time(),
                update_time     => time(),
                failed_connects => 0,
                reputation      => $args->{reputation} // 0,
                hidden          => $args->{hidden} // 0,
                pinned          => $args->{pinned} // 0,
                in_db           => 0,
            );
        }
        else {
            my $peer = $class->create(
                type_id         => $args->{type_id},
                ip              => $ip,
                port            => $port,
                create_time     => time(),
                update_time     => time(),
                failed_connects => 0,
                reputation      => $args->{reputation} // 0,
                hidden          => $args->{hidden} // 0,
                pinned          => $args->{pinned} // 0,
            );
            $peer->{in_db} = 1;
            push @peers, $PEERS[$args->{type_id}]->{$ip} = $peer;
        }
    }
    if ($args->{config_name}) {
        $_->config_name($args->{config_name}) foreach @peers;
    }
    return wantarray ? @peers : $peers[0];
}

# An address named by another peer: the list of an "addr" or "vernak" message ([ ip, port ]), or
# the origin of a relayed block or transaction ([ ip ], the port is unknown: the default one).
# Nothing proves it, so it only makes a candidate for a dial, kept in memory until we reach
# it ourselves (see connect_success) or it connects to us (see persist). A known record is
# never changed by it. A non-public address or port 0 is of no use here: an honest node
# announces neither (see is_announceable, announce_origin_ip), and private peers are set by
# the configuration. Returns the number of the new candidates.
sub learn {
    my $class = shift;
    return 0 if $config->{pinned_only}; # learned peers are never dialed there, do not keep them
    $class->load();
    my $known = $PEERS[PROTOCOL_QBITCOIN];
    my (@new, %seen);
    foreach my $addr (@_) {
        my ($ip, $port) = @$addr;
        $port //= default_port(PROTOCOL_QBITCOIN);
        next if !$port || $known->{$ip} || $seen{$ip}++ || !is_public_ip($ip);
        push @new, [ $ip, $port ];
    }
    @new or return 0;
    my $room = $class->unverified_room(PROTOCOL_QBITCOIN, scalar @new);
    splice(@new, $room) if @new > $room;
    my $time = time();
    foreach my $addr (@new) {
        $known->{$addr->[0]} = $class->new(
            type_id         => PROTOCOL_QBITCOIN,
            ip              => $addr->[0],
            port            => $addr->[1],
            create_time     => $time,
            update_time     => $time,
            failed_connects => 0,
            reputation      => 0,
            hidden          => 0,
            pinned          => 0,
            in_db           => 0,
        );
    }
    return scalar @new;
}

# A peer we have not reached ourselves and which is not set by the configuration: an address
# learned from another peer, or a peer that connected to us and claims to accept connections.
sub is_unverified {
    my $self = shift;
    return !$self->pinned && !$self->hidden && !defined($self->last_success_time);
}

sub is_registered {
    my $self = shift;
    return @PEERS && ($PEERS[$self->type_id]->{$self->ip} // 0) == $self;
}

# The number of unverified records is limited by MAX_UNVERIFIED_PEERS: they are made by words
# of any peer or by any incoming connection, and every pass of the main loop walks the table.
# Over the limit a new record takes the place of an unverified one we have already failed to
# reach and know nothing else about (no reputation). Returns how many of the $count wanted
# records may be added; verified and configured peers and those with a reputation stay.
sub unverified_room {
    my $class = shift;
    my ($type_id, $count) = @_;
    my @unverified = grep { $_->is_unverified } values %{$PEERS[$type_id]};
    my $room = MAX_UNVERIFIED_PEERS - @unverified;
    return $count if $room >= $count;
    $room = 0 if $room < 0;
    my @replaceable = sort { $b->failed_connects <=> $a->failed_connects || $a->last_activity_time <=> $b->last_activity_time }
        grep { $_->failed_connects && !$_->{reputation} } @unverified;
    foreach my $peer (@replaceable) {
        next if $peer->conn_state != STATE_DISCONNECTED;
        Debugf("Forget unreachable %s peer %s, too many unverified peers", $peer->type, $peer->id);
        $peer->remove();
        last if ++$room >= $count;
    }
    return $room;
}

# Store the peer into the database: a transient (incoming-connection) peer after a successful
# greeting, or a learned address once we have reached it or it has connected to us.
# Returns the canonical peer object: it differs from $self if the address became known while
# the connection was in progress, and it is not stored (is $self with in_db unset) if there
# is no room for one more unverified peer.
# The caller updates the port itself if it has a trustworthy one (see cmd_version).
sub persist {
    my $self = shift;
    $self->load();
    my $registered = $PEERS[$self->type_id]->{$self->ip};
    if ($registered && $registered != $self) {
        # Became known (e.g. via addr/tx) while the connection was in progress: adopt that
        # record, with the reputation the peer has got on this connection
        if (my $reputation = $self->reputation) {
            $registered->add_reputation($reputation);
            $self->reputation(0);
        }
        return $registered->persist();
    }
    return $self if $self->in_db;
    if (!$registered && $self->is_unverified && !$self->unverified_room($self->type_id, 1)) {
        return $self;
    }
    $self->{reputation} = $self->reputation; # materialize the decay before moving its anchor
    $self->update_time(time());
    $self->create();
    $self->{in_db} = 1;
    $PEERS[$self->type_id]->{$self->ip} = $self;
    return $self;
}

# Override ORM update(): a transient peer has no database row yet, so keep changes in memory only.
sub update {
    my $self = shift;
    my $args = ref $_[0] ? $_[0] : { @_ };
    if (exists $args->{update_time} && !exists $args->{reputation} && $self->{reputation}) {
        # update_time is the reputation decay anchor: moving it forward without storing the
        # correspondingly decayed value would silently cancel the decay accumulated so far
        $args->{reputation} = $self->reputation;
    }
    if (!$self->in_db) {
        foreach my $key (keys %$args) {
            my $value = $args->{$key};
            next if ref $value; # ignore raw SQL expressions (SCALAR refs) for in-memory peers
            $self->$key($value);
        }
        return;
    }
    return QBitcoin::ORM::update($self, $args);
}

sub get_all {
    my $class = shift;
    my ($type_id) = @_;
    $class->load();
    return values %{$PEERS[$type_id]};
}

sub id {
    my $self = shift;
    return $self->{id} //= ip_str($self->ip) // unpack("H*", $self->ip);
}

sub display_hostname {
    my $self = shift;
    return $self->hostname // $self->config_name;
}

sub display_hostname_verified {
    my $self = shift;
    return defined($self->hostname) ? ($self->hostname_verified ? 1 : 0)
        : defined($self->config_name) ? 1 : 0;
}

sub ipv4 {
    my $self = shift;
    return substr($self->ip, 0, length(IPV6_V4_PREFIX)) eq IPV6_V4_PREFIX ?
        substr($self->ip, length(IPV6_V4_PREFIX)) :
        return undef;
}

sub add_reputation {
    my $self = shift;
    my $increment = shift // DEFAULT_INCREASE;

    my $reputation = $self->reputation;
    Infof("Change reputation for peer %s: %f -> %f", $self->id, $reputation, $reputation + $increment);
    $self->update(update_time => time(), reputation => $reputation + $increment);
}

# The origin of a relayed block or transaction is a word of the peer that relayed it. So it
# credits only a peer we have reached ourselves and have not penalized; an unknown address
# becomes a candidate for a dial, with no reputation.
sub origin_credit {
    my $class = shift;
    my ($ip, $increment) = @_;
    $class->load();
    if (my $peer = $PEERS[PROTOCOL_QBITCOIN]->{$ip}) {
        $peer->add_reputation($increment) if defined($peer->last_success_time) && $peer->reputation >= 0;
    }
    else {
        $class->learn([ $ip ]);
    }
}

sub decrease_reputation {
    my $self = shift;
    my $decrement = shift // DEFAULT_DECREASE;
    $self->add_reputation(-$decrement);
}

sub reputation {
    my $self = shift;
    if (@_) {
        return $self->{reputation} = $_[0];
    }
    my $reputation = $self->{reputation}
        or return 0;
    # The stored value is the reputation as of update_time (the decay anchor); decay is computed
    # on read and never written back by itself. Any write that moves update_time forward must
    # store the correspondingly decayed value along with it, see update().
    my $age = time() - ($self->{update_time} // time());
    return $age > 0 ? $reputation * exp(-$age / REPUTATION_DECAY_TIME) : $reputation;
}

sub conn_state {
    my $self = shift;
    if (my ($connection) = QBitcoin::ConnectionList->find_ip($self->type_id, $self->ip)) {
        return $connection->state;
    }
    else {
        return STATE_DISCONNECTED;
    }
}

# True if we already have a connection with the node, established via another of its addresses
sub node_connected {
    my $self = shift;
    my $nonce = $self->nonce
        or return 0;
    foreach my $connection (QBitcoin::ConnectionList->list()) {
        next if $connection->type_id != $self->type_id;
        next if $connection->addr eq $self->ip; # this address, it is handled by conn_state
        my $protocol = $connection->protocol
            or next;
        return 1 if defined($protocol->remote_nonce) && $protocol->remote_nonce eq $nonce;
    }
    return 0;
}

sub is_connect_allowed {
    my $self = shift;
    return 0 if $self->conn_state != STATE_DISCONNECTED;
    return 0 if $self->node_connected;
    return 0 if $self->status & PEER_STATUS_NOCALL;
    return 0 if !$self->port; # the peer said it accepts no connections (port 0 in its "version")
    if ($self->failed_connects) {
        my $period = $self->failed_connects >= 10 ? 10 * 2**10 : 10 * 2**$self->failed_connects;
        return 0 if time() - ($self->last_fail_time // $self->update_time) < $period;
    }
    return 1;
}

sub failed_connect {
    my $self = shift;
    $self->update(failed_connects => $self->failed_connects + 1, last_fail_time => time());
    # failed connect does not decrease peer reputation, it may be good outgoing peer with limited incoming connections
}

# Called when an outgoing handshake completed: the peer is confirmed reachable (accepts incoming connections).
sub connect_success {
    my $self = shift;
    $self->update(last_success_time => time(), $self->failed_connects ? (failed_connects => 0) : ());
    # A learned address we have reached is our own knowledge from now on
    $self->persist() if !$self->in_db && $self->is_registered;
}

# True for IPs that must never be announced to other peers: private, loopback, link-local, etc.
# Argument is a packed 16-byte address (IPv4 stored as IPV6_V4_PREFIX . ipv4).
sub is_public_ip {
    my ($ip) = @_;
    return 0 unless defined($ip) && length($ip) == 16;
    if (substr($ip, 0, length(IPV6_V4_PREFIX)) eq IPV6_V4_PREFIX) {
        my @o = unpack("C4", substr($ip, length(IPV6_V4_PREFIX), 4));
        return 0 if $o[0] == 0;                                  # 0.0.0.0/8
        return 0 if $o[0] == 10;                                 # 10.0.0.0/8
        return 0 if $o[0] == 127;                                # 127.0.0.0/8 loopback
        return 0 if $o[0] == 169 && $o[1] == 254;                # 169.254.0.0/16 link-local
        return 0 if $o[0] == 172 && $o[1] >= 16 && $o[1] <= 31;  # 172.16.0.0/12
        return 0 if $o[0] == 192 && $o[1] == 168;                # 192.168.0.0/16
        return 0 if $o[0] == 100 && $o[1] >= 64 && $o[1] <= 127; # 100.64.0.0/10 CGNAT
        return 0 if $o[0] >= 224;                                # 224.0.0.0/4 multicast, 240.0.0.0/4 reserved, broadcast
        return 1;
    }
    else {
        return 0 if $ip eq "\x00" x 16;                          # :: unspecified
        return 0 if $ip eq "\x00" x 15 . "\x01";                 # ::1 loopback
        my $b0 = unpack("C", substr($ip, 0, 1));
        return 0 if ($b0 & 0xfe) == 0xfc;                        # fc00::/7 unique local
        my $w0 = unpack("n", substr($ip, 0, 2));
        return 0 if ($w0 & 0xffc0) == 0xfe80;                    # fe80::/10 link-local
        return 1;
    }
}

sub is_public { is_public_ip($_[0]->ip) }

# A peer must not be announced if it is explicitly hidden or has a non-public address.
sub is_hidden_addr {
    my $self = shift;
    return $self->hidden || !$self->is_public;
}

sub is_announceable {
    my $self = shift;
    return 0 if $self->is_hidden_addr;
    return 0 unless $self->port;
    return 0 unless defined $self->last_success_time;
    return 0 if $self->reputation < 0;
    return 0 if $self->failed_connects >= ANNOUNCE_MAX_FAILS;
    return 1;
}

# A peer worth probing to (re)confirm its reachability: dialable, public, not hidden, not in backoff,
# and either never verified or verified long enough ago to be worth re-checking.
sub need_probe {
    my $self = shift;
    my ($now) = @_;
    return 0 if $self->is_hidden_addr; # never announced, so nothing to confirm
    return 0 unless $self->is_connect_allowed;
    if ($self->failed_connects >= PEER_PROBE_DEAD_FAILS && defined($self->last_fail_time)) {
        # A long-dead peer: probing more often than once per day is a waste; regular outgoing
        # connects (is_connect_allowed) keep their own, much shorter backoff
        return 0 if $now - $self->last_fail_time < PEER_PROBE_DEAD_PERIOD;
    }
    return !defined($self->last_success_time) || $self->last_success_time < $now - PEER_REVERIFY_PERIOD;
}

# Moment of the last outgoing connect attempt (successful or not), used for probe round-robin;
# update_time (last activity) is the fallback for peers we have never dialed.
sub last_attempt_time {
    my $self = shift;
    return max($self->last_fail_time // 0, $self->last_success_time // 0, $self->update_time // 0);
}

# Moment of the last known activity of the peer: created, greeted or earned/lost reputation
# (update_time), or confirmed reachable by an outgoing handshake (last_success_time).
sub last_activity_time {
    my $self = shift;
    return max($self->update_time // 0, $self->last_success_time // 0, $self->create_time // 0);
}

# A peer record no longer worth keeping: not configured, no activity for PEER_EXPIRE_PERIOD, and
# confirmed still unreachable by several failed connects since that activity. The failed-connects
# requirement also prevents mass expiry right after our own node was down for a long time: each
# peer gets fresh connect attempts before it may be removed.
# A record without a port is never dialed: it only keeps the reputation of a peer that accepts
# no connections, and expires by the inactivity alone.
sub is_expired {
    my $self = shift;
    my ($now) = @_;
    return 0 if $self->pinned || $self->hidden;
    return 0 if $self->conn_state != STATE_DISCONNECTED;
    my $last_activity = $self->last_activity_time;
    return 0 if $now - $last_activity < PEER_EXPIRE_PERIOD;
    return 1 if !$self->port;
    return 0 if $self->failed_connects < PEER_EXPIRE_MIN_FAILS;
    return defined($self->last_fail_time) && $self->last_fail_time >= $last_activity;
}

# Delete the peer from the database and from the in-memory registry.
# It may be learned and created again later (addr/vernak announce, relayed object origin).
sub remove {
    my $self = shift;
    if ($self->in_db) {
        QBitcoin::ORM::delete($self);
        $self->{in_db} = 0;
    }
    delete $PEERS[$self->type_id]->{$self->ip} if $self->is_registered;
}

# Which origin IP to advertise when re-announcing a block/transaction.
# Normally the peer we received it from; but if that peer is hidden or private we must not leak it,
# so we re-announce the upstream source ($rcvd) instead (when it is itself public).
sub announce_origin_ip {
    my $class = shift;
    my ($received_from, $rcvd) = @_;
    if ($received_from && $received_from->can('peer') && (my $peer = $received_from->peer)) {
        return $peer->ip unless $peer->is_hidden_addr;
    }
    return $rcvd if defined($rcvd) && $rcvd ne "\x00" x 16 && is_public_ip($rcvd);
    return "\x00" x 16;
}

sub recv_good_command {
    my $self = shift;
    my ($direction) = @_;

    $self->update(failed_connects => 0) if $direction == DIR_OUT && $self->failed_connects;
}

1;
