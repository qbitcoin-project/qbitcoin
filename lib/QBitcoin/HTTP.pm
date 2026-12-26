package QBitcoin::HTTP;
use warnings;
use strict;

use Cpanel::JSON::XS;
use Time::HiRes;
use POSIX qw(:errno_h);
use Scalar::Util qw(weaken);
use HTTP::Request;
use QBitcoin::Const;
use QBitcoin::RPC::Const;
use QBitcoin::Log;
use QBitcoin::Accessors qw(mk_accessors);
use QBitcoin::Block;
use QBitcoin::Generate;
use QBitcoin::Fork;
use QBitcoin::ORM qw(db_alive db_failed);
use QBitcoin::IP qw(ip_str is_ip_literal host_to_ips);
use QBitcoin::Password;
use QBitcoin::Password::Throttle qw(throttle_key throttle_delay throttle_attempt throttle_failure throttle_success);

use constant ATTR => qw(
    ip
    host
    port
    addr
    state
    update_time
    connection
    id
    in_worker
    overloaded
);

mk_accessors(ATTR);

my $JSON = Cpanel::JSON::XS->new;

# Do not unpack a compressed request into more than we accept uncompressed:
# decoded_content() returns undef for such a request
$HTTP::Message::MAXIMUM_BODY_SIZE = READ_BUFFER_SIZE;

sub direction() { DIR_IN }
sub startup()   {}
sub type        { PROTOCOL2NAME->{shift->type_id} }

sub new {
    my $class = shift;
    my $args = @_ == 1 ? $_[0] : { @_ };
    weaken($args->{connection}) if $args->{connection};
    $args->{update_time} //= time();
    $args->{id} = $args->{connection}->addr . pack("v", $args->{connection}->port);
    return bless $args, $class;
}

sub receive {
    my $self = shift;
    if ($self->in_worker) {
        # The request is being processed, there is nothing more for the client to say
        $self->connection->recvbuf = "";
        return 0;
    }
    $self->update_time = time();
    $self->connection->recvbuf =~ /\n\r?\n/s
        or return 0;
    # URI->new() dies on some malformed uri, such as "geo:x" for URI before 5.40
    my $http_request = eval { HTTP::Request->parse($self->connection->recvbuf) };
    if (!$http_request) {
        Warningf("Can't parse http request from %s: %s", $self->connection->ip, $@ =~ s/\s+\z//r);
        $self->connection->recvbuf = "";
        return $self->response_error("Invalid request", ERR_INVALID_REQUEST);
    }
    my $length = $http_request->headers->content_length;
    return 0 if defined($length) && length($http_request->content) < $length;
    my $request = $self->connection->recvbuf;
    $self->connection->recvbuf = "";
    $self->{client_addr} = $self->request_client_addr($http_request);
    if ($self->overloaded) {
        # The connection is over the limit and was accepted only for this answer, see
        # QBitcoin::Network::api_connection_slot(). It is given after the request is read:
        # closing a socket with unread data may destroy the response on its way to the client
        return $self->response_overloaded;
    }
    # Broken compressed content, or it exceeds the limit
    defined($http_request->decoded_content)
        or return $self->response_error("Invalid request body", ERR_INVALID_REQUEST);
    if (!QBitcoin::Fork->is_child) {
        # In a worker the request is one the master has let through already
        my $refused = $self->check_request($http_request);
        return $refused if defined $refused;
    }
    my $read_only = $self->request_is_read_only($http_request);
    # Not all we get as uri has a path
    my $password = eval { $self->request_password($http_request) };
    if (defined($password) && !QBitcoin::Fork->is_child) {
        # Brute-force limit for the wallet password, see QBitcoin::Password::Throttle.
        # A client which is locked out is refused here, before its password is checked
        # anywhere and without disclosing whether it matches
        my $key = $self->auth_throttle_key;
        if (my $delay = throttle_delay($key)) {
            return $self->response_throttled($delay);
        }
        throttle_attempt($key);
    }
    if (!$read_only && QBitcoin::Fork->is_child) {
        # We are the worker, and all the master wants of a request which is not
        # read-only is the check of its password: the result goes with the (empty)
        # response, see QBitcoin::Fork. The request itself is never processed here
        $self->check_wallet_password($password);
        return 0;
    }
    if ($read_only || defined($password)) {
        if (QBitcoin::Fork->dispatch($self->connection, $request)) {
            # A snapshot worker processes the request, now or when one is free,
            # see relayed_response()
            $self->in_worker = 1;
            if (!$read_only) {
                # The worker only checks the password: this is the long part of the
                # request, and the main loop is not for it. Then the request is
                # processed here, see relayed_response()
                $self->{password_request} = $request;
                $self->{password_changes} = QBitcoin::Password->changes;
            }
            return 0;
        }
        # We are the worker, or there is no worker for the request (fork is disabled
        # or unavailable): process the request here
    }
    return $self->process_changing($http_request) unless $read_only;
    return $self->process_here($http_request);
}

# Process here a request which is not read-only
sub process_changing {
    my $self = shift;
    my ($http_request) = @_;
    # Whatever the request changes, the snapshots of the workers do not have it
    QBitcoin::Fork->state_changed;
    return $self->process_here($http_request);
}

sub process_here {
    my $self = shift;
    my ($http_request) = @_;
    my $res = eval { $self->process_request($http_request) };
    if ($@) {
        my $error = "$@";
        $error =~ s/\s+$//s;
        if (!QBitcoin::Fork->is_child && !db_alive()) {
            Critf("Database connection is lost, exiting: %s", $error);
            die "$error\n";
        }
        Errf("process_http exception: %s", $error);
        # A worker does not serve the next request after an exception, the cause
        # may be its database connection
        QBitcoin::Fork->request_failed if QBitcoin::Fork->is_child;
        $self->response_error("Internal error", ERR_INTERNAL_ERROR);
        $res = -1;
    }
    elsif (!QBitcoin::Fork->is_child && defined(my $db_error = db_failed())) {
        Critf("Database connection is broken, exiting: %s", $db_error);
        die "$db_error\n";
    }
    return $res;
}

# Requests which do not modify in-memory or database state may be processed
# by a forked snapshot worker in parallel with the main loop; see QBitcoin::Fork.
# Overridden in QBitcoin::REST and QBitcoin::RPC.
sub request_is_read_only { 0 }

# The checks of the request which do not depend on what it asks for. They are made
# before its wallet password is checked, so a request refused here is not an attempt
# to guess the password. Returns undef if the request is accepted, or the result of
# the (already sent) error response. Overridden in QBitcoin::REST and QBitcoin::RPC.
sub check_request { undef }

# The wallet password which the request presents and which is to be checked for it,
# undef if there is no such. Overridden in QBitcoin::REST and QBitcoin::RPC.
sub request_password { undef }

# The response of the snapshot worker to the request of this client; $password_ok is
# the result of the wallet password check if the worker has made one
sub relayed_response {
    my $self = shift;
    my ($response, $password_ok) = @_;
    $self->in_worker = 0;
    $self->update_time = time(); # the time to take the response is counted from now
    if (defined(my $request = $self->{password_request})) {
        # The worker has checked the password and nothing more, see receive().
        # If the password was changed meanwhile, it was a check of another password
        undef $password_ok if $self->{password_changes} != QBitcoin::Password->changes;
        return $self->process_relayed_here($request, $password_ok);
    }
    length($response)
        or return $self->connection->disconnect();
    return $self->send($response);
}

# The snapshot worker has died while it was processing the request of this client
sub relay_failed {
    my $self = shift;
    $self->in_worker = 0;
    $self->update_time = time();
    delete @$self{qw(password_request password_changes)};
    return $self->response_error("Internal error", ERR_INTERNAL_ERROR);
}

# The request waited for a snapshot worker, but none is left and none can be started
sub relay_unavailable {
    my $self = shift;
    my ($request) = @_;
    $self->in_worker = 0;
    $self->update_time = time();
    return $self->process_relayed_here($request);
}

# Process here the request which was given to a worker: the worker has only checked
# its wallet password, or there was no worker
sub process_relayed_here {
    my $self = shift;
    my ($request, $password_ok) = @_;
    my $http_request = HTTP::Request->parse($request);
    my $connection = $self->connection;
    # Not read-only: it was given to a worker for the check of the password only
    my $changing = defined(delete $self->{password_request});
    delete $self->{password_changes};
    my $res;
    if ($changing) {
        # The result of the worker, for check_wallet_password()
        local $self->{password_checked} = [ eval { $self->request_password($http_request) } // "", $password_ok ]
            if defined $password_ok;
        $res = $self->process_changing($http_request);
    }
    else {
        $res = $self->process_here($http_request);
    }
    $res == 0
        or $connection->failed(); # as the main loop does after receive()
    return;
}

# The address the request has come from. A local proxy is a local client itself, and
# only it sees the address of its own client. It tells the address by X-Forwarded-For:
# the last address there is the one the proxy has seen, those before it are what its
# client has sent. The header is taken from a local client only: any other one would
# name there the address it likes
sub request_client_addr {
    my $self = shift;
    my ($http_request) = @_;
    my $addr = $self->connection->addr;
    (ip_str($addr) // "") =~ /^(?:127\.|::1\z)/
        or return $addr;
    my ($client) = ($http_request->header('X-Forwarded-For') // "") =~ /([^,\s]+)\s*\z/
        or return $addr;
    # A literal is not resolved, and a name is not an address the proxy has seen
    is_ip_literal($client)
        or return $addr;
    my ($client_addr) = host_to_ips($client);
    return $client_addr // $addr;
}

# The address of the client of the request being processed, see request_client_addr()
sub client_addr { $_[0]->{client_addr} // $_[0]->connection->addr } # binary packed ipv6
sub client_ip   { ip_str($_[0]->client_addr) // $_[0]->connection->ip }

# The counter of failed wallet password attempts this client belongs to: the counters
# of RPC and REST are separate (the clients of a local proxy to REST do not lock out
# the local RPC clients), within the protocol the key is the client address
sub auth_throttle_key {
    my $self = shift;
    return pack("C", $self->type_id) . throttle_key($self->client_addr);
}

# Is it the wallet password? This is the only place where a password presented by
# a request is checked, and where the result is counted for the brute-force limit.
# The limit itself is applied before, see receive()
sub check_wallet_password {
    my $self = shift;
    my ($password) = @_;
    # An empty password cannot be set, so it is no attempt to guess
    defined($password) && length($password)
        or return 0;
    if (my $checked = $self->{password_checked}) {
        # A worker has checked it for this request, and the master has counted the
        # result already, see QBitcoin::Fork
        return $checked->[1] if $checked->[0] eq $password;
    }
    my $ok = QBitcoin::Password->check_password($password);
    if (QBitcoin::Fork->is_child) {
        # The counters are in the master: it gets the result with the response
        QBitcoin::Fork->password_checked($ok);
    }
    elsif ($ok) {
        throttle_success($self->auth_throttle_key);
    }
    else {
        throttle_failure($self->auth_throttle_key, $self->client_ip);
    }
    return $ok;
}

sub send {
    my $self = shift;
    my ($data) = @_;

    if ($self->connection->sendbuf eq '' && $self->connection->socket) {
        # Non-blocking socket in the main process: the part which does not fit into the
        # kernel buffer at once is kept in sendbuf and sent from the main loop.
        # In a snapshot worker there is no socket, the response is collected in sendbuf
        my $n = syswrite($self->connection->socket, $data);
        if (!defined($n)) {
            if ($! != EAGAIN && $! != EWOULDBLOCK) {
                Warningf("Error write to socket: %s", $!);
                return -1;
            }
        }
        elsif ($n > 0) {
            if ($n < length($data)) {
                substr($data, 0, $n, "");
            }
            else {
                $self->connection->disconnect();
                return 0;
            }
        }
        $self->connection->sendbuf = $data;
    }
    else {
        $self->connection->sendbuf .= $data;
    }
    return 0;
}

# Called from $tx->process_pending() for transactions received by "sendrawtransaction"
sub process_tx {
    my $self = shift;
    my ($tx) = @_;

    my $rc = $tx->receive();
    return $rc if !defined($rc) || $rc != 0; # propagate undef (mempool full) or error
    if (defined(my $block = QBitcoin::Block->recv_pending_tx($tx))) {
        return -1 if !ref($block);
    }
    if ($tx->fee >= 0) {
        # announce to other peers
        $tx->announce();
        # A locally-submitted paid transaction must give this node the same chance to
        # (re)stake the current slot as the announce just gave every peer
        QBitcoin::Generate->restake_for_tx($tx);
    }
    elsif (!$tx->in_blocks && !$tx->block_height) {
        Debugf("Ignore stake transactions %s not related to any known block", $tx->hash_str);
        $tx->drop();
    }
    return 0;
}

sub get_block_by_hash {
    my $self = shift;
    my ($hash) = @_;

    my $block = QBitcoin::Block->block_pool($hash) // QBitcoin::Block->find(hash => $hash);
    return $block;
}

1;
