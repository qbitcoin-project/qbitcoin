#! /usr/bin/env perl
use warnings;
use strict;

use FindBin '$Bin';
use lib "$Bin/../lib";

use Test::More;

use QBitcoin::Config;
use QBitcoin::Crypto qw(hash160 hash256 sha256);
use QBitcoin::Script::OpCodes qw(:OPCODES);
use QBitcoin::Script qw(script_eval op_pushdata);

$config->{debug} = 0;

# OP_MASTVERIFY takes the hash of the leaf made by the script. Whatever hash the script uses,
# an inner node of the tree must not pass for a leaf, nor a leaf for an inner node
my %LEAF_OP = (
    HASH256          => OP_HASH256,
    SHA256           => OP_SHA256,
    "SHA256 HASH256" => OP_SHA256 . OP_HASH256,
    "no hash"        => "", # the leaf is 32 bytes of data and not a script
);
my %LEAF_HASH = (
    HASH256          => sub { hash256($_[0]) },
    SHA256           => sub { sha256($_[0]) },
    "SHA256 HASH256" => sub { hash256(sha256($_[0])) },
    "no hash"        => sub { $_[0] },
);
# What an attacker can give as a leaf, made of the data L . R of an inner node
my %FAKE_LEAF = (
    "L.R"          => sub { $_[0] },
    "sha256(L.R)"  => sub { sha256($_[0]) },
    "hash256(L.R)" => sub { hash256($_[0]) },
    "L"            => sub { substr($_[0], 0, 32) },
    "R"            => sub { substr($_[0], 32) },
);

sub leaf_node {
    my ($type, $leaf) = @_;
    return hash256($LEAF_HASH{$type}->($leaf));
}

sub node_data {
    my ($node1, $node2) = @_;
    return $node1 lt $node2 ? $node1 . $node2 : $node2 . $node1;
}

# siglist: leaf, path
sub is_leaf {
    my ($type, $root, $leaf, $path) = @_;
    # the padding is for the budget: here only the hashes are checked
    my $script = OP_DROP . OP_SWAP . $LEAF_OP{$type} . OP_SWAP . op_pushdata($root) . OP_MASTVERIFY . OP_1;
    return script_eval([$leaf, $path, "\x00" x 100], $script, "", 0);
}

# siglist: args, leaf, path
sub spend {
    my ($type, $root, @siglist) = @_;
    my $script = OP_OVER . $LEAF_OP{$type} . OP_SWAP . op_pushdata($root) . OP_MASTVERIFY . OP_EXEC;
    return script_eval(\@siglist, $script, "", 0);
}

# The leaf can be spent only with the secret
sub locked_leaf {
    my ($secret) = @_;
    return OP_HASH160 . op_pushdata(hash160($secret)) . OP_EQUAL;
}

foreach my $type (sort keys %LEAF_OP) {
    my @leaf = map { $type eq "no hash" ? sha256("data $_") : locked_leaf("secret $_") } 1 .. 4;
    my @leaf_node = map { leaf_node($type, $_) } @leaf;
    my @node_data = (node_data(@leaf_node[0,1]), node_data(@leaf_node[2,3]));
    my @node = map { hash256($_) } @node_data;
    my $root_data = node_data(@node);
    my $root = hash256($root_data);
    ok(is_leaf($type, $root, $leaf[0], $leaf_node[1] . $node[1]), "$type: leaf");
    ok(is_leaf($type, $root, $leaf[3], $leaf_node[2] . $node[0]), "$type: another leaf");
    ok(is_leaf($type, $leaf_node[0], $leaf[0], ""), "$type: the only leaf of a tree");
    ok(!is_leaf($type, $root, locked_leaf("other"), $leaf_node[1] . $node[1]), "$type: not a leaf of the tree");
    foreach my $fake (sort keys %FAKE_LEAF) {
        ok(!is_leaf($type, $root, $FAKE_LEAF{$fake}->($node_data[0]), $node[1]), "$type: $fake of an inner node is not a leaf");
        ok(!is_leaf($type, $root, $FAKE_LEAF{$fake}->($root_data), ""), "$type: $fake of the root is not a leaf");
    }
}

foreach my $type ("HASH256", "SHA256") {
    my $leaf = locked_leaf("secret");
    my $other_node = leaf_node($type, locked_leaf("other"));
    my $root = hash256(node_data(leaf_node($type, $leaf), $other_node));
    ok(spend($type, $root, "secret", $leaf, $other_node), "$type: leaf with its secret");
    ok(!spend($type, $root, "wrong", $leaf, $other_node), "$type: leaf with a wrong secret");

    # The other direction: a leaf of 64 bytes which looks like a usual script with a constant,
    # but the constant is the node of a hidden script, as if the leaf was the inner node above it
    my ($hidden, $hidden_node);
    my $nonce = 0;
    do {
        $hidden = op_pushdata("hidden " . $nonce++) . OP_DROP . OP_1;
        $hidden_node = leaf_node($type, $hidden);
    } while ($hidden_node lt OP_NOP1); # the nodes are sorted
    my $head = OP_DUP . OP_HASH160 . op_pushdata(hash160("key")) . OP_EQUALVERIFY . OP_CHECKSIGVERIFY . (OP_NOP1 x 6);
    $leaf = $head . op_pushdata($hidden_node);
    is(length($leaf), 64, "$type: visible leaf is 64 bytes long");
    $root = hash256(node_data(leaf_node($type, $leaf), $other_node));
    ok(!spend($type, $root, $hidden, substr($leaf, 0, 32) . $other_node), "$type: script hidden in a leaf is not executed");

    # The hash of the leaf hash is paid, and the budget is enough for the leaf which uses all of its bytes
    foreach my $len (1, 32, 64, 5000) {
        $leaf = (OP_NOP1 x ($len - 1)) . OP_1;
        $root = hash256(node_data(leaf_node($type, $leaf), $other_node));
        ok(spend($type, $root, $leaf, $other_node), "$type: leaf of $len commands is within the budget");
    }
}

done_testing();
