# Changes

## 0.6.6 (2027-01-01)

- OP_MASTVERIFY hashes the leaf hash once more
- Stake transaction without inputs is valid in the genesis block only
- Comments: SLASHING_WINDOW and REWARD_HALVING are in timeslots
- Compute the static part of total_coins after a restart by timeslots
- Show the hostname of a peer in the web admin, return it by REST /admin/peers

## 0.6.5 (2026-12-31)

- A btc reorg drops the unconfirmed upgrades of the reverted btc blocks and counts their confirmation time anew
- A block has no reward when its transactions pay no fee and its slot is not a forced one
- Check a received block by its header and its list of transaction hashes before anything is stored for it
- Request a pending block and its transactions from each peer which announces it
- Each peer has its own room in the pool of pending blocks, look up the transactions of a block by one query
- An incorrect pending block is an error of the peer which sent the block
- Check the bits and the time of a btc header by the rules of its blockchain
- Checkpoints for the btc blockchain
- Request the transactions of a block in the order of the block
- Do not request the inputs of a transaction received in the syncing state
- Process the commands of a connection by time slices, receive_time_slice in the config
- The reorg penalty decreases with the time of the split
- Send the stake transaction with its block, cut a batch of blocks by size
- Check the stake transaction which came with a block before the other transactions are requested
- Refuse an ambiguous REST path and extra path segments in /wallet and /admin
- nginx of the docker image sends the normalized path to the node
- Do not check min_fee below the last checkpoint
- Do not count the stop hash as a locator in the request of btc headers
- Minor code tidying
- Create the SQLite function data2int64 on each database connection
- Refuse a REST request of a method other than GET and POST
- Test of a block of two burn, downgrade or upgrade stop transactions
- The transaction below min_fee of its block is limited by MAX_EMPTY_TX_SIZE
- Calculate min_fee by the norm of the block size, with a surge rate above the norm
- Migrate database, add `norm` column to `block` table and drop `min_fee`

## 0.6.4 (2026-12-27)

- Recipient of a btc upgrade in OP_RETURN is 20 or 32 bytes
- Choose the transactions of the branch for a contest block by their locks
- Require the json content type for rpc and rest post requests, check Origin and the host name of local requests
- Check all addresses in X-Forwarded-For for a local rest request, run nginx in the docker image
- Check the length of a presented wallet password before the key derivation
- Check the wallet password of a request in one place, derive the key in a worker
- The lockout of the wallet password counts a client of a local proxy by its address in X-Forwarded-For
- Build liboqs by gcc in the docker builder
- The queue for a snapshot worker counts a client of a local proxy by its address, serve 16 rest connections
- A txo takes its redeem script only from an input which carries it
- Compute the state signature for the snapshot workers in the Fork module
- Count the altstacks of all exec levels in the limit of script elements
- The slashing ban list holds the hash of the slashing transaction by timeslot and output
- Count a lock relative to the confirmation of an input by the branch of the block
- Load outputs of an address with their data, a cut list keeps those of the largest value
- Reset a relative block height lock only for a cached transaction when the input is confirmed
- Restore the database ids of the stored transactions after a failed switch to another branch
- Rollback to a checkpoint unwinds a stored block only once and loads the new best block
- Rollback to a checkpoint unwinds the stored blocks in memory as a reorg does
- Check the type of a stake in slashing evidence before parsing it
- Limit the siglist and the redeem script of an input at parsing as in validate()
- The test of the rollback to a checkpoint keeps UPGRADE_POW of the blockchain by a flag of BlockSerialize
- A transaction sent by REST or RPC has no peer as its source
- Find the locators of a batch request by the time index
- Limit the header size, the unpacked body size and the time of an rpc or rest request
- An idle rpc or rest connection gives its place to a new one when the places are taken
- Drop the pending transactions which spend the outputs of a refused transaction
- Choose stake inputs before signing, 512 by default, without outputs of zero value
- An address named by another peer is only a candidate for a dial kept in memory
- Limit the number of records in a message with btc headers, locators or inv
- Keep a branch of a syncing peer from the cleanup only while the peer delivers
- Check a new branch before the best branch is unwound
- Choose upgrades for a block in the order of btc
- A btc output is an upgrade only if its upgraded value is positive
- A stake counts the data of the outputs it spends in its size limit
- Slashing refund keeps the data of the slashed outputs, one output for each scripthash and data
- Stake of a matured reclaim output pays to the address of the reclaim key
- Test of the slashing refund of reclaim outputs
- Reject a downgrade which spends the freeze output through the reclaim branch
- Reject a burn which spends the downgrade output through the reclaim branch
- Reject a downgrade with a btc value above the maximum

## 0.6.3 (2026-12-24)

- Estimate fee for the targets after the blocks which take the whole mempool is the rate of a paying transaction after an empty block: it does not depend on the unknown previous block
- Optional transaction size in the rest request /api/fee-estimates/<tx_size>
- Estimate fee without the transaction size is for the size by the target: 32K for the next block, 8K, 2K and 512 bytes for the next ones
- Install perl modules by cpanm in the docker builder, cpan takes about 500M of memory
- Reject a signature for a public key of another algorithm
- A schnorr signature is exactly 64 bytes: the library took the first 64 bytes of a longer one and read the memory after the end of a shorter one
- Check a signature of any length without perl warnings: an empty one in checkmultisig, the sighash byte alone, a cut ecdsa signature
- Reject an upgrade with a btc output number not below the count of the btc outputs
- Number of the btc output of an upgrade is 32-bit in the storage and in the mempool key: a btc transaction may have more than 65535 outputs, and mariadb refused such a record
- The time of a main loop pass is taken from the clock select() is limited by: time() is up to a kernel tick behind, and the loop was spinning until it caught up
- Choose the timeslot for generation by the precise clock: after a wake up at the slot start time() could show the previous slot, and no block was made in the new one
- Reject an upgrade stop with a btc input number not below the count of the btc inputs
- Reject a downgrade with a btc output number above 32 bits or not below the count of the btc outputs
- Migrate database, `coinbase`.`btc_out_num` holds a 32-bit number of the btc output

## 0.6.2 (2026-12-23)

- Install Cpanel::JSON::XS by "make installdeps", it is the module we use, not JSON::XS
- Answer a malformed http request by an error instead of an exception which stops the node, limit the size of an unpacked request body

## 0.6.1 (2026-12-22)

- Move TRUE and FALSE constants from QBitcoin::RPC::Const to QBitcoin::Utils
- Report token_supply and permissions
- Show the permissions of a token output whose attributes follow them in the unspent lists
- Do not report a token transfer as a token in the token info
- Stats for a list of addresses by one rest request /api/addresses/<list>, the balance, the received amount and the stats are calculated for all the addresses at once
- No reorg penalty for our own blocks: the penalty is calculated for the part of the branch from the fork up to the last block received from a peer
- Request blocks by locators from a peer if no block of a peer got into the best branch for 2 * FORCE_BLOCKS slots

## 0.6.0 (2026-12-15)

- Estimate the fee rate by the transaction size as min_fee of the next block with the transaction
- Count the generation delay from the end of the previous generation and skip the slot when it ended in the second half
- Choose the transactions for a block without reading the inputs of the ancestors again for each package
- SLH-DSA-SHA2-128s signature algorithm (FIPS 205)
- Estimate the fee rate by the confirmation target on the blocks built of the mempool, the economical mode counts min_fee reduction

## 0.5.1 (2026-12-13)

- Do not repeat the block generation on every main loop pass when there are no coins to stake
- Change pqclean to liboqs for Falcon512 implementation
- Do not die on leaving a branch with our block without transactions
- Keep the peer syncing while a side branch is being connected and do not repeat the request of a pending branch
- Request the best block of the peer when it does not answer the request we waited for
- Keep the peer syncing while a batch of blocks waits for the transactions requested from it
- Request the next batch of a side branch with the locators of its received part
- Find the blocks around the requested time by the time index

## 0.5.0 (2026-12-08)

- Show token permissions in transaction outputs
- Process read-only requests in reusable snapshot workers instead of a fork per request
- Exit of a retired snapshot worker wakes up the main loop: half-close its socket and reap on EOF
- No database ping on each return of a pooled connection, the keep-alive check is enough
- A snapshot worker reads the database as it was at its fork: snapshot transaction opened before the master goes on
- Idle snapshot workers are retired as soon as the master changes its state: each holds a database snapshot
- Read-only requests wait for a free snapshot worker in a queue with clients served in turn, not processed by the master
- Answer HTTP 503 to an API connection over the limit instead of closing it silently
- The nearest connection timeout limits the next select(): it was set after select() into a variable of the finished pass
- No time limit for a client whose request is processed by a snapshot worker: the main loop does not wake up for it
- Reject an rpc input which is not an object instead of an exception in its validation
- Token clawback: spend transfer outputs of a token by its permission
- Show the type of token clawback transactions and their inputs spent without a signature

## 0.4.0 (2026-11-23)

- Update test to avoid false positive on slow cpu (emulated by qemu)
- Report token_id and token_permissions in REST API transaction input (prevout)
- Reject an upgrade with a restated position or height of its btc block
- Strict condition of OP_IF and OP_NOTIF, FALSE is the empty element
- Truth of a script element is the truth of its number
- Migrate database, `downgrade`.`scriptpubkey` holds a script of any length

## 0.3 (2026-11-21)

- Skip validation of stake tx if it is not the first transaction in the block
- Allow token control not only in create token transaction
- Keep the required min_fee for a block above half the maximum size with no transaction paying it
- Add value and scripthash length of stake inputs to the slashing evidence
- Limit the number of transaction inputs to 16383
- State only unshared stake inputs in slashing evidence, verify the shared ones as the real UTXO
- Allow slashing transactions up to 7 MB
- Check the size of a slashing transaction built by the node
- Skip a slashing transaction that does not fit into the block instead of ending the block
- Reject a slashing transaction of a stake over 4 times lighter than the lightest of the last four stakes
- Hash the inputs of a transaction once for all its signatures instead of building the sign data for each input
- Change the signed data of all the sighash types but SIGHASH_ALL to one unambiguous layout with the outputs hashed once
- Sign the number of the own output with SIGHASH_SINGLE to bind the signature to its input
- Reject SIGHASH_SINGLE signature of an input without the output of its number instead of signing no outputs
- Reject the signatures of a stake transaction with a sighash type other than SIGHASH_ALL so the block is signed as a whole
- Reset the time locks set by input scripts on each check: a stake transaction is checked for each block
- Take a stake transaction only when it is delivered for a pending block, one delivery for one block
- Update test slashing-barrier.t
- Request transactions of a batch block once
- Do not request the same batch of blocks again on a block announce
- Migrate database, add `prevouts1` and `prevouts2` columns to `slashing` table

## 0.2 (2026-11-09)

- First tagged version
