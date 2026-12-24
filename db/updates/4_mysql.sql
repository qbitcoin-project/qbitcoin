-- A btc block has room for a transaction with more than 65535 outputs (about 111 thousand
-- outputs of 9 bytes), so the number of the btc output of an upgrade does not fit 16 bits.
-- The record of an upgrade with such a number could not be stored.
ALTER TABLE `coinbase` MODIFY btc_out_num int unsigned NOT NULL;
