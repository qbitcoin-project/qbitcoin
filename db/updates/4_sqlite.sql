-- A btc block has room for a transaction with more than 65535 outputs (about 111 thousand
-- outputs of 9 bytes), so the number of the btc output of an upgrade does not fit 16 bits.
-- sqlite does not limit the range of a number and can not change the type of a column,
-- so the table is recreated only to have the same declaration as in the schema.
CREATE TABLE `coinbase_new` (
  btc_block_height int unsigned DEFAULT NULL,
  btc_tx_num smallint unsigned DEFAULT NULL,
  btc_out_num int unsigned NOT NULL,
  btc_tx_hash binary(32) NOT NULL,
  merkle_path blob(512) NOT NULL,
  btc_tx_data longblob NOT NULL,
  value bigint unsigned NOT NULL,
  scripthash integer DEFAULT NULL,
  tx_out integer DEFAULT NULL,
  upgrade_level integer DEFAULT NULL,
  upgrade_stop smallint unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY (btc_tx_hash, btc_out_num, upgrade_stop),
  FOREIGN KEY (btc_block_height) REFERENCES `btc_block`     (height) ON DELETE CASCADE,
  FOREIGN KEY (tx_out)           REFERENCES `transaction`   (id)     ON DELETE SET NULL,
  FOREIGN KEY (scripthash)       REFERENCES `redeem_script` (id)     ON DELETE RESTRICT
);
INSERT INTO `coinbase_new` SELECT btc_block_height, btc_tx_num, btc_out_num, btc_tx_hash, merkle_path, btc_tx_data, value, scripthash, tx_out, upgrade_level, upgrade_stop FROM `coinbase`;
DROP TABLE `coinbase`;
ALTER TABLE `coinbase_new` RENAME TO `coinbase`;
CREATE INDEX `coinbase_tx_out` ON `coinbase` (tx_out);
CREATE INDEX `coinbase_btc_block_height` ON `coinbase` (btc_block_height);
