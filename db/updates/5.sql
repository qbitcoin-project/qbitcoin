-- The norm of the size which min_fee of the next block depends on, see QBitcoin::MinFee.
-- The blocks stored before get the lowest one. The column is the last one of the table:
-- sqlite can not add a not last column, and the table can not be recreated there, as the
-- transactions refer to it and would be deleted with it.
ALTER TABLE `block` ADD COLUMN norm int unsigned NOT NULL DEFAULT 65536;
-- min_fee of a block is counted by the norm of the block before it and is not stored
ALTER TABLE `block` DROP COLUMN min_fee;
