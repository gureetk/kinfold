-- SPDX-License-Identifier: AGPL-3.0-or-later
--
-- Schema version 12: each envelope keeps the account that sent it and its size, so that the
-- share of each account in a circle (API.md §3) is counted without joining to devices, which
-- a device leaves when it deregisters. An envelope whose sender the server no longer holds
-- counts as its sender's own.

ALTER TABLE envelopes ADD COLUMN account BLOB;
ALTER TABLE envelopes ADD COLUMN size INTEGER;
UPDATE envelopes SET size = LENGTH(raw),
	account = COALESCE((SELECT d.account FROM devices d WHERE d.id = envelopes.sender), envelopes.sender);
-- The sweep reads sizes from these, oldest first, without the envelopes themselves.
DROP INDEX envelopes_circle;
CREATE INDEX envelopes_share ON envelopes (circle, account, seq, size);
CREATE INDEX envelopes_age ON envelopes (circle, seq, size);
