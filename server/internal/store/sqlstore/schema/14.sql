-- SPDX-License-Identifier: AGPL-3.0-or-later
--
-- Schema version 14: a device ID belongs to one account (API.md §5).

-- A removal keeps the account the log gave the device, and is read only from a registration
-- under that account. For a removal recorded before this version, that is taken to be the
-- account the device is registered under now; if it isn't registered, nobody reads the removal.
ALTER TABLE removals ADD COLUMN account BLOB;
UPDATE removals SET account = (SELECT d.account FROM devices d WHERE d.id = removals.device);

-- A device that another device of its account takes out of a circle (REMOVE_DEVICE) is
-- marked until one adds it to a circle again, and until then it may only read its removal
-- and deregister itself. A removal recorded before this version doesn't say who wrote its
-- entry, so it marks nothing: such a device stays as it was until a phone of its account
-- deregisters it.
ALTER TABLE devices ADD COLUMN removed INTEGER NOT NULL DEFAULT 0;
