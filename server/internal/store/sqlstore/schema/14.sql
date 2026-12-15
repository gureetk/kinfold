-- SPDX-License-Identifier: AGPL-3.0-or-later
--
-- Schema version 14: a device ID belongs to one account (API.md §5).

-- A removal keeps the account the log gave the device, and is read only from a registration
-- under that account. For a removal recorded before this version, that is taken to be the
-- account the device is registered under now; if it isn't registered, nobody reads the removal.
ALTER TABLE removals ADD COLUMN account BLOB;
UPDATE removals SET account = (SELECT d.account FROM devices d WHERE d.id = removals.device);

-- A device that a circle's log took out while its account stayed (REMOVE_DEVICE) is marked
-- until a log adds it again, and while it is in no circle it may only read its removal and
-- deregister itself. Removals recorded before this version don't say which entry made them,
-- so a device is marked where its account is still a member of the circle that removed it
-- (it went alone) and it hasn't been registered again since. One that was added again without
-- being registered again is marked too: that matters only once it is in no circle, and ends
-- when its account adds it to one or registers it again.
ALTER TABLE devices ADD COLUMN removed INTEGER NOT NULL DEFAULT 0;
UPDATE devices SET removed = 1 WHERE EXISTS (
	SELECT 1 FROM removals r JOIN members m ON m.circle = r.circle AND m.account = devices.account
	WHERE r.device = devices.id AND r.at >= devices.created_at);
