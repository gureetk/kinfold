-- SPDX-License-Identifier: AGPL-3.0-or-later
--
-- Schema version 15: a silence alert is sent until each phone has it, and the time the server
-- was away isn't taken for a phone's silence (API.md §8).

-- When the silence check last ran, in ms; 0 if never.
ALTER TABLE settings ADD COLUMN silences_at INTEGER NOT NULL DEFAULT 0;

-- Which of the watcher's phones and tablets have been told of the silence that is on: their
-- device IDs, each as u32 length ‖ ID. For an alert sent before this version, all of them are
-- taken to have been told, so that none of them rings again.
ALTER TABLE watches ADD COLUMN told BLOB NOT NULL DEFAULT x'';
UPDATE watches SET told = coalesce((SELECT unhex(group_concat(printf('%08x', length(d.id)) || hex(d.id), ''))
	FROM devices d WHERE d.account = watches.watcher), x'') WHERE alerted;
