-- SPDX-License-Identifier: AGPL-3.0-or-later
--
-- Schema version 13: when repair mode began, so that the repair path takes only what the server
-- lost, which was made before then (API.md §6). A repair under way when the server is upgraded
-- is taken to have begun now: what the server lost was made before the upgrade too.

ALTER TABLE settings ADD COLUMN repair_from INTEGER NOT NULL DEFAULT 0;
UPDATE settings SET repair_from = CAST(strftime('%s', 'now') AS INTEGER) * 1000 WHERE repair_until > 0;
