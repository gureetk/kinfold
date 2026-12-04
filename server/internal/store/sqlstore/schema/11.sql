-- SPDX-License-Identifier: AGPL-3.0-or-later
--
-- Schema version 11: Home Assistant installs, which see only home or away, have a switch of their
-- own (API.md §16).

ALTER TABLE settings ADD COLUMN presence_devices INTEGER NOT NULL DEFAULT 0;
