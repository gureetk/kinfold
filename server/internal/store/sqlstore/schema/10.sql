-- SPDX-License-Identifier: AGPL-3.0-or-later
--
-- Schema version 10: stored objects (API.md §17).

CREATE TABLE objects (
	circle   BLOB NOT NULL,
	id       BLOB NOT NULL,
	rev      INTEGER NOT NULL,
	raw      BLOB,             -- the latest revision; NULL once cleared (§15)
	owner    BLOB NOT NULL,    -- the account it belongs to
	author   BLOB NOT NULL,    -- the device that wrote the latest revision
	seq      INTEGER NOT NULL, -- when it last changed, for the listing's cursor
	orphaned INTEGER NOT NULL, -- when its author stopped being a receiving device; 0 if not
	PRIMARY KEY (circle, id)
) STRICT, WITHOUT ROWID;
CREATE UNIQUE INDEX objects_seq ON objects (seq);
CREATE INDEX objects_listing ON objects (circle, seq);
CREATE INDEX objects_owner ON objects (circle, owner);
CREATE INDEX objects_author ON objects (circle, author);
CREATE INDEX objects_orphaned ON objects (orphaned) WHERE orphaned > 0;
