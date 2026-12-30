CREATE TABLE records(
    id INTEGER PRIMARY KEY, capture TEXT NOT NULL, stage TEXT NOT NULL, status TEXT NOT NULL,
    sha256 TEXT, archive TEXT, name TEXT, reason TEXT, metadata TEXT NOT NULL, unresolved INTEGER NOT NULL
) STRICT;
CREATE INDEX by_stage ON records(stage, status);
CREATE INDEX by_status ON records(status);
CREATE INDEX by_capture ON records(capture);
CREATE INDEX by_digest ON records(sha256);
CREATE INDEX by_archive ON records(archive);
CREATE INDEX by_reason ON records(reason);
CREATE INDEX unresolved ON records(id) WHERE unresolved=1;
CREATE TABLE contents(sha256 TEXT PRIMARY KEY, body BLOB NOT NULL) STRICT;

-- Typed keys distinguish a part from its containing object even for identical bytes
CREATE TABLE producers(key TEXT, record INTEGER, PRIMARY KEY(key,record)) WITHOUT ROWID;
CREATE TABLE inputs(record INTEGER, key TEXT, PRIMARY KEY(record,key)) WITHOUT ROWID;
