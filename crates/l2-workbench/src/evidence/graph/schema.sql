CREATE TABLE manifest(
    id INTEGER PRIMARY KEY CHECK(id=1),
    body BLOB NOT NULL CHECK(length(body)<=4096),
    digest TEXT NOT NULL CHECK(length(digest)=64)
) STRICT;

CREATE TABLE blobs(
    ordinal INTEGER PRIMARY KEY CHECK(ordinal>0),
    id TEXT NOT NULL UNIQUE,
    size INTEGER NOT NULL CHECK(size>=0)
) STRICT;
CREATE TABLE chunks(
    blob INTEGER NOT NULL REFERENCES blobs,
    part INTEGER NOT NULL CHECK(part>=0),
    content BLOB NOT NULL CHECK(length(content) BETWEEN 1 AND 65536),
    digest BLOB NOT NULL CHECK(length(digest)=32),
    PRIMARY KEY(blob, part)
) WITHOUT ROWID, STRICT;
CREATE TABLE sources(
    ordinal INTEGER PRIMARY KEY CHECK(ordinal>0),
    id TEXT NOT NULL UNIQUE,
    length BLOB NOT NULL CHECK(length(length)=8),
    body BLOB NOT NULL,
    blob TEXT REFERENCES blobs(id)
) STRICT;
CREATE INDEX source_blob ON sources(blob) WHERE blob IS NOT NULL;
CREATE TABLE nodes(
    id INTEGER PRIMARY KEY CHECK(id>0),
    body BLOB NOT NULL,
    blob TEXT REFERENCES blobs(id)
) STRICT;
CREATE INDEX node_blob ON nodes(blob) WHERE blob IS NOT NULL;
-- Packet identifiers retain the full unsigned domain
CREATE TABLE packets(
    source TEXT NOT NULL REFERENCES sources(id),
    packet BLOB NOT NULL CHECK(length(packet)=8),
    node INTEGER NOT NULL REFERENCES nodes,
    PRIMARY KEY(source,packet,node)
) WITHOUT ROWID, STRICT;
CREATE TABLE limitations(ordinal INTEGER PRIMARY KEY CHECK(ordinal>0), text TEXT NOT NULL) STRICT;

-- Binding bases and member positions produce stable, one-based edge ordinals
CREATE TABLE descriptions(id INTEGER PRIMARY KEY, body BLOB NOT NULL UNIQUE) STRICT;
CREATE TABLE origin_sets(id INTEGER PRIMARY KEY, digest BLOB NOT NULL UNIQUE) STRICT;
CREATE TABLE members(
    list INTEGER NOT NULL REFERENCES origin_sets,
    position INTEGER NOT NULL CHECK(position BETWEEN 0 AND 1023),
    node INTEGER NOT NULL REFERENCES nodes,
    PRIMARY KEY(list,position)
) WITHOUT ROWID, STRICT;
CREATE INDEX member_lookup ON members(node,list,position);
CREATE TABLE bindings(
    base INTEGER PRIMARY KEY CHECK(base>0),
    anchor INTEGER NOT NULL REFERENCES nodes,
    incoming INTEGER NOT NULL CHECK(incoming IN (0,1)),
    list INTEGER NOT NULL REFERENCES origin_sets,
    description INTEGER NOT NULL REFERENCES descriptions
) STRICT;
CREATE INDEX anchor_lookup ON bindings(anchor,incoming,base);
CREATE INDEX origin_lookup ON bindings(list,incoming,base);

-- Older graphs keep every node inline and never query this table
CREATE TABLE node_ranges(
    node INTEGER NOT NULL REFERENCES nodes,
    part INTEGER NOT NULL CHECK(part>=0),
    body BLOB NOT NULL,
    PRIMARY KEY(node, part)
) WITHOUT ROWID, STRICT;
