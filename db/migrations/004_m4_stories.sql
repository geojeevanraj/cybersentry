-- M4: Threat-intel store, correlated attack stories, and story-to-alert links.
CREATE TABLE IF NOT EXISTS intel_records (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    kind        TEXT NOT NULL CHECK (kind IN ('ip_range', 'hash', 'domain', 'host')),
    value       TEXT NOT NULL UNIQUE,
    source      TEXT NOT NULL,
    confidence  REAL NOT NULL CHECK (confidence BETWEEN 0.0 AND 1.0),
    valid_from  TIMESTAMPTZ NOT NULL DEFAULT now(),
    valid_to    TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS stories (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    story_key       TEXT NOT NULL UNIQUE,
    title           TEXT NOT NULL,
    severity        REAL NOT NULL CHECK (severity BETWEEN 0.0 AND 100.0),
    phase_map       JSONB NOT NULL DEFAULT '{}'::jsonb,
    techniques      TEXT[] NOT NULL DEFAULT '{}',
    entities        TEXT[] NOT NULL DEFAULT '{}',
    intel_hits      JSONB NOT NULL DEFAULT '[]'::jsonb,
    alert_count     INT NOT NULL DEFAULT 0,
    status          TEXT NOT NULL DEFAULT 'new'
                    CHECK (status IN ('new', 'triaging', 'ready', 'in_review', 'closed')),
    opened_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    closed_at       TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS ix_stories_severity ON stories (severity DESC, opened_at DESC);

CREATE TABLE IF NOT EXISTS story_alerts (
    story_id    UUID NOT NULL REFERENCES stories(id) ON DELETE CASCADE,
    event_ref   TEXT NOT NULL,
    step        INT NOT NULL,
    src_user    TEXT NOT NULL,
    src_comp    TEXT NOT NULL,
    dst_comp    TEXT NOT NULL,
    score       REAL NOT NULL,
    techniques  TEXT[] NOT NULL DEFAULT '{}',
    rules       TEXT[] NOT NULL DEFAULT '{}',
    PRIMARY KEY (story_id, event_ref)
);
