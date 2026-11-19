CREATE TABLE IF NOT EXISTS observations (
    day TEXT NOT NULL,
    prefix TEXT NOT NULL CHECK (length(prefix) = 12),
    reports INTEGER NOT NULL CHECK (reports > 0),
    PRIMARY KEY (day, prefix)
);
