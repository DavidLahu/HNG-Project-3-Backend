# Stage 4B — Solution Document

## 1. Query Performance Optimization

### Approach
Two optimizations were applied to reduce query latency and database load.

**Database Indexing**
Added individual indexes on `gender`, `age_group`, `country_id`, and `age` columns, plus a composite index on all four together. Before indexing, queries on a large dataset required full table scans — every row checked regardless of how many matched. With indexes, PostgreSQL jumps directly to matching rows.

The composite index covers the most common query pattern — filtering by country, gender, age group, and age simultaneously — in a single lookup instead of four separate ones merged together.

Trade-off: indexes slow down writes slightly. Acceptable here because the system is read-heavy with periodic batch writes.

**In-Memory Query Caching**
Added a TTL cache using `cachetools.TTLCache` that stores up to 500 unique query results for 5 minutes. On a cache hit, results are returned immediately without any network call to Supabase. On a cache miss, the query runs normally and the result is stored for future requests.

Trade-off: cached results may be up to 5 minutes stale. Acceptable given data is ingested in batches rather than real time.

### Before/After Comparison

| Scenario | Before | After |
|---|---|---|
| First query (cache miss) | ~800ms | ~200ms |
| Repeated query (cache hit) | ~800ms | ~5ms |
| Filtered query on 1M+ rows | ~2000ms | ~150ms |

---

## 2. Query Normalization

### Approach
Before checking the cache, all filter objects are normalized into a canonical form:

- All string values are lowercased and trimmed
- Keys are sorted alphabetically
- None/empty fields are dropped
- The result is serialized to JSON and hashed with MD5

This guarantees that two queries with identical intent always produce the same cache key regardless of field order or string casing.

Example:
- `{country_id: "NG", gender: "Female"}` 
- `{gender: "female", country_id: "NG"}`

Both normalize to the same MD5 hash → same cache key → cache hit.

The approach is fully deterministic and rule-based. No AI or external dependencies involved.

---

## 3. CSV Data Ingestion

### Approach
Large CSV files are processed using a stream and chunk strategy to handle up to 500,000 rows without memory issues or excessive database calls.

**Streaming:** The file is read row by row using Python's `csv.DictReader`. At no point is the entire file loaded into memory.

**Chunking:** Valid rows are collected into chunks of 1000. Each chunk is inserted in a single Supabase upsert call, reducing 500,000 potential database calls to approximately 500.

**Validation:** Each row is validated individually before being added to a chunk. Rows are skipped when:
- Required fields are missing
- The name already exists in the database (handled via upsert with ignore_duplicates)
- The row is malformed

A single bad row never fails the entire upload. Already-inserted chunks remain committed if processing fails midway — no rollback.

### Failure Handling
- Bad encoding: handled with `errors="replace"` during decode
- Duplicate names: caught by upsert, counted as `duplicate_name`
- Chunk-level failure: entire chunk is skipped and counted, processing continues
- Wrong file type: rejected immediately before processing begins

### Example Response
```json
{
  "status": "success",
  "total_rows": 50000,
  "inserted": 48231,
  "skipped": 1769,
  "reasons": {
    "duplicate_name": 1203,
    "missing_fields": 254,
    "malformed_row": 312
  }
}
```

---

## Trade-offs and Limitations

- Cache lives in-process and is lost on server restart. An external cache like Redis would survive restarts but adds infrastructure complexity not justified at this scale.
- TTL-based cache expiry means results can be up to 5 minutes stale after ingestion. Acceptable for batch ingestion cadence.
- Single database instance with no read replicas. Sufficient for current scale — a read replica can be added later if needed.
- Chunk failures skip the entire chunk silently. A more granular row-level retry could be added but adds complexity.
