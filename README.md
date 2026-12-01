<p align="center">
  <a href="https://query.farm">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://query.farm/media-kit/logo/wordmark-dark.svg">
      <img src="https://query.farm/media-kit/logo/wordmark-light.svg" alt="Query.Farm" width="300">
    </picture>
  </a>
</p>

<h1 align="center">vgi-reghive</h1>

<p align="center">
  <a href="https://github.com/Query-farm/vgi-reghive/actions/workflows/ci.yml"><img src="https://github.com/Query-farm/vgi-reghive/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <a href="https://github.com/Query-farm/vgi-reghive/releases/latest"><img src="https://img.shields.io/github/v/release/Query-farm/vgi-reghive?sort=semver&color=45632F" alt="Latest release"></a>
  <a href="https://query.farm/products/orchard/connectors/reghive/"><img src="https://img.shields.io/badge/docs-Orchard-D9A441" alt="Documentation on Orchard"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="License: MIT"></a>
  <a href="https://query.farm/vgi/"><img src="https://query.farm/media-kit/shields/vgi-worker.svg" alt="vgi worker: query.farm" height="20"></a>
</p>

<p align="center"><b>vgi-reghive</b> · a <a href="https://query.farm/vgi/">VGI</a> worker by <a href="https://query.farm">Query.Farm</a></p>

A [VGI](https://query.farm) worker that parses **Windows Registry hive files** —
the on-disk `regf` format used by `SYSTEM`, `SOFTWARE`, `NTUSER.DAT`, `SAM`,
`SECURITY`, `UsrClass.dat`, and `AmCache.hve` — into typed key/value rows for
**DFIR**, directly inside DuckDB over Apache Arrow. Full key paths, value
names/types/data (`REG_SZ`/`REG_DWORD`/`REG_BINARY`/`REG_MULTI_SZ`/`REG_QWORD`/…),
per-key last-write timestamps, **transaction-log (`.LOG1`/`.LOG2`) replay** of
dirty hives, and **deleted-cell recovery** from unallocated space. Offline
forensics compute, in-engine, no agent on the host, no egress.

<p align="center">
  <a href="https://query.farm/products/orchard/connectors/reghive/">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://query.farm/media-kit/products/orchard/orchard-banner-dark.png">
      <img src="https://query.farm/media-kit/products/orchard/orchard-banner-light.png" alt="Documentation and hosting on Orchard: every function and table with runnable examples; run it yourself or let Query.Farm host it" width="640">
    </picture>
  </a>
</p>

## Quick start

```sql
SET allow_extension_repositories = 'allowed';

CREATE EXTENSION REPOSITORY IF NOT EXISTS query_farm
    WITH PREFIX 'https://duckdb-extensions.query.farm';

INSTALL vgi FROM query_farm;
LOAD vgi FROM query_farm;

ATTACH 'reghive' AS reghive (
  TYPE vgi,
  LOCATION 'github-auto://Query-farm/vgi-reghive'
);

-- List the persistence-related registry keys to triage first, with their
-- ATT&CK technique.
SELECT key_path, description, mitre_technique
FROM reghive.main.forensic_keys
WHERE category = 'Persistence'
ORDER BY key_path;

-- Count the well-known forensic keys grouped by triage category.
SELECT category, count(*) AS n
FROM reghive.main.forensic_keys
GROUP BY category
ORDER BY n DESC, category;
```

## Documentation

- **[Orchard: vgi-reghive](https://query.farm/products/orchard/connectors/reghive/)**: every function and table, with examples you can run, and setup for each way to run the worker (release binary, signed Docker image, or your own server).
- [Catalog reference](https://query.farm/products/orchard/connectors/reghive/#catalog): the full list of functions and tables with their arguments and columns.
- [Executed notebooks](notebooks/README.md): worked analyses using the published worker.
- [What is VGI?](https://query.farm/vgi/): the protocol that connects workers like this one to DuckDB.

<p align="center">
  <a href="https://query.farm/vgi/"><img src="https://query.farm/media-kit/products/vgi/vgi-logo.png" alt="VGI: Vector Gateway Interface" width="160"></a>
</p>

## License

MIT, see [LICENSE](LICENSE). Written by [Query.Farm](https://query.farm).

Copyright 2026 Query Farm LLC - https://query.farm
