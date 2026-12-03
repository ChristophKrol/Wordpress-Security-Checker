# VulLink-Checker (Check API)

HTTP API that receives a WordPress inventory (`vullink-inventory/1`, as produced by VulLink-Collector or the
future site plugin) and returns its vulnerabilities and configuration findings (`vullink-check/1`). It is the
server side for the MainWP add-on: the Dashboard collects inventories from its sites and sends them here.

It reuses the crawler package (`wpcrawler`) for validation, matching and the configuration ruleset, and
reads Neo4j directly (read transactions only).

```
MainWP Dashboard add-on  --HTTPS + token-->  POST /v1/check  -->  matching + ruleset  -->  Neo4j
                         <--  vullink-check/1 result  --
```

## Endpoints

| Method | Path | Auth | Purpose |
|---|---|---|---|
| GET | `/v1/health` | none | liveness (`{"status": "ok"}`, reveals nothing else) |
| GET | `/v1/status` | token | version, number of rules, data sources with their last sync |
| POST | `/v1/check` | token | body: inventory JSON; response: check result |

Authentication: `Authorization: Bearer <token>`. Errors: `401` bad token, `413` too large, `415` not JSON,
`422` not an inventory, `429` rate limit (`Retry-After`), `503` busy or database down (`Retry-After`).

### Result (`vullink-check/1`)

```json
{
  "schema": "vullink-check/1",
  "checkedAt": "2026-12-03T11:16:29+00:00",
  "site": {"url": "https://example.com"},
  "summary": {
    "components": 12, "vulnerableComponents": 6,
    "vulnerabilities": {"critical": 3, "high": 11, "medium": 64, "low": 7, "unknown": 1},
    "activelyExploited": 5, "findings": {"high": 0, "medium": 3, "low": 3, "info": 2},
    "rulesChecked": 18, "rulesUnchecked": 14
  },
  "components": [
    {"type": "library", "slug": "js:jquery", "version": "1.12.4", "in": ["plugin:x"], "upgradeTo": "3.5.0",
     "vulnerabilities": [{"id": "CVE-2020-11023", "status": "affected", "severity_level": "medium",
                          "cvss": 6.9, "actively_exploited": true, "upgrade_to": "3.5.0", "links": ["..."]}]}
  ],
  "findings": [{"id": "file-edit-enabled", "severity": "low", "title": "...", "location": "...", "fix": "..."}],
  "rulesUnchecked": ["no-hsts", "..."],
  "dataSources": [{"name": "nvd", "lastSync": "..."}, {"name": "wordfence", "lastSync": "..."}],
  "errors": []
}
```

`severity_level` puts all sources on one scale (CVSS score, else the source's rating). Vulnerability
`status` is `affected`, `unknown_version` or `no_version_data` (see the crawler README). The response does not
echo the inventory's environment data (admin names, paths, packages).

## Run

```bash
# Docker (from the repository root): bound to 127.0.0.1:8002
docker compose up -d checker

# or locally
cd VulLink-Checker
python3 -m venv .venv && .venv/bin/pip install -U pip && .venv/bin/pip install -e ../VulLink-Crawler -e ".[dev]"
.venv/bin/vullink-checker serve            # 127.0.0.1:8002, Neo4j settings from the repo-root .env
```

### Tokens

One token per client (e.g. per MainWP Dashboard). The server stores only SHA-256 hashes:

```bash
.venv/bin/vullink-checker token new dashboard-example-com
# or: docker compose run --rm checker vullink-checker token new dashboard-example-com
```

Give the printed token to the client and add the printed `name:hash` entry to `CHECKER_TOKENS` in the
repo-root `.env` (comma-separated), then restart the service. To revoke a client, remove its entry.

### Configuration (environment)

| Variable | Default | |
|---|---|---|
| `CHECKER_TOKENS` | empty (everything refused) | `name:sha256,name2:sha256` |
| `NEO4J_URI` / `NEO4J_USER` / `NEO4J_PASSWORD` | `bolt://localhost:7687`, `neo4j` | the compose service uses `bolt://neo4j:7687` |
| `CHECKER_MAX_BODY_BYTES` | 5242880 | request size limit |
| `CHECKER_MAX_COMPONENTS` | 5000 | components + libraries per inventory |
| `CHECKER_RATE_PER_MINUTE` | 30 | checks per client and minute |
| `CHECKER_MAX_CONCURRENT` | 4 | parallel checks |
| `CHECKER_RULES` | built-in | path to a custom ruleset YAML |
| `CHECKER_DOCS` | 0 | `1` enables `/docs` (OpenAPI), for development |

## Exposing it to the Dashboard

The service speaks plain HTTP and listens on localhost. Put a TLS reverse proxy in front of it and allow
only the Dashboard's IP, for example with Caddy:

```
checker.example.com {
    @dashboard remote_ip 203.0.113.10
    handle @dashboard {
        reverse_proxy 127.0.0.1:8002
    }
    respond 403
}
```

Inventories describe a site's weaknesses in detail: never expose the API without TLS, and keep the
existing VulLink backend (`/api/v1/cypher_query`, port 8001), which answers arbitrary read queries without
authentication, off the internet.

## Tests

`.venv/bin/python -m pytest` (no database needed; the graph is faked).
