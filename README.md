# MCP Sentinel

**Evidence-Aware Security Intelligence for Third-Party MCP Servers**  
UNC Charlotte · College of Computing and Informatics · Databases and Cloud for AI · Fall 2026

## 1. Project Overview

MCP Sentinel helps developers, security analysts and IT teams evaluate third-party Model Context Protocol (MCP) servers before adoption. Security evidence is scattered across registries, repositories, package ecosystems and advisory databases. Our application brings that information together, making known vulnerabilities and gaps in assessment coverage visible in one place.

Users can search servers, inspect declared packages and dependencies, compare up to four servers, download review checklists and software bills of materials (SBOMs), and ask an AI assistant questions backed by stored evidence. **Missing evidence is not evidence of safety.** The system supports human review rather than automatically approving servers.

**Team 2:** Sana Shaik, Sahir Shaik, Shreem Dixit and Dias Utebekov.

## 2. System Architecture

```mermaid
flowchart LR
    A[Registry and security sources] --> B[Saved exports and ingestion]
    B --> C[(PostgreSQL 17 + pgvector)]
    C --> D[SQL views and evidence index]
    D --> E[FastAPI backend]
    E <--> F[OpenAI embeddings and LLM]
    E --> G[Streamlit UI]
    C --> H[Read-only Spark exports]
    H --> I[Bronze Parquet]
    I --> J[Silver typed data]
    J --> K[Gold server-version features]
    K --> L[Spark SQL reports]
    K --> M[K-Means clustering]
```

See the [final architecture details](docs/ARCHITECTURE.md) for services, ports, data flow and trust boundaries. Docker Compose connects the database, backend and frontend. The operational application uses PostgreSQL for structured queries and evidence retrieval. Spark runs as a separate batch analytics path, preserving raw exports in Bronze, standardizing records in Silver and generating analysis-ready features in Gold without modifying the operational database.

## 3. Data and Database

PostgreSQL was selected for relational integrity, joins, reproducible SQL queries and support for pgvector semantic retrieval. Keeping structured evidence and embeddings in one database simplifies deployment. The schema contains 24 tables and five views, with pgvector and pg_trgm extensions.

| Data source | Purpose |
|---|---|
| [Official MCP Registry](https://registry.modelcontextprotocol.io) | Server identities, versions, declarations and endpoints |
| [GitHub](https://docs.github.com/en/rest), [npm](https://www.npmjs.com), [PyPI](https://pypi.org) | Repository and package metadata |
| [deps.dev](https://deps.dev) | Dependencies and provenance |
| [OSV](https://osv.dev), [GitHub Advisory Database](https://github.com/advisories), [CVE.org](https://www.cve.org) | Vulnerabilities and advisory identifiers |
| [NVD](https://nvd.nist.gov), [EPSS](https://www.first.org/epss), [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Severity, exploit probability and known exploitation evidence |
| [Agora](https://openforallofus.com/data), [PolicyLayer](https://huggingface.co/datasets/PolicyLayer/mcp-server-catalogue), [ToolHive](https://github.com/stacklok/toolhive-catalog) | Endpoint and tool metadata |

Conceptual model: server identities connect to versions, package declarations, repositories, endpoints and tools. Package versions connect to dependency records and advisories; findings and assessment records preserve evidence and coverage. AI chunks store text, embeddings and provenance. See [database schema](database/schema/) and [project report](docs/PROJECT_REPORT.md) for the physical model.

The full snapshot contains 50,019 registry records (48,673 non-deleted), 16,514 servers with completed package checks, 19,406 findings on 6,048 servers, 2,158,770 dependency links and 317,347 coverage records. The registry snapshot is dated October 23, 2026; package lookups ran November 14, 2026.

Source terms apply: deps.dev, Agora and PolicyLayer use CC BY 4.0; OSV records retain upstream licensing; ToolHive uses Apache-2.0; CVE records follow CVE Terms of Use and are © The MITRE Corporation. GitHub and package registries retain their respective terms. NVD data is US government work; EPSS requires attribution; CISA KEV is CC0. Sources without redistribution permission were excluded. This product uses NVD API data but is not endorsed or certified by NVD.

## 4. AI Integration

The assistant uses retrieval-augmented generation (RAG) with OpenAI `gpt-4.1-mini` (benchmark model) and `text-embedding-3-small` embeddings (512 dimensions). PostgreSQL stores 55,477 evidence chunks. Retrieval combines vector similarity, full-text search and exact server/advisory identifiers. Live SQL supplies inventory counts and rankings rather than counting a small retrieval sample.

Responses include numbered sources; citation IDs are validated against retrieved records. Missing named servers and unsupported questions receive insufficient-evidence responses. The system distinguishes unknown, not assessed, not applicable and checked with no findings. Citation validation does not guarantee every sentence is correct. Questions and retrieved public records are sent to OpenAI; credentials stay in the backend.

Spark ML uses K-Means to group assessed server versions by metadata and assessment features. Clusters are exploratory patterns, not safety labels or predictions of compromise.

## 5. Evaluation and Results

The following are documented team results, not new tests performed for this README.

| Evaluation | Reported result |
|---|---|
| Database validation | 42/42 checks passed |
| Automated tests | 108 passed in the project report, including browser and Spark tests |
| AI benchmark | 84/84 passes across 28 questions and three runs |
| Original AI evaluation, final code | 31/31 with retrieval for each prompt; 2/31 without retrieval |
| Concurrent search | 60/60 requests succeeded; slowest 0.66 s |
| Search page latency | 0.55 s before optimization; 0.10 s after |
| Spark Gold output | 50,019 server-version records |
| K-Means | 3 clusters; 13,283 training / 3,231 test records; test silhouette approximately 0.71 (poster: 0.714) |
| Full AI index | 55,477 chunks; unchanged rerun sent zero chunks for embedding |
| Database restore | Approximately 3 minutes; validation passed |

Initial AI tests incorrectly treated retrieved samples as the whole database, and concurrent search requests sometimes returned HTTP 503. Live SQL statistics, exact identifier retrieval and query optimization addressed these issues. The benchmark measures a fixed set of questions, not universal AI accuracy; clustering does not establish security risk.

Evidence: [project report](docs/PROJECT_REPORT.md), [AI evaluation](docs/AI_EVALUATION.json), [benchmark results](docs/benchmark/), [screenshots](docs/screenshots/).

## 6. Setup and Deployment

**Requirements:** Git, Docker Desktop or Docker Engine with Compose v2. Windows users should run shell scripts in Git Bash or WSL. An OpenAI API key is required only for the AI assistant and live AI evaluation.

### Full database (recommended)

```bash
git clone https://github.com/vokebetu/MCP-Sentinel.git
cd MCP-Sentinel
cp .env.example .env
```

Edit `.env`: replace `replace-with-a-local-password` with a local password and optionally set `OPENAI_API_KEY`. Never commit `.env` or credentials.

```bash
docker compose build
./scripts/restore_database.sh data/dump/mcp_sentinel.dump
docker compose up -d --wait
docker compose run --rm importer validate
```

Open **http://localhost:8501**. The restore script loads the data and AI-index dumps and checks their checksums. Without an OpenAI key, all pages except the AI assistant work. The restored database occupies approximately 1.1 GB.

### Smaller demo dataset (alternative)

On a fresh installation with an empty database:

```bash
docker compose up --build -d
docker compose ps
docker compose run --rm importer seed
# Optional, requires an OpenAI key:
docker compose exec backend python -m app.ai index
```

The demo contains 131 servers. To import the full bundle instead of restoring the dump, use `docker compose run --rm importer full`, then rebuild the AI index with the command above.

### Analytics and validation

```bash
docker compose run --rm analytics
docker compose run --rm --entrypoint python analytics -m pytest -q tests/test_analytics.py
# With the application running and an OpenAI key:
./scripts/run_benchmark.sh run --repeat 3
```

Analytics outputs are written to `data/analytics/output/`; benchmark results are saved in `docs/benchmark/results/` and `docs/benchmark/history.csv`.

For the full automated test suite:

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/python -m playwright install chromium
docker compose build db
docker run -d --name mcp-sentinel-testdb -e POSTGRES_USER=sentinel -e POSTGRES_PASSWORD=test -p 127.0.0.1:55432:5432 mcp-sentinel-db:pg17-vector
TEST_DATABASE_ADMIN_URL="postgresql://sentinel:test@localhost:55432/postgres" .venv/bin/python -m pytest -q
docker rm -f mcp-sentinel-testdb
```

Browser tests require the running frontend; live AI browser tests additionally require `RUN_LIVE_AI_TESTS=1`, an API key and the index. The password above is for a disposable local test database only.

### Maintenance

- Restart: `docker compose up -d --wait`.
- Stop without deleting data: `docker compose stop`.
- Update after pulling changes: `docker compose up -d --build --wait`, then `docker compose run --rm importer migrate`.
- Restore a newer dump with `--replace` only when intending to replace existing data.
- `docker compose down -v` deletes stored data; use with care.

See [DEPLOYMENT.md](DEPLOYMENT.md) for detailed settings, backup, restoration and troubleshooting.

| Repository path | Contents |
|---|---|
| `backend/`, `frontend/` | FastAPI and Streamlit application |
| `database/` | Schema, views and SQL queries |
| `scripts/` | Import, validation, backup and restoration |
| `analytics/` | Spark pipeline, SQL reports and clustering |
| `data/` | Demo, full bundle, dumps and research data |
| `tests/` | Automated tests |
| `docs/` | Design, sprint documentation, evaluation and screenshots |
| `presentation/` | [Final showcase poster](presentation/Team2_Poster.pdf) |

## 7. Limitations and Future Work

The dataset is a dated snapshot, not live security monitoring. Package checks cover exact npm, PyPI, NuGet and Cargo versions; Docker images and MCPB files are not covered. Remote endpoints are not actively contacted or scanned. Tool metadata and provenance are incomplete, and AI answers can still be incorrect despite citation checks.

Reviewer feedback about bank third-party risk requirements prompted an implemented per-server review checklist and SBOM download. Future work includes incremental registry and advisory updates, wider ecosystem coverage, authorized endpoint checks, user studies, authentication, monitoring and production runtime controls. Human approval remains necessary.

## 8. Team Contributions

- **Sana Shaik:** Security research, data-source evaluation, data modeling and project documentation; showcase presentation preparation.
- **Sahir Shaik:** Project development and showcase collaboration.
- **Shreem Dixit:** System architecture planning, database technology evaluation, technical documentation and showcase presentation preparation; explained the system data flow and enterprise security use case.
- **Dias Utebekov:** Core implementation and project integration.

Individual implementation details should be confirmed against team task records and Git history before tagging the final release. See [commit history](https://github.com/vokebetu/MCP-Sentinel/commits/main/) for repository activity.
