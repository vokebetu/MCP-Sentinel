# MCP Sentinel — Final System Architecture

This is the architecture of the documented course implementation, not a claim of a production security deployment. See the [README](../README.md), [deployment instructions](../DEPLOYMENT.md) and [project report](PROJECT_REPORT.md).

## Operational application and RAG

```mermaid
flowchart TB
    S[Public MCP Registry, repositories, packages and advisories] --> I[Saved source exports and importer]
    I --> DB[(PostgreSQL 17 + pgvector)]
    DB --> V[SQL views, assessment states and evidence index]
    V --> API[FastAPI backend :8000 internal]
    API <-->|Embeddings and LLM calls| O[OpenAI API]
    User[Developer or security reviewer] <-->|HTTP :8501| UI[Streamlit frontend :8501 exposed]
    UI <-->|HTTP backend:8000| API
```

The Official MCP Registry anchors server identities. GitHub, package registries and vulnerability/advisory sources enrich the stored evidence. The snapshot is dated; the app does not continuously scan or certify remote MCP endpoints.

PostgreSQL stores related server, package, dependency, advisory, assessment and coverage records, as well as evidence chunks and pgvector embeddings. The backend uses SQL for exact facts and aggregate counts, and hybrid retrieval for evidence-backed AI responses. Citation identifiers are checked against retrieved sources, but a citation does not guarantee that every statement is correct. The system distinguishes **not assessed**, **not applicable**, **checked with no findings** and **unknown**.

The user interacts through Streamlit. The backend and database are internal Docker Compose services; only frontend port 8501 is published. The database persists in the named `postgres_data` volume. The OpenAI key remains in backend configuration; AI requests transmit the prompt and retrieved public evidence to OpenAI.

## Separate Spark batch analytics

```mermaid
flowchart LR
    DB[(PostgreSQL views)] -->|Read-only export| B[Bronze Parquet]
    B --> S[Silver: typed and standardized]
    S --> G[Gold: server-version features]
    G --> Q[Spark SQL reporting]
    G --> K[K-Means clustering]
```

The Spark job is a separate batch analytics path and does not modify the application database. Its K-Means groups describe similarities among evidence profiles, **not security ratings or compromise predictions**.

## Services and persistence

| Service | Purpose | Access and persistence |
|---|---|---|
| `frontend` | Streamlit web interface | Port 8501, exposed |
| `backend` | FastAPI, queries, RAG | Port 8000, internal |
| `db` | PostgreSQL 17 and pgvector | Port 5432, internal; `postgres_data` volume |
| `importer` | One-off import, validation, migration | No published port; reads checked-in data |
| `analytics` | One-off PySpark pipeline | No published port; batch outputs under `data/analytics/` |

## Evidence and project outputs

- [Database schema](../database/schema/)
- [Evaluation and benchmark results](benchmark/)
- [Project report](PROJECT_REPORT.md)
- [Showcase poster](../presentation/Team2_Poster.pdf)
- [Detailed deployment and restore instructions](../DEPLOYMENT.md)

MCP Sentinel supports an organization's human security review; it does not substitute for runtime sandboxing, authentication, network controls or formal approval.
