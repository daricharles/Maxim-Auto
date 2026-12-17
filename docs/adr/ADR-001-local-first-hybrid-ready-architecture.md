# ADR-001: Local-First, Hybrid-Ready Architecture

**Status:** Accepted  
**Date:** 2026-12-17  

## Context

CyberSentinelAI is a desktop-first, AI-assisted security assessment and penetration-testing orchestration application (`AGENTS.md`). Security engagements involve sensitive authorization records, target configurations, raw tool outputs, and evidence artifacts that analysts need to control locally on their own workstation without mandatory cloud hosting.

Additionally, the primary development and target workstation has constrained resources (Intel Core i7-8565U 4-core/8-thread CPU, 22 GiB total RAM with ~5.7–6.4 GiB typically available, 468 GiB NVMe). Running distributed infrastructure (Redis, Celery, Kubernetes, message brokers, or multiple microservices) locally would consume excessive memory and add operational fragility.

At the same time, CyberSentinelAI must eventually support multi-user/remote persistence (PostgreSQL) and hybrid execution where assessments can be dispatched to remote isolated workers without rewriting the core orchestrator or security policy engine.

## Decision

Adopt a **local-first modular monolith** architecture with explicit extension seams for future hybrid execution:

1. **Desktop Shell:** Tauri 2 hosting a React + TypeScript frontend (`frontend/`), communicating over loopback (`127.0.0.1`) with an authenticated local FastAPI backend (`backend/`).
2. **Persistence:** SQLite (WAL mode) for the single-user local MVP, accessed exclusively through repository interfaces (`backend/app/repositories/`) with SQLAlchemy 2.0 and Alembic migrations (`migrations/`) so PostgreSQL can be adopted later without rewriting domain or service code.
3. **Lightweight Job Execution:** In-process `asyncio` worker coordinated through SQLite state transitions with a default concurrency limit of **1 active Docker assessment**, eliminating Redis/Celery from the MVP.
4. **Hybrid-Ready Execution Boundary:** All tool lifecycle operations (`prepare_environment`, `start_job`, `stream_events`, `cancel_job`, `collect_artifacts`, `cleanup`) pass through an abstract `ExecutionBackend` interface accepting immutable `PolicySnapshot` and `AdapterRunSpec` objects. The MVP implements `LocalDockerExecutor`; a future `RemoteWorkerExecutor` can plug into the same contract.
5. **Live Updates:** Single unidirectional **Server-Sent Events (SSE)** stream for logs, stage transitions, and elapsed time, paired with typed REST endpoints for control actions (including Emergency Stop).

## Alternatives Considered

- **Microservices + Redis/Celery + PostgreSQL from Day 1:** Rejected because it violates `AGENTS.md`'s simplicity guidelines and would exhaust memory and complicate local desktop installation/startup on a resource-constrained laptop.
- **Pure Electron + Node.js Backend:** Rejected because `AGENTS.md` and project objectives specify Tauri 2 (substantially lower RAM/binary footprint than Electron) and Python + FastAPI (strong ecosystem for security tooling, Pydantic validation, and Docker orchestration).
- **Direct Docker Calls from Orchestrator / API Routes:** Rejected because tightly coupling orchestration to local Docker would make adding remote workers later require a full rewrite and blur security boundaries.

## Consequences

- **Positive:** Low baseline memory footprint suitable for the target workstation; single local installation with zero external daemon dependencies beyond Docker; deterministic policy enforcement centralized in one codebase; clean seams for future PostgreSQL and remote workers.
- **Negative:** Single-node local MVP defaults to one concurrent container assessment at a time; SQLite write-concurrency limits require WAL mode and short transactions; maintaining strict repository and `ExecutionBackend` boundaries requires architectural discipline across phases.
