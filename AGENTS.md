# Threat2Risk contributor and assistant instructions

Threat2Risk is an open, locally runnable cybersecurity GRC workbench. It converts evidence-linked threat observations and company context into reviewable risk assessments and proposed register changes. The synthetic demonstration uses WurstCase Robotics GmbH. Follow the eight-phase [roadmap](ROADMAP.md), advancing when the phase deliverables and completion criteria are validated.

## Start every session here

1. Read this file, [PROJECT_STATUS.md](PROJECT_STATUS.md) and [ROADMAP.md].
2. Read the relevant [architecture](docs/ARCHITECTURE.md), [GRC methodology](docs/GRC_METHODOLOGY.md), [data dictionary](docs/DATA_DICTIONARY.md) and [validation](docs/VALIDATION.md) documents. Consult the [knowledge base](docs/KNOWLEDGE_BASE.md) and [AI workflow](docs/AI_WORKFLOW.md) when working on retrieval or interfaces.
3. Inspect the files and `git status --short --branch`. Preserve existing changes and continue from the actual working state.
4. Identify the current phase, outstanding work and its completion criteria before implementation. Keep the scope aligned with the roadmap.

## Engineering workflow

- Use Python 3.12 and an isolated virtual environment. Follow [CONTRIBUTING.md](CONTRIBUTING.md) to install and run checks. Add only dependencies needed by the phase, recording their verified compatibility.
- Keep the domain and data interfaces in `src/threat2risk`. The CLI and dashboard must use the same domain services and SQLite persistence. Keep calculations and validation deterministic.
- Add focused regression checks for new behavior. Preserve fixture IDs, dates and intended scenario expectations. Keep synthetic and private data separated.
- Provide clear, machine-readable CLI inputs and outputs, actionable errors and portable examples as commands become available.
- Keep the initial risk baseline immutable. Store proposals and analyst actions in assessment history. Use transactions for persistent writes and design ingestion and observation import to be idempotent.

## CLI assessment workflow

- Follow [AI_WORKFLOW.md](docs/AI_WORKFLOW.md) for the repeatable synthetic CLI workflow and [DATA_DICTIONARY.md](docs/DATA_DICTIONARY.md) for JSON inputs. Use `--db` consistently and choose a fresh ignored database for demonstration revisions and decisions.
- Inspect company and immutable register context with `company show` and `register show`, using a file or a persisted `--assessment-id`. Ingest, search and verify exact citations, then submit structured observations via `assessment import`. Use the supplied `demo/assessment.json` or an analyst-authored local draft. `demo load` provides an idempotent public synthetic shortcut.
- Compare stored proposals and reviewed ratings with `assessment compare`. Use `assessment revise --proposal-id ID --input PATH` for rating and rationale edits. Inspect `active_revision_id` and provide the expected version in `review` when recording a decision the responsible analyst has authorized. Keep the original baseline and prior accepted ratings visible while a new version is pending.
- Use `report export --assessment-id ID --output-dir outputs` to generate local JSON, Excel and Markdown reports from the same assessment snapshot. Keep active finding counts distinct from baseline and reviewed risk counts. Retain blank unassigned ratings and the explicit priority basis for unscored findings. Check CLI exit statuses, parse JSON on successful commands and inspect any errors. Open the same database in Streamlit for human review and protect all private results.

## Assessment rules

- Identify the source, locator, relevant assets, controls, evidence, uncertainty and risk owner for material findings. Verify cited source and company identifiers before recording results.
- Apply the configured ordinal matrix to inherent, current residual and estimated target assessments separately. Explain the business impact and organization-specific likelihood. External prevalence is a contextual input.
- Distinguish threat behaviors, framework outcomes, organizational controls, evidence and risk scenarios. Verify ATT&CK IDs and source versions before using them.
- Flag missing, unknown or stale evidence and unconfirmed applicability. Avoid treating unknowns as confirmed control failures or rating changes. Request specialist review for safety-related risks.
- Keep proposed ratings reviewable and require an analyst decision before adopting changes. Preserve original ratings and document treatments, assumptions, and review history.
- AI may prepare evidence-linked drafts. The application validates references, calculates scores, detects duplicate observations and records decisions. The supplied synthetic workflow must run without an external model or key.

## Public and private data

Read [SECURITY.md](SECURITY.md) before processing or publishing data. Keep private source collections in place and use runtime arguments or ignored local configuration. Place indexes, extracts, private company records and generated outputs under `local_data/` or `outputs/`. Keep credentials in ignored configuration. Use public synthetic fixtures for examples. Add other public sources only with appropriate redistribution terms.

Protect personal and device-identifying data in every public artifact, including documentation, commit messages, logs, screenshots and reports. Use generic relative paths and placeholders. Inspect candidate files, diffs, staged files and metadata for the repository owner’s review. Verify the configured author is the owner's chosen public handle using their appropriate GitHub no-reply address. Report identity issues privately to the repository owner before their manual commit. Keep private bootstrap instructions out of Git. The public portfolio preview is limited to the approved synthetic diagram/screenshots in `docs/images/` and curated `demo/sample_output/` excerpt. Keep raw reports, recorder intermediates and the local portfolio MP4 in ignored directories.

## Git and publication ownership

The repository owner alone performs Git commits and pushes. Automated assistants must never create commits or push changes through Git commands, GitHub tools, APIs or another indirect workflow. Assistants may edit working-tree files, run validation, and inspect Git status and diffs. Leave all work uncommitted, summarize changed files and checks, and hand the changes back to the owner for their manual commit and push.

## End every session here

1. Run relevant validation and record portable commands, observed results and limitations in [docs/VALIDATION.md](docs/VALIDATION.md). Remove private paths and identifying details from recorded results.
2. Update [PROJECT_STATUS.md](PROJECT_STATUS.md) with the current phase, implementation state, remaining work, blockers, last verification and exact next action.
3. Update affected architecture, data dictionary, methodology, AI workflow and roadmap details or phase status.
4. Append a phase-based milestone or handoff entry to [docs/WORKLOG.md](docs/WORKLOG.md). Update [CHANGELOG.md](CHANGELOG.md) for implemented user-facing changes and [docs/DECISIONS.md](docs/DECISIONS.md) for architectural decisions.
5. Provide a clear handoff with relative file paths, outstanding concerns and the next command or task. Distinguish planned, in progress, validated and blocked work. The repository is the shared source of truth across coding assistants.
