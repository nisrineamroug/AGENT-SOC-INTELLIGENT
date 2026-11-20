# Team workflow for human and AI agents

## Before starting

1. Read `README.md`, `DEVELOPMENT_GUIDELINES.md`, this file, and relevant contracts.
2. Inspect the repository and current work.
3. Confirm the assigned folder ownership.
4. Identify dependencies, assumptions, and blockers.

## While working

- Work only in the assigned module unless the owner approves a shared change.
- Reuse existing functionality; do not create alternate schemas.
- Do not silently change shared interfaces.
- Communicate assumptions and blockers.
- Keep code, tests, and documentation synchronized.
- Use real data where available and label mock data and placeholders clearly.
- Do not claim integration is complete until it has been tested.

## Handoff report

Every completed task must report:

1. What was implemented.
2. Files created and modified.
3. How to run the module.
4. Dependencies added or changed.
5. Expected input and produced output formats.
6. Tests performed and their actual results.
7. Known bugs and limitations.
8. Changes required from another developer.
9. The next recommended task.

## Shared-interface proposal

Before changing a contract, propose:

- Current format.
- Proposed format.
- Reason for the change.
- Affected modules.
- Updates required from the other developers.

Wait for agreement before editing shared contracts. Resolve conflicts with the affected file owner, review changes in a pull request, and keep `main` stable.

## Git conventions

Use feature branches such as `feature/lina-ml-detection`, `feature/khadija-incident-engine`, `feature/nisrine-backend`, and `feature/nisrine-dashboard`. Never work directly on `main`, commit secrets or large datasets, force-push shared branches, or merge code that breaks an agreed contract.

