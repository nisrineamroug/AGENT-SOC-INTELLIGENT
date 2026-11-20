# Development guidelines

## Start here

Follow these steps before writing code. VS Code and Git are already required; do not reinstall them.

### 1. Get the project in VS Code

1. Open VS Code.
2. Press `Ctrl+Shift+P`.
3. Select **Git: Clone**.
4. Paste the repository URL and choose a local folder.
5. Click **Open** when VS Code asks to open the repository.
6. Open **Terminal > New Terminal**.

If the project is already on your computer, use **File > Open Folder** and select the project folder.

### 2. Install and select Python 3.11

Install Python 3.11.x from <https://www.python.org/downloads/release/python-3119/> if it is not installed. On Windows, enable **Add python.exe to PATH** during installation.

In the VS Code terminal, verify it:

```powershell
py -3.11 --version
```

Create and activate the project environment:

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python --version
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

`python --version` must show `Python 3.11.x`. In VS Code, press `Ctrl+Shift+P`, choose **Python: Select Interpreter**, and select the interpreter inside `.venv`.

If PowerShell blocks activation, run this once:

```powershell
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
```

### 3. Let the AI agent guide you

You do not need to read every Markdown file first. Open GitHub Copilot Chat in VS Code, select **Agent** mode, and paste this prompt. Replace the name and task placeholders:

```text
I am <Lina/Khadija/Nisrine>.
My assigned folders are: <folders>.
My task is: <describe what I want to build>.

Before doing anything:
1. Read README.md, DEVELOPMENT_GUIDELINES.md, TEAM_WORKFLOW.md, and the relevant contracts.
2. Give me a short summary of the important rules and tell me exactly what I should do next.
3. Inspect the repository and explain which files already exist and which files you plan to create.
4. Ask me before making changes if my task is unclear or would affect another developer's module or a shared contract.

When the task is clear:
- Work only in my assigned folders, plus related tests and module documentation.
- Do not edit another developer's module.
- Do not change shared contracts, configuration, or shared documentation without approval.
- Use Python 3.11 and existing project patterns.
- Add tests and run them.
- Explain each important change in simple terms.

At the end, report the files changed, tests run and their exact results, assumptions, limitations, and what I should do next.
```

The agent should summarize the project rules for the teammate instead of requiring them to study every document manually. Do not approve changes until the agent has shown its planned files and scope.

### 4. Work only in the assigned area

- **Lina:** `data/`, `detection/`, `notebooks/`, `models/`
- **Khadija:** `incident_engine/`
- **Nisrine:** `backend/`, `dashboard/`

Tests, module documentation, and shared files may be updated when needed, but shared contracts, configuration, and shared documentation require agreement first. Never edit another developer's module without that developer's approval.

### 5. Give the task to an AI agent

Open GitHub Copilot Chat in VS Code, select **Agent** mode, and paste this template:

```text
Read README.md, DEVELOPMENT_GUIDELINES.md, TEAM_WORKFLOW.md, and the relevant contracts before editing.

I am <Lina/Khadija/Nisrine>.
My assigned folders are: <folders>.
Implement this task: <clear task description>.

You may edit my assigned folders, related tests, and module documentation.
Do not edit another developer's module.
Do not change shared contracts, configuration, or shared documentation without approval.
Inspect existing files before creating anything. Reuse existing code.
Use Python 3.11, follow the project standards, add tests, and run them.
At the end, report files changed, commands run, test results, assumptions, limitations, and anything another developer must do.
```

Example task:

```text
Implement the first alert-producing detection component in detection/.
Use the fields and validation rules in contracts/alert_schema.json.
Keep original input fields separate from preprocessing and model output.
Add tests for valid and invalid alerts.
Do not implement the incident engine or backend.
```

### 6. Check and share the work

Run the tests from the activated environment:

```powershell
python -m pytest
```

Review the changed files in VS Code. Create a feature branch before committing:

```powershell
git switch -c feature/<your-name>-<short-task>
git status
git add <specific-files>
git commit -m "feat: describe the change"
git push -u origin feature/<your-name>-<short-task>
```

Open a pull request. Never commit `.env`, `.venv`, API keys, passwords, large datasets, or unapproved model artifacts.

## Code standards

- Target Python 3.11.x and use PEP 8. Verify the active interpreter with `python --version` before installing dependencies.
- Use `snake_case` for functions and variables and `PascalCase` for classes.
- Add type hints to important functions and docstrings to public functions and classes.
- Prefer small, modular, reusable components over giant scripts.
- Use repository-relative paths or configuration; never hardcode a developer's machine path.

## Errors and logging

- Validate inputs and handle missing values and unexpected formats explicitly.
- Do not silently ignore exceptions or return a success-shaped response after failure.
- Use Python's `logging` module instead of production `print()` calls.
- Never log API keys, passwords, or other credentials.

## Testing

Every owner tests their module's valid, invalid, and edge-case inputs and outputs. Connected modules require integration tests against the shared contracts. Report the exact command and result; never claim a test passed without running it.

## Documentation

Each module needs a README or documentation section describing independent setup, inputs, outputs, dependencies, assumptions, limitations, and run commands. Keep documentation and implementation synchronized.

## Ownership and interfaces

Lina owns `data/`, `detection/`, `notebooks/`, and `models/`; Khadija owns `incident_engine/`; Nisrine owns `backend/` and `dashboard/`. `contracts/`, `tests/`, configuration, and documentation are shared. Agents may read and import other modules but must ask the owner before editing them.

Lina emits `contracts/alert_schema.json` alerts to Khadija. Khadija emits `contracts/incident_schema.json` incidents to Nisrine. Exact Python function signatures remain pending decisions and must not be invented. Shared JSON changes require agreement from affected owners.

## AI analyst and safety

The analyst must use actual alert and incident evidence, distinguish observed facts from hypotheses, and clearly label recommendations versus actions already taken. Severity remains the incident engine's decision. No autonomous destructive action or automatic IP blocking may be implemented without explicit authorization.
