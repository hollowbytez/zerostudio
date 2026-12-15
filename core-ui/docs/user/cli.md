# CLI reference (`zero`)

The `zero` command runs and manages ZeroStudio servers, background services, remote access, threads, workflows, and diagnostics. Run `zero --help` or `zero <command> --help` for full flags.

See [Install ZeroStudio](./install.md#command-line) for installation (`curl -fsSL https://zerostudio.local/install.sh | sh`, `irm https://zerostudio.local/install.ps1 | iex`, or `npx zero@latest`).

## Running and connecting

| Command                      | Description                                                                                                                      |
| ---------------------------- | -------------------------------------------------------------------------------------------------------------------------------- |
| `zero [path]` / `zero start` | Start a foreground server and open the web app (optionally in a project directory).                                              |
| `zero serve`                 | Start the server without opening a browser (`--lan`, `--tailscale-serve`, `--host`, `--port`, `--base-dir`).                     |
| `zero app [path]`            | Open a directory as a project/thread in the running desktop app.                                                                 |
| `zero up`                    | Interactive setup for remote access (ZeroStudio and/or LAN) plus background service (`--connect`, `--lan`, `--no-lan`, `--yes`). |
| `zero connect`               | Manage ZeroStudio (`zero connect`, `--for <email>`, `request`, `status`, `login`, `logout`, `link`, `unlink`).                   |
| `zero status`                | Show how other devices can reach this host (`--json`).                                                                           |
| `zero pair`                  | Generate a one-time pairing URL / QR code (`--tailscale`, `--scope <scope>`).                                                    |

## Background service and updates

| Command                 | Description                                                                                                                                         |
| ----------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------- |
| `zero service`          | Manage the background service (`install`, `status`, `restart`, `uninstall`, `protect [--undo]`). See [Background service](./background-service.md). |
| `zero update [version]` | Update `zero` and the service (`--channel nightly`, `--allow-downgrade`, `--yes`).                                                                  |
| `zero install`          | Install this version as the `zero` command. To install the background service, run `zero service install`.                                          |
| `zero uninstall`        | Remove the launcher, background service, and downloaded versions (keeps `~/.t3/userdata` and `service.env`).                                        |

## Threads, projects, and workflows

| Command         | Description                                                                                                                                                                                                                |
| --------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `zero thread`   | Script threads on the host (`start`, `send`, `show`, `configure`, `list`; supports `--wait`, `--json`, `--worktree`, `--provider`, `--model`, `--option`). See [Host scripts](./outside-agents.md#host-scripts-t3-thread). |
| `zero project`  | Manage projects on the host (e.g. `zero project add <path> --track <folder>`).                                                                                                                                             |
| `zero workflow` | Start and steer durable workflows (`start`, `list`, `show`, `resume`, `cancel`, `questions`, `signal`, `withdraw`, `hooks`, `store`). See [Workflows](./workflows.md).                                                     |

## Environments, auth, themes, and policy

| Command            | Description                                                                                                                                                                             |
| ------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `zero environment` | Name this environment on every device (`zero environment name "Big Box"`, `--reset`), or link peer environments (`link <addr> --pairing-code <code> --access <mode>`, `--from <file>`). |
| `zero auth`        | Manage pairing codes, sessions, and ZeroStudio device approvals (`pairing create`, `session list/revoke/issue`, `connect-device list/approve/revoke`).                                  |
| `zero theme`       | Manage server-published themes (`set <id>`, `clear`, `show`). See [Appearance](./appearance.md#environment-themes).                                                                     |
| `zero policy`      | Validate, inspect, and generate MDM/GPO templates for [managed policies](./managed-policy.md) (`check`, `show`, `settings`, `templates`).                                               |

## Diagnostics and maintenance

| Command              | Description                                                                                                |
| -------------------- | ---------------------------------------------------------------------------------------------------------- |
| `zero doctor`        | Inspect database size and reclaim disk space (`--dry-run`, `--fix`); names a settings file it cannot read. |
| `zero browser setup` | One-time Linux host setup (AppArmor sandbox profile, libraries, fonts) for the headless preview browser.   |
| `zero trace summary` | Summarize local server trace latency and errors (`--since 30m`, `--limit 50`).                             |
| `zero triage`        | Launch Claude Code, Codex, or Antigravity in your terminal with the T3 triage playbook.                    |
| `zero feedback`      | Send or inspect agent feedback reports (`list [--json]`, `--kind`, `--subject`, `--expected`, `--actual`). |
