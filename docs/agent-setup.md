# Set up MCP Toolgate as an agent

This guide is for an AI agent that sets up the gateway for a person. Follow the steps in order, from the root of the
checkout. Steps marked **person** are theirs: stop, tell them what to do and wait.

Every command below takes `--config PATH`. Without it, the file is `~/.config/mcp-toolgate/config.toml`. Use `--json`
and check the exit code: 0 is success, 1 is a failure, 2 is a wrong command line or configuration.

## 1. Install

You need macOS or Linux, uv and Python 3.12 or newer.

```sh
uv sync --no-dev
.venv/bin/mcp-toolgate --version
```

## 2. Write the configuration

Ask the **person** for the URL of the service, and for its name if you add it under your own. Never guess a URL, issuer,
client ID or scope. If the file already exists, `init` changes nothing. Then show it to the person instead of replacing
it.

```sh
.venv/bin/mcp-toolgate init --service notes --url https://mcp.example.com/mcp --json
.venv/bin/mcp-toolgate validate --json
```

This allows no tool. Use a template only if the person chooses it: `notion-readonly`, `github-readonly` or
`gmail-read-draft`. Add `--allow-drafts` only if they explicitly want an agent to create drafts, and tell them that the
login can then also send, and that only the policy of the gateway blocks it.

```sh
.venv/bin/mcp-toolgate init --template github-readonly --url https://mcp.example.com/mcp --json
```

The other examples use the service `notes`.

## 3. Start the gateway

Show the plan to the person, and ask whether they want a background service or run the gateway in a terminal themselves:

```sh
.venv/bin/mcp-toolgate service install --dry-run --json
```

Remember the answer. Follow only the parts of this guide for that choice, also after a restart or a failure.

### If the person agreed to the background service

```sh
.venv/bin/mcp-toolgate service install --json
```

`healthy` must be `true`. On `service_conflict`, something else has this name. Report it, and don't stop it.

### If the gateway runs in a terminal

**Stop and ask the person** to run this in their own terminal, and to keep it open:

```sh
.venv/bin/mcp-toolgate serve
```

Never run `service install` then, also not to repair something. The port is already in use, and later there would be a
permanent service that the person declined.

### Check the start

```sh
.venv/bin/mcp-toolgate doctor --json
```

Fix every `fail`. A `warn` about clients or a missing login is expected now.

## 4. Person: log in

**Stop and ask the person** to run this in their own terminal, and to decide about the consent page:

```sh
.venv/bin/mcp-toolgate login notes
```

Never run `login` yourself, also not in a terminal that you control. Never open the page, and never work around a denied
consent.

## 5. Person: approve the tools

List the tools of the service with the current decisions:

```sh
.venv/bin/mcp-toolgate tools notes --json
```

Propose exact names for `allow` and `never`. The **person** confirms every tool, and separately each one that writes,
sends or deletes. A constraint needs its tool in `allow`, so add both together. After the change, check it:

```sh
.venv/bin/mcp-toolgate validate --json
.venv/bin/mcp-toolgate test-policy notes read_note --arguments '{"id": "1"}' --json
```

`test-policy` exits with 0 for every decision, so read `result.allowed`. Then restart the gateway, because it reads the
file only once.

### Restart if the person agreed to the background service

```sh
.venv/bin/mcp-toolgate service install --json
```

This replaces the installed service. If it fails, the earlier one may stay stopped. Run `service status`, and fix the
cause before you repeat it. On `service_conflict`, don't repeat it. Report it, and don't stop the other job.

### Restart if the gateway runs in a terminal

**Stop and ask the person** to end `serve` with Ctrl-C in their terminal, and to start it again:

```sh
.venv/bin/mcp-toolgate serve
```

## 6. Connect the application

Use the name `claude`, `codex`, `cursor`, `windsurf` or `antigravity`, or your own name for another application:

```sh
.venv/bin/mcp-toolgate client add claude --service notes --json
```

For `claude` and `codex`, `result.setup.commands` has the exact commands. For the others, merge `result.setup.config`
into the MCP settings that the application shows, and keep the entries that are there. For your own name,
`result.setup.stdio` has the command to start. Ask the person before you change the settings of an application.

The key stays in storage. Never search for it, print it or copy it.

## 7. Verify

Run every command in `result.verify.commands`. The first one is `status` with the right paths:

```sh
.venv/bin/mcp-toolgate status --json
```

- `gateway_listening` is `true`.
- `health` of the service has `"reason": "ok"`, and `missing_allowed_tools` is empty.
- `clients` names the application with its service.

Then restart the application, and compare its list of tools with `result.verify.visible_tools`. It must not show more.
Call one tool that only reads. `mcp-toolgate audit` shows that call.

## Recovery

To restart the gateway, use the part of step 5 for the choice from step 3.

| Code | What to do |
| --- | --- |
| `gateway_unavailable` with the background service | Run `service status`, and then restart as in step 5. |
| `gateway_unavailable` with a terminal | Ask the person whether `serve` still runs, and to start it again. |
| `port_unavailable` | Report it. Ask the person to check the port, and who is responsible for what uses it. |
| `service_manager_failed` | The person has to be logged in to the machine. Run `service status`. |
| `service_conflict` | The job with the name is not confirmed to be this gateway. Report it, and never stop it. |
| `service_not_owned` | Another program wrote or replaced the definition file. Report it, and never change it. |
| `interrupted` | Read the message. The earlier service may be stopped. Run `service status` before you go on. |
| `login_busy` | Another `login` or `logout` still runs. Ask the person to finish or stop it. |
| `login_required`, `consent_denied`, `login_timeout` | Go back to step 4. |
| `token_expired` in `health` | Nothing, or one call that only reads. The gateway refreshes the token by itself. |
| `token_rejected` | You may repeat a read once. Never repeat a call that changes something. Ask the person. |
| `insufficient_scope` | Repeat nothing. The person has to review `scopes` and the consent. |
| `outcome_unknown` | The tool may have run. Check with a read. Never repeat a call that changes something. |
| `catalog_missing` | Only with the keychain. The person has to log in again. |
| `unsafe_storage`, `config_permissions` | Report it. Never change permissions or access control lists on your own. |
| `audit_unavailable` | Report it. After the cause is fixed, restart the gateway. |
| `client_exists` | Only if the person agrees, add `--replace`. It rotates the key and sets the services. |

A `blocked_*` answer is a decision. Don't look for another way to the same effect, and don't change the policy unless
the person asks for it. Never read, copy or change files in `state_dir`, or the key file.

## Roll back

Do only what the person asks for, in this order:

```sh
claude mcp remove notes
.venv/bin/mcp-toolgate logout notes --json
```

1. Remove the entry from the application: `claude mcp remove notes`, `codex mcp remove notes`, or the entry in its JSON.
2. `logout` deletes the login on this machine. The person can also revoke the access in their account at the provider.
3. Stop the gateway. The configuration, client keys, other logins and the audit log stay. Only the person deletes these.

### Stop if the person agreed to the background service

```sh
.venv/bin/mcp-toolgate service uninstall --json
```

### Stop if the gateway runs in a terminal

Ask the person to end `serve` with Ctrl-C.

## With the keychain

Use `backend = "keychain"` only if the person asks for it and stays at the machine. It can't run in the background, so
skip `service install --dry-run` in step 3, and always follow the parts for a terminal. Steps 3, 4 and every restart or
logout are theirs, in a local terminal: `mcp-toolgate serve --keychain`, `mcp-toolgate login notes --keychain` and
`mcp-toolgate logout notes --keychain`. Never run a command with `--keychain` yourself. In step 5, `tools` shows the
names from that login. Check `result.age_seconds`. In step 7, `health` has `needs_foreground`, so check the tools in the
application.
