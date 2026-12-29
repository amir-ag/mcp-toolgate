# MCP Toolgate

A small local gateway between MCP clients and remote MCP servers. You list the tools that may be used. Clients see and
call only those. Everything else, including tools that a server adds later, is blocked before a request leaves your
machine.

- One Python process on `127.0.0.1`, built on the official MCP Python SDK v2. It serves old (`initialize`) and new
  (2026-07-28) clients over Streamable HTTP, and over stdio through a small bridge command.
- One policy for listing, calling and simulating. `never` wins over `allow`. JSON Schema can restrict arguments.
- One OAuth login per service, shared by all local clients. Clients never see the service's tokens.
- Each client has its own local key and its own list of services.

This is an early prototype for macOS and Linux. It is not published to a package index, so install it from a checkout.

## Set up

You need [uv](https://docs.astral.sh/uv/) and Python 3.12 or newer.

```sh
uv sync --no-dev
mkdir -p -m 700 ~/.config/mcp-toolgate
cp examples/config.toml ~/.config/mcp-toolgate/config.toml
chmod 600 ~/.config/mcp-toolgate/config.toml
```

Edit the copy: set the `url` of your service. The file starts with `allow = []`, which blocks every tool. Then run:

```sh
.venv/bin/mcp-toolgate validate
.venv/bin/mcp-toolgate client add cursor --service notes
.venv/bin/mcp-toolgate serve
```

`serve` keeps running, so use a second terminal for the rest. `doctor` warns about the missing login. Then **a person**
logs in. This is the only command that opens a browser:

```sh
.venv/bin/mcp-toolgate doctor
.venv/bin/mcp-toolgate login notes
```

Now look at the tools of the service, and put exact names in `allow` and `never`. To restrict the arguments of a tool,
add its name to `allow` and activate its constraint in the same edit, because a constraint without its tool is an error.
Check the policy, and restart `serve`:

```sh
.venv/bin/mcp-toolgate tools notes
.venv/bin/mcp-toolgate test-policy notes search_notes --arguments '{"query": "plan"}'
```

These steps use the `file` backend. To keep the service tokens in the keychain of your desktop instead, see
[Use the keychain](#use-the-keychain).

## Connect an MCP application

Every application starts the stdio bridge, which finds its key in storage. Run `client add` once for each application,
with the name that it uses below. Replace both absolute paths.

**Claude Code**

```sh
claude mcp add --transport stdio notes -- \
  /ABSOLUTE/PATH/mcp-toolgate/.venv/bin/mcp-toolgate stdio notes --client claude-code --config /ABSOLUTE/PATH/config.toml
```

**Codex**, in `~/.codex/config.toml`:

```toml
[mcp_servers.notes]
command = "/ABSOLUTE/PATH/mcp-toolgate/.venv/bin/mcp-toolgate"
args = ["stdio", "notes", "--client", "codex", "--config", "/ABSOLUTE/PATH/config.toml"]
```

**Antigravity**: open the MCP server settings in the application, and add this to the configuration that they show:

```json
{
  "mcpServers": {
    "notes": {
      "command": "/ABSOLUTE/PATH/mcp-toolgate/.venv/bin/mcp-toolgate",
      "args": ["stdio", "notes", "--client", "antigravity", "--config", "/ABSOLUTE/PATH/config.toml"]
    }
  }
}
```

**Cursor**, in `~/.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "notes": {
      "command": "/ABSOLUTE/PATH/mcp-toolgate/.venv/bin/mcp-toolgate",
      "args": ["stdio", "notes", "--client", "cursor", "--config", "/ABSOLUTE/PATH/config.toml"]
    }
  }
}
```

**Windsurf**: open the MCP server settings in the application, and add this to the configuration that they show:

```json
{
  "mcpServers": {
    "notes": {
      "command": "/ABSOLUTE/PATH/mcp-toolgate/.venv/bin/mcp-toolgate",
      "args": ["stdio", "notes", "--client", "windsurf", "--config", "/ABSOLUTE/PATH/config.toml"]
    }
  }
}
```

Applications can move their settings. If a server does not appear, check the application's documentation.

## Commands

Every command takes `--config PATH` (default `~/.config/mcp-toolgate/config.toml`) and `--json`, which prints one JSON
object for results and errors. `stdio` is the exception: its standard output carries only MCP.

```sh
.venv/bin/mcp-toolgate validate                               # Check the configuration file only.
.venv/bin/mcp-toolgate doctor                                 # Check storage, clients, logins and the gateway.
.venv/bin/mcp-toolgate status                                 # Show logins, clients and whether the gateway listens.
.venv/bin/mcp-toolgate tools notes                            # List the tools of the service, with each decision.
.venv/bin/mcp-toolgate test-policy notes read_note            # Decide about a call without making it.
.venv/bin/mcp-toolgate client add cursor --service notes --replace  # Rotate the key and set the services.
.venv/bin/mcp-toolgate audit --limit 50                       # Show the latest events.
```

A successful reply is `{"ok": true, "command": ..., "result": ...}`. A failure is
`{"ok": false, "command": ..., "error": {"code": ..., "message": ...}}`. An unhealthy `doctor` has `"ok": false` and
a `result`.

`tools` is for the owner of the gateway, so it also shows blocked names. MCP clients get only allowed tools. Its
`source` is `live` if it just asked the service, or `login_snapshot` with the `keychain` backend.

## Configuration

[examples/config.toml](examples/config.toml) shows every setting. Unknown settings, repeated names and unsafe URLs are
errors, and nothing starts with an invalid file. `serve` reads the file once, so restart it after a change.

**Constraints** are JSON Schema (2020-12). They apply to calls and to `test-policy`, not to listing. A schema that
names a property does not require it, so add `required` and `additionalProperties = false`. References must stay inside
the schema. Unknown keywords, `$id` and `format` are errors, because they would not be enforced. Use `pattern`.

**Pre-registered OAuth clients** need `issuer` and `client_id`. If the authorization server compares ports, set
`redirect_port` to a port other than the gateway's. Register the value that `validate` shows as `register_redirect_uri`, where port 0 stands for any
port. Only public clients with PKCE work, not client secrets. If you change a service's URL, issuer, client, redirect
port or scopes, a person has to log in again.

**Storage** needs an explicit choice:

- `file` works everywhere, including SSH, launchd and systemd. `state_dir` and the directories in it must be 0700,
  files 0600, and no part of the path may be a symlink. On macOS, an access control list that allows anything to someone
  else is refused too, also if it was inherited. `ls -lde DIRECTORY` shows the list. The gateway never changes existing
  permissions, so remove the entry yourself or choose another `state_dir`. To encrypt the files, create a key outside `state_dir` and set `key_file`:

  ```sh
  mkdir -m 700 ~/.config/mcp-toolgate-key
  (umask 077 && openssl rand -hex 32 > ~/.config/mcp-toolgate-key/storage.key)
  ```

  Files that were written without the key, or with another one, are refused. Log in and add the clients again after a
  change, with a new `state_dir`.
- `keychain` keeps the service tokens in the macOS Keychain or Linux Secret Service, while a person is present. There is
  no fallback to files. See [Use the keychain](#use-the-keychain).

To run unattended, use the `file` backend and let launchd or systemd start the same command, for example:

```ini
[Service]
ExecStart=/ABSOLUTE/PATH/mcp-toolgate/.venv/bin/mcp-toolgate serve --config /ABSOLUTE/PATH/config.toml
Restart=on-failure
```

`login` needs a browser on the machine that runs it, because the callback goes to `127.0.0.1`.

## Use the keychain

This is an attended alternative. A person has to start, restart and keep open the gateway in a local terminal. Set
`backend = "keychain"`, and follow the same steps with these commands in place of `serve` and `login`:

```sh
.venv/bin/mcp-toolgate serve --keychain           # In one terminal. Leave it in the foreground.
.venv/bin/mcp-toolgate login notes --keychain     # In another terminal.
```

- Only these two commands can open the keychain. Before each request to it, they check for `--keychain`, for the
  foreground of a terminal and for SSH. If you move `serve` to the background, its calls fail with `keychain_refused`
  as soon as they need a token.
- `login --keychain` also stores the names of the service's tools in `state_dir`, with a time and bound to this service
  configuration. `tools` reads only this snapshot, so it works without a terminal. It shows `captured_at` and
  `age_seconds`. Log in again to renew it. The `catalog` in the reply of `login` is `saved`, or the reason why there is
  no snapshot.
- `status` shows `needs_foreground`, and `doctor` always warns, because they never open the keychain.
- If the system does not answer within 8 seconds, for example because a prompt is waiting, the process gives up the
  keychain until you restart it.
- Each `state_dir` has its own entries, also if it is a copy of another one. If you delete or copy it, log in again.
  Old entries stay in the keychain under the name `mcp-toolgate` until you remove them.
- Local client keys and the names of the tools stay in files.

## For agents

Follow these steps in order, with `backend = "file"`. The login in step 6 is then the only command that a person has to
run. A person also decides about the consent page and, in step 7, about the tools.

1. Install from the checkout: `uv sync --no-dev`. Use the absolute path of `.venv/bin/mcp-toolgate` from now on.
2. Copy `examples/config.toml` and set the service URL that the person gave you. Keep `allow = []` for now. Never guess
   a URL, issuer or client ID. Run `validate --json`.
3. Create one client for each MCP application: `client add <client> --service <service> --json`. The key stays in
   storage. Never search for it, print it or copy it.
4. Start `serve` as a background process or service.
5. Run `doctor --json`. Fix every `fail`. A `warn` about a missing login is expected before step 6.
6. **Stop and ask the person** to run `mcp-toolgate login <service>` in their own terminal and to decide about the
   consent page. Never run `login` yourself, also not in a terminal that you control. Never open the page or work around
   a denied consent.
7. Run `tools <service> --json`. Propose exact names for `allow` and `never`, and let the person confirm every tool
   that writes, deletes or sends something. A constraint needs its tool in `allow`, so add both together. Check the
   result with `validate` and `test-policy`, then restart `serve`.
8. Add the stdio command to the MCP application, as shown under "Connect an MCP application".

Use `backend = "keychain"` only if the person asks for it and stays at the machine. Steps 4 and 6 and every restart are
then theirs: ask them to run `mcp-toolgate serve --keychain` in one local terminal and
`mcp-toolgate login <service> --keychain` in another. Never run a command with `--keychain` yourself. In step 7,
`tools --json` shows the names from that login. Check `result.age_seconds`, and ask for a new login if they are too old
or if you get `catalog_missing`.

Rules:

- Use `--json` and check the exit code: 0 is success, 1 is a failure, 2 is a wrong command line or configuration.
  `test-policy` exits with 0 for every decision, so read `result.allowed`.
- After `outcome_unknown`, never repeat a call that changes something. First check with a read whether it ran.
- After `token_rejected`, you may repeat a read once. Never repeat a call that changes something on your own: report the
  error and let the person decide. After `login_required`, go to step 6.
- After `insufficient_scope`, repeat nothing. Ask the person to review `scopes` and the consent.
- A `blocked_*` answer is a decision. Don't look for another way to the same effect, and don't change the policy
  unless the person asks for it.
- Never read, copy or change files in `state_dir` or the key file. After `unsafe_storage`, report it. Don't change
  permissions or access control lists on your own.

Development: run `uv run pytest`. Tests use only synthetic servers on ephemeral `127.0.0.1` ports. Never use a live
service, a real browser, a real credential store or a fixed port in a test. Mark each test that uses a port with
`loopback`. Put fakes in `tests/` only.

## Limits

- Only tools are forwarded. Resources, prompts, sampling, progress and requests for more input are not.
- All local clients of a service act as the same logged-in person. The service can't tell them apart.
- Calls are never sent twice. If a response is lost, the client gets `outcome_unknown`, because the tool may have run.
- If a service rejects its token early, that call fails with `token_rejected`, and the next one tries to refresh the
  token. Only the command `tools` repeats its own read, once.
- If a login lacks a scope, calls fail with `insufficient_scope`. A refresh can't fix that, so a person has to.
- Tools whose schema uses `x-mcp-header` can fail, because the gateway does not send those headers.
- The audit log is not rotated. There is no command to remove a client, but `--replace` changes its key and services.

See [SECURITY.md](SECURITY.md) for what the gateway does and does not protect against.

## Develop

```sh
uv sync
uv run pytest
```

Tests marked `loopback` need permission to listen on `127.0.0.1`. In a sandbox without it, run
`uv run pytest -m "not loopback"`.

## License

[MIT](LICENSE)
