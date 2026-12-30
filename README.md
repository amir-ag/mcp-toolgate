# MCP Toolgate

**[Point your AI agent to this repo and ask it to set up mcp-toolgate](docs/agent-setup.md).** A person still does the
login and decides about the tools.

A small local gateway between MCP clients and remote MCP servers. You list the tools that may be used. Clients see and
call only those. Everything else, including tools that a server adds later, is blocked before a request leaves your
machine.

- One Python process on `127.0.0.1`, built on the official MCP Python SDK v2. It serves old (`initialize`) and new
  (2026-07-28) clients over Streamable HTTP, and over stdio through a small bridge command.
- One policy for listing, calling and simulating. `never` wins over `allow`. JSON Schema can restrict arguments.
- One OAuth login per service, shared by all local clients. Clients never see the service's tokens.
- Each client has its own local key and its own list of services.

This is an early prototype for macOS and Linux. It is not published to a package index, so install it from a checkout.

## Use cases

1. **Give clients read access to Gmail, Notion and GitHub.** Start with the [templates](#templates). Add
   `--allow-drafts` to let Gmail clients create drafts. `never` blocks `send_message` and the listed delete tools, even
   if the login has write scopes or a prompt injection asks for them.
2. **Keep new tools blocked.** If a remote server adds a write or admin tool, it is not in your exact `allow` list.
   Clients can't see or call it until you add its name and restart `serve`.
3. **Log in once for each service.** Codex, Cursor, Windsurf, Antigravity, Claude Code and your local scripts can share
   one login through the stdio bridge. When the token expires, they also share one refresh, so they don't race for it.
   The gateway never passes the service's tokens to a client.
4. **Restrict arguments.** Use a JSON Schema to limit `get_file_contents` to one repository and a path pattern such as
   `^docs/` for the `docs` folder, or to cap a search at 20 results. The gateway checks the arguments locally before it
   forwards a call.
5. **Give a scheduled job its own key.** Configure GitHub with the `github-readonly` template. Then run
   `client add nightly --service github` to create a key that works only for that service. The gateway records allowed
   and denied calls in a rotating local audit log with mode `0600`. It leaves out arguments.

## Set up

You need [uv](https://docs.astral.sh/uv/) and Python 3.12 or newer.

```sh
uv sync --no-dev
.venv/bin/mcp-toolgate init --service notes --url https://mcp.example.com/mcp
```

Use the URL that the provider of your service documents. `init` writes `~/.config/mcp-toolgate/config.toml` with
`allow = []`, which blocks every tool. It never replaces a file. For some services there is a
[template](#templates) with read tools. Then run:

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

Every application starts the stdio bridge, which finds its key in storage. Run `client add` once for each application:

```sh
.venv/bin/mcp-toolgate client add claude --service notes --json
```

The reply never shows the key. For `claude` (or `claude-code`) and `codex`, `setup` has the exact command to run. For
`cursor`, `windsurf` and `antigravity`, it has the JSON to add. For any other name, it has the command that starts the
bridge. The paths in it are absolute and without symlinks, and nothing in the settings of the application is changed for
you.

`verify` has the commands to run afterwards. In the reply of `status`, `gateway_listening` must be `true`, the `health`
of the service must be `ok` and `clients` must name the application. With the `keychain` backend, `health` is always
`needs_foreground`, so only the application can show that the login works. Then compare the tools that the application
shows with `visible_tools`. It must not show more.

The results look like this, with your own paths:

**Claude Code**

```sh
claude mcp add --transport stdio notes -- \
  /ABSOLUTE/PATH/mcp-toolgate/.venv/bin/mcp-toolgate stdio notes --client claude --config /ABSOLUTE/PATH/config.toml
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
.venv/bin/mcp-toolgate status                                 # Also ask each service. See "Status".
.venv/bin/mcp-toolgate tools notes                            # List the tools of the service, with each decision.
.venv/bin/mcp-toolgate test-policy notes read_note            # Decide about a call without making it.
.venv/bin/mcp-toolgate client add cursor --service notes --replace  # Rotate the key and set the services.
.venv/bin/mcp-toolgate logout notes                           # Delete the stored login of one service.
.venv/bin/mcp-toolgate audit --limit 50                       # Show the latest events.
```

A successful reply is `{"ok": true, "command": ..., "result": ...}`. A failure is
`{"ok": false, "command": ..., "error": {"code": ..., "message": ...}}`. An unhealthy `doctor` has `"ok": false` and
a `result`.

`tools` is for the owner of the gateway, so it also shows blocked names. MCP clients get only allowed tools. Its
`source` is `live` if it just asked the service, or `login_snapshot` with the `keychain` backend.

### Status

`gateway_listening` is `true` only if something on the port refuses a request without a key exactly like this gateway.
Another program on the port counts as `false`. No key is sent for this check, and it appears in the audit log as
`client_rejected`. It does not prove who listens, because any local process could imitate the answer.

`services` has the login states from storage. `health` has what each service answers to its stored token. All services
are asked at the same time, each for at most 10 seconds and a short cleanup. This includes reading its login or stored
tool names from storage. A read that hangs only gives its own service the reason `timeout`, and does not keep the
command from ending. `status` never refreshes a token or changes a login. `null` means unknown:

| Field | Meaning |
| --- | --- |
| `reachable` | Whether the service answered, also with an error or a redirect. Redirects are never followed. |
| `authenticated` | Whether it accepted the token. Only a list of tools proves that. |
| `expired` | Whether the access token is past its time. The gateway refreshes it at the next call, if it can. |
| `missing_allowed_tools` | Allowed tools that the service does not offer. Needs the complete list. |
| `reason` | `ok`, `timeout`, `token_expired`, `needs_foreground` or an error code. |

With the `keychain` backend, nothing is asked, and `snapshot_age_seconds` shows how old the stored tool names are.
`doctor` does not contact any service.

### Logout

`logout SERVICE` deletes the login of one service on this machine, and its stored tool names. A running gateway notices
it at the next call. Other services, client keys and the configuration stay. The provider is not told, so also revoke
the access in your account there if you want to end it completely. With the `keychain` backend, a person has to add
`--keychain` in a local terminal. If only a part could be deleted, the error says so. Run it again then.

Only one `login` or `logout` of a service configuration can run at a time. A second one waits up to 5 seconds and then
fails with `login_busy`, without a change. Other services are not affected, and the lock ends with its process.

## Configuration

[examples/config.toml](examples/config.toml) shows every setting. Unknown settings, repeated names and unsafe URLs are
errors, and nothing starts with an invalid file. `serve` reads the file once, so restart it after a change.

**Constraints** are JSON Schema (2020-12). They apply to calls and to `test-policy`, not to listing. A schema that
names a property does not require it, so add `required` and `additionalProperties = false`. References must stay inside
the schema. Unknown keywords, `$id` and `format` are errors, because they would not be enforced. Use `pattern`.

**`never_prefixes`** blocks every tool whose name begins with one of its entries, in upper or lower case and also if the
exact name is in `allow`. It can't recognize a tool that sends or deletes under another name.

**`pre_login`** is the absolute path of your own program, for example to connect a VPN. Only `login` runs it, once and
before the browser opens. Its only argument is the service ID. It gets no shell, no input, no terminal, a fixed `PATH`,
no other settings from your environment, and 10 seconds. Its output is dropped. It must belong to you or root, and
nobody else may be able to change it. If it fails, the login does not start.

**Pre-registered OAuth clients** need `issuer` and `client_id`. If the authorization server compares ports, set
`redirect_port` to a port other than the gateway's. Register the value that `validate` shows as `register_redirect_uri`,
where port 0 stands for any port. Only public clients with PKCE work, not client secrets. If you change a service's URL,
issuer, client, redirect port or scopes, a person has to log in again.

**Storage** needs an explicit choice:

- `file` works everywhere, including SSH, launchd and systemd. `state_dir` and the directories in it must be 0700, files
  0600, and no part of the path may be a symlink. On macOS, an access control list that allows anything to someone else
  is refused too, also if it was inherited. `ls -lde DIRECTORY` shows the list. The gateway never changes existing
  permissions, so remove the entry yourself or choose another `state_dir`. To encrypt the files, create a key outside
  `state_dir` and set `key_file`:

  ```sh
  mkdir -m 700 ~/.config/mcp-toolgate-key
  (umask 077 && openssl rand -hex 32 > ~/.config/mcp-toolgate-key/storage.key)
  ```

  Files that were written without the key, or with another one, are refused. Log in and add the clients again after a
  change, with a new `state_dir`.
- `keychain` keeps the service tokens in the macOS Keychain or Linux Secret Service, while a person is present. There is
  no fallback to files. See [Use the keychain](#use-the-keychain).

`login` needs a browser on the machine that runs it, because the callback goes to `127.0.0.1`.

The **audit log** in `state_dir` has only times, configured names, operations and outcomes. A file has at most 1 MiB.
Then it becomes `audit.jsonl.1`, and the three latest backups are kept. A larger file from an older version keeps its
size until it is the oldest one and is dropped. If an event can't be written, the gateway
refuses new operations until it is restarted.

## Templates

```sh
.venv/bin/mcp-toolgate init --template notion-readonly --url URL
.venv/bin/mcp-toolgate init --template github-readonly --url URL
.venv/bin/mcp-toolgate init --template gmail-read-draft --url URL
.venv/bin/mcp-toolgate init --template gmail-read-draft --allow-drafts --url URL
```

A template allows a short list of exact read tools. It blocks known tools that write, and everything that begins with
`send_`, `reply`, `forward` or `delete_`. The [template files](src/mcp_toolgate/templates) list the names, scopes and
assumptions, and you can change your copy.

- The names were not checked against the live services. After the login, compare them with `tools`. A wrong name allows
  nothing.
- A template has no URL. Take it from the documentation of the provider. The provider must support public OAuth clients
  with PKCE. If it has no dynamic registration, add `issuer` and `client_id`.
- **Scopes are not the protection.** The Notion and GitHub templates request what the service suggests, which can
  include writing. Creating Gmail drafts needs `gmail.compose`, which also permits sending. What blocks these calls is
  the policy in this gateway, so an application with its own login to the service is not limited.
- `gmail-read-draft` can't create drafts unless you add `--allow-drafts`.

## Run in the background

```sh
.venv/bin/mcp-toolgate service install --dry-run
.venv/bin/mcp-toolgate service install
.venv/bin/mcp-toolgate service status
.venv/bin/mcp-toolgate service uninstall
```

This runs `serve` in your own session, with launchd on macOS or `systemd --user` on Linux. It needs the `file` backend,
the installed command and no root. `--dry-run` shows the definition and the commands, and changes nothing.

- After the start, `install` waits up to 15 seconds. `healthy` is `true` only if the gateway answers (`gateway_ready`),
  the service manager has the job (`state` is `loaded` or `active`) and reports it as the job of this definition
  (`job_verified`). Otherwise the service stays installed. Run `doctor` then. If the definition file was replaced in the
  meantime, `install` fails with `service_not_owned`.
- On macOS, the gateway starts at each login of your account. launchd can't limit restarts, so it is not restarted after
  a failure. Run `service install` again. On Linux, systemd tries three times within two minutes.
- On Linux, user services end when you log out, unless an administrator turned on lingering for you.
- There is one background service for each account. A second `install` replaces it. After a change of the configuration,
  run `install` again to restart it.
- If replacing an installed service fails or is interrupted with Ctrl-C, **the earlier service may stay stopped**. The
  error says so, and what happened to the definition. After Ctrl-C, its code is `interrupted` and the exit code is 130.
  The earlier definition comes back only if nothing else has the name. If the new job can be running, the new
  definition stays. Look at `service status` and fix the cause before you run `service install` again.
- `uninstall` keeps logins, client keys, the configuration and the audit log. It also works if the configuration is
  damaged.
- A definition file that this command did not write, or that was replaced while it ran, is never changed.
- Before each stop, the service manager has to report the path and the command of the installed definition for the job.
  On Linux, it also has to say that it has loaded the current file. Otherwise the job is not stopped. `install` and
  `uninstall` then fail with `service_conflict`, or with `service_manager_failed` if there is no clear answer. This
  stays so until the name is free or the job is confirmed. Without a definition, `uninstall` does nothing.
- Before the start, the service manager has to report that there is no such job on macOS, or on Linux that it has loaded
  the new definition and does not run it. Without this clear answer, or if the file was replaced, nothing is started.
- On Linux, a new name has to be reported as `not-found`. Inactive and masked units also have it. If you edited or
  touched the definition yourself, systemd needs `systemctl --user daemon-reload` before it can confirm the job.
- `--dry-run` doesn't ask the service manager, so it can't show such a conflict. `condition` says so.

## Use the keychain

This is an attended alternative. A person has to start, restart and keep open the gateway in a local terminal. Set
`backend = "keychain"`, and follow the same steps with these commands in place of `serve` and `login`:

```sh
.venv/bin/mcp-toolgate serve --keychain           # In one terminal. Leave it in the foreground.
.venv/bin/mcp-toolgate login notes --keychain     # In another terminal.
```

- Only these two commands and `logout --keychain` can open the keychain. Before each request to it, they check for
  `--keychain`, for the foreground of a terminal and for SSH. If you move `serve` to the background, its calls fail with
  `keychain_refused` as soon as they need a token.
- `login --keychain` also stores the names of the service's tools in `state_dir`, with a time and bound to this service
  configuration. `tools` reads only this snapshot, so it works without a terminal. It shows `captured_at` and
  `age_seconds`. Log in again to renew it. A new login first removes the old names, so there are none if it fails later.
  If they can't be removed, the login does not start, and the old login and its names can still be there. The `catalog`
  in the reply of `login` is `saved`, or the reason why there is no snapshot.
- `status` shows `needs_foreground`, and `doctor` always warns, because they never open the keychain.
- If the system does not answer within 8 seconds, for example because a prompt is waiting, the process gives up the
  keychain until you restart it.
- Each `state_dir` has its own entries, also if it is a copy of another one. If you delete or copy it, log in again.
  Old entries stay in the keychain under the name `mcp-toolgate` until you remove them.
- Local client keys and the names of the tools stay in files.

## Limits

- Only tools are forwarded. Resources, prompts, sampling, progress and requests for more input are not.
- All local clients of a service act as the same logged-in person. The service can't tell them apart.
- Calls are never sent twice. If a response is lost, the client gets `outcome_unknown`, because the tool may have run.
- If a service rejects its token early, that call fails with `token_rejected`, and the next one tries to refresh the
  token. Only the command `tools` repeats its own read, once.
- If a login lacks a scope, calls fail with `insufficient_scope`. A refresh can't fix that, so a person has to.
- Tools whose schema uses `x-mcp-header` can fail, because the gateway does not send those headers.
- There is no command to remove a client, but `--replace` changes its key and services.

See [SECURITY.md](SECURITY.md) for what the gateway does and does not protect against.

## Develop

See [CONTRIBUTING.md](CONTRIBUTING.md), and [CHANGELOG.md](CHANGELOG.md) for what changed.

## License

MCP Toolgate uses the [MIT + No Capture License (MITNC-1.1)](LICENSE). It is source-available, not OSI open source. The
license excludes some organizations and uses, so read it before you use or share the code.

Section 2(d) lets an independent licensee that is not an Excluded Party send the code to a third-party AI service for
its own purposes that are not Excluded Uses. The service may only use it for inference in that session, short-lived
prompt caching and legally required security and abuse logging, strictly for that licensee, not for training.
