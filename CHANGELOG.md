# Changelog

## Unreleased

### Added

- `init` writes a configuration that allows nothing. The templates `notion-readonly`, `github-readonly` and
  `gmail-read-draft` allow read tools, and `--allow-drafts` adds the creation of Gmail drafts.
- `never_prefixes` blocks tools by the beginning of their names, also if they are in `allow`.
- `service install`, `uninstall` and `status` run the gateway with launchd or `systemd --user`, with `--dry-run`. They
  stop a job only if the service manager reports it as that of the installed definition, start one only after a clear
  report and an unchanged definition file, and never replace or delete the definition file of another program.
- `logout` deletes the stored login and tool names of one service.
- `client add` returns the exact setup for the application, and how to verify it. It needs the installed command.
- `status` shows for each service whether it is reachable, accepts the token and offers the allowed tools. It ends in
  time also if storage hangs.
- `pre_login` runs a local program before a login.
- A setup guide for agents, instructions for contributors, and CI for macOS and Linux.

### Changed

- The license is [MITNC-1.1](LICENSE). It is source-available, not OSI open source. Section 2(d) covers the use of
  third-party AI services by independent licensees that are not Excluded Parties.
- The audit log is rotated at 1 MiB, with three backups. Processes and threads share a lock.
- `gateway_listening` in `status`, and `doctor`, now need the answer of this gateway instead of any open port. The check
  adds a `client_rejected` event to the audit log.
- `status` reports a login that can't be read as `unknown`, instead of failing. `doctor` still fails.
- A service that answers with a redirect is `upstream_rejected` instead of `upstream_unavailable`, except after a call
  was sent, which stays `outcome_unknown`.
- `client add` and `service install` use the real paths of the configuration and the command, without symlinks.

### Security

- Requests with repeated or blank `Host`, `Origin`, `Content-Type` or `Authorization` headers, or with another media
  type than JSON, are refused.
- A keychain login withdraws the old tool names before it starts, so that a failure can't leave them in use.
- Overlapping logins and logouts of one service are refused with `login_busy`.
- A configuration file with a macOS access control list that allows something to others is refused.

## 0.1.0

- First prototype: a local gateway with shared OAuth logins, exact tool policies and a stdio bridge.
