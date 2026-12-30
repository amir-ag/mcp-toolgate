# Security

This is an early prototype that has had no independent review.

## Report a vulnerability

Report it in private. Don't put details in issues, pull requests or public comments.

- **If you have private access to the repository:** contact @amir-ag directly, through the private channel that was used
  to arrange your access.
- **If you can't use that channel:** open an issue that mentions @amir-ag and asks only for a secure contact. Don't say
  what the problem is or which part it affects. Send the details only after you have a secure contact.
- **After the public release:** if GitHub shows "Report a vulnerability" for this repository, you can use
  [the private report form](https://github.com/amir-ag/mcp-toolgate/security/advisories/new). It works only when it is
  enabled. If it is not, ask for a secure contact as described above.

Never include real tokens, keys or private data, not even in a private report. Use made-up values to show the problem.

## What it protects

- A client can list and call only tools that are in `allow` and not in `never`, with arguments that satisfy the
  constraint. `never_prefixes` also wins over `allow`. The check runs in the gateway, before any request to the service.
- The gateway listens only on `127.0.0.1`. It checks a client key and its services first, and then the exact `Host`
  and `Origin`, so a website can't use it. Repeated or blank headers and other content types than JSON are refused.
- Service tokens stay in the gateway. Local headers are not forwarded, redirects are refused, proxy settings from the
  environment are ignored, and services must use HTTPS unless they are on a loopback address.
- The audit log contains only a time, configured names, an operation and an outcome code. It has at most four files of 1
  MiB, so old events are lost. A file from an older version can be larger. If an event can't be written, the gateway
  refuses further operations. Logs of the SDK and the HTTP libraries are turned off, because they can contain URLs,
  arguments and tokens.
- Storage fails closed: wrong owners, modes, symlinks, damaged or planted encrypted records are errors. On macOS, so are
  access control lists of `state_dir`, its contents, the configuration, the key file and its directory that allow
  anything to others.
- A `keychain` login first withdraws the stored tool names of that service. If that fails, the login does not start, so
  the old names can still be there, but only together with the old login. After that, a failure leaves no names.
- Only one login or logout of a service configuration runs at a time, until its tokens and tool names are stored. So
  `tools` can't show the names of another login, and a login can't store tokens after a logout that reported success.
- `service` stops a background job only if the service manager itself reports the path and the command of the definition
  that `service install` wrote. A name, a mark in a file or a missing answer is not enough. It starts one only after a
  clear answer too, and checks the file again after that answer and before it reports success. Definition files are
  published without replacing another one, and only removed if they are still the same file. What the service manager
  reports is never shown or logged.
- The keychain is opened only by `serve`, `login` and `logout`, only with `--keychain`, and only in the foreground of a
  local terminal. This is checked again before each request.

## What it does not protect

- **Your own account.** Any process that runs as you can read the files, including the client keys and the encryption
  key. Client keys separate well-behaved applications, not hostile ones. For isolation, run the gateway as another user.
- **A direct path.** If an application can also reach the service with its own login, the policy does not apply there.
- **What a tool does.** Names, descriptions and results come from the service and are passed on unchanged. They can
  contain prompt injection, and an allowed tool can do more than its name says.
- **Rollback.** Encryption detects changed and swapped records, but not an older copy of the same record.
- **Shared login.** All local clients act as the same person, with all scopes of that login.
- **Lost responses.** After `outcome_unknown`, the gateway can't tell whether a write happened.
- **Presence is not consent.** A foreground terminal does not prove that a person is there. An agent that controls a
  terminal could run `login`, so its instructions forbid that.
- **The configuration file.** Its mode may let others read it, because it holds no secret. The names of
  tools in a `keychain` snapshot are as private as the other files, and can be out of date.
- **Who listens on the port.** `status`, `doctor` and `service` recognize the gateway by its answer, which any local
  process could imitate. They send no key, but the stdio bridge sends its key to whatever listens on the port.
- **Changes at the same instant.** Service managers can only stop a job by its name, and start what the name or the path
  has at that moment. If another program replaces the job or the file between the last check and the command, that one
  is stopped or started. `launchctl print` has no stable format, so after a change by Apple, `service` could refuse to
  stop its own job.
- **Local events in the audit log.** Any local process can cause `client_rejected` events, and so push out older ones.
- **Scopes.** A template does not limit the login itself. A Gmail login that can create drafts can also send.
- **The provider's side of a logout.** `logout` deletes the local tokens, but does not revoke them.
- **The `pre_login` program.** It runs with all rights of your account.

A call to the keychain can't be cancelled. After a timeout, the gateway stops using the keychain until it is restarted,
and the storage lock stays taken until the system call ends. On macOS, replacing an entry deletes the old one first, so
a failure in between can lose the login. The `file` backend replaces records atomically.

The gateway depends on details of `mcp==2.4.1`: OAuth refresh, transport retries and redirects. Run all tests before
you change that version.
