# Security

This is an early prototype that has had no independent review. Report a vulnerability privately to the maintainers of
the repository that you got it from, and don't include real tokens or keys.

## What it protects

- A client can list and call only tools that are in `allow` and not in `never`, with arguments that satisfy the
  constraint. The check runs in the gateway, before any request to the service.
- The gateway listens only on `127.0.0.1`. It checks a client key and its services first, and then the exact `Host`
  and `Origin`, so a website can't use it.
- Service tokens stay in the gateway. Local headers are not forwarded, redirects are refused, proxy settings from the
  environment are ignored, and services must use HTTPS unless they are on a loopback address.
- The audit log contains only a time, configured names, an operation and an outcome code. Logs of the SDK and the HTTP
  libraries are turned off, because they can contain URLs, arguments and tokens.
- Storage fails closed: wrong owners, modes, symlinks, damaged or planted encrypted records are errors. On macOS, so are
  access control lists of `state_dir`, its contents, the key file and its directory that allow anything to others.
- The keychain is opened only by `serve` and `login`, only with `--keychain`, and only in the foreground of a local
  terminal. This is checked again before each request.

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
- **The configuration file.** Its owner and mode are checked, but not its access control list. The names of tools in a
  `keychain` snapshot are as private as the other files, and can be out of date.

A call to the keychain can't be cancelled. After a timeout, the gateway stops using the keychain until it is restarted,
and the storage lock stays taken until the system call ends. On macOS, replacing an entry deletes the old one first, so
a failure in between can lose the login. The `file` backend replaces records atomically.

The gateway depends on details of `mcp==2.4.1`: OAuth refresh, transport retries and redirects. Run all tests before
you change that version.
