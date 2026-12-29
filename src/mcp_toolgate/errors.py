"""The only errors that reach users, clients and the audit log. None of them quotes untrusted text."""

from collections.abc import Iterator

MESSAGES = {
    "usage": "Invalid command line. Run mcp-toolgate --help.",
    "internal_error": "Unexpected internal error.",
    "interrupted": "The command was interrupted.",
    # Configuration
    "config_missing": "The configuration file can't be read.",
    "config_permissions": "The configuration must be a regular file that only its owner can write, and have no macOS "
    "ACL that allows others.",
    "config_invalid": "The configuration is invalid.",
    "config_exists": "The configuration file already exists. Nothing was changed.",
    "unknown_service": "This service is not in the configuration.",
    "arguments_not_json": "The arguments must be one JSON object.",
    # Storage
    "unsafe_storage": "Storage must be owner-only (0700 directories, 0600 files, and no macOS ACL that allows others), "
    "and its path must have no symlinks.",
    "storage_tampered": "A stored record can't be authenticated or read.",
    "storage_busy": "Another process holds the storage lock.",
    "storage_failed": "The storage operation failed.",
    "bad_key_file": "The storage key file must contain 64 hexadecimal characters.",
    "keychain_refused": "The keychain needs --keychain in a local foreground terminal. It is never used unattended.",
    "keychain_unavailable": "The keychain is unavailable.",
    "keychain_timeout": "The keychain did not answer in time. Restart the command to try again.",
    "catalog_missing": "No tool names are stored for this service configuration. "
    "A person has to run mcp-toolgate login with --keychain for this service.",
    # Local commands
    "launcher_missing": "The installed mcp-toolgate command was not found next to this Python. Install the package "
    "first.",
    "pre_login_failed": "The pre_login command is unsafe, failed or did not finish in time. The login did not start.",
    "root_refused": "The service belongs to one person. Run this without root.",
    "service_keychain": "A background service can't use the keychain. Use the file backend, or run serve --keychain in "
    "a terminal.",
    "service_unsupported": "Services need launchd on macOS or systemd on Linux.",
    "service_path_unsupported": "The path of the command or the configuration has characters that the service manager "
    "can't use.",
    "service_conflict": "The service manager has a job or unit named mcp-toolgate that is not confirmed to be the "
    "installed service of this command. It was not stopped. Check service status.",
    "service_not_owned": "The service definition was not written by mcp-toolgate, so it was not changed.",
    "service_manager_failed": "The service manager refused or did not answer in time. It needs the login session of "
    "this person. Check service status.",
    # Clients
    "client_exists": "This client already exists. Use --replace to rotate its key and set its services.",
    "client_unknown": "This client is unknown or may not use this service. Run client add.",
    "client_rejected": "The local client key was rejected.",
    "scope_denied": "This client may not use this service.",
    "request_rejected": "The request has invalid or repeated headers.",
    # OAuth
    "interactive_required": "Login needs a person at a foreground terminal.",
    "browser_unavailable": "No browser could be opened on this machine.",
    "login_busy": "Another login or logout of this service is still running. Finish or stop it, and then try again.",
    "login_required": "A person has to run mcp-toolgate login for this service.",
    "login_timeout": "The login was not finished in time.",
    "login_failed": "The login failed. No new authorization was saved.",
    "consent_denied": "Consent was denied. No new authorization was saved.",
    "preregistration_required": "The authorization server needs a pre-registered client_id.",
    "auth_unavailable": "The authorization server or token storage is temporarily unavailable.",
    "auth_failed": "Authorization failed.",
    "token_rejected": "The service rejected the access token and did not accept the request. The gateway tries "
    "to renew the token for the next one.",
    "insufficient_scope": "The login lacks a permission that the service requires. Repeating the request does "
    "not help. A person has to review the scopes and the consent.",
    # Policy
    "blocked_never": "This tool is blocked by never or never_prefixes.",
    "blocked_not_allowed": "This tool is not in the allow list.",
    "blocked_arguments": "The arguments do not satisfy the configured constraint.",
    # Forwarding
    "port_unavailable": "The gateway port is not available.",
    "gateway_unavailable": "The local gateway is not reachable. Start mcp-toolgate serve.",
    "upstream_unavailable": "The service can't be reached or does not speak MCP.",
    "upstream_rejected": "The service rejected the request.",
    "input_required": "The tool asked for additional input, which the gateway does not support.",
    "outcome_unknown": "No reliable response arrived. The tool may have run. Check before you repeat the call.",
    "audit_unavailable": "The audit log can't be written, so the gateway refuses to continue.",
}


class ToolgateError(Exception):
    """An error with a stable code. Pass only trusted text, such as a configuration path, as `detail`."""

    def __init__(self, code: str, detail: str | None = None) -> None:
        self.code = code
        self.detail = detail
        self.message = MESSAGES[code] + (f" {detail}" if detail else "")
        super().__init__(self.message)


class Interrupted(KeyboardInterrupt):
    """An interruption that left something that the person has to know. Pass only trusted text."""

    def __init__(self, detail: str) -> None:
        self.error = ToolgateError("interrupted", detail)
        super().__init__(self.error.message)


def causes(error: BaseException | None) -> Iterator[BaseException]:
    """Yield `error`, the members of exception groups, and everything that explicitly caused them."""
    if error is None:
        return
    yield error
    if isinstance(error, BaseExceptionGroup):
        for member in error.exceptions:
            yield from causes(member)
    yield from causes(error.__cause__)
