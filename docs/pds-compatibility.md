# PDS & Spaces Compatibility

`atlens` talks to your ATProto Personal Data Server (PDS) over standard HTTP XRPC—no custom PDS plugins or database access are required.

## Supported PDS Modes

| Mode | Works with | Notes |
| :--- | :--- | :--- |
| **Spaces + Public repo** | Spaces-enabled PDS (`@atproto/pds` 0.6.x+ with `com.atproto.personalspace`) | Automatically discovers all spaces via `com.atproto.space.listSpaces`, incrementally syncs repo ops, fetches Space blobs, and also indexes public collections (unless `--no-public` is set). |
| **Public repo only** | Standard ATProto PDS (e.g., `bsky.social` or self-hosted PDS without Spaces) | If `com.atproto.space.listSpaces` returns `404`, `501`, or `XRPCNotSupported`, `atlens` logs a warning and smoothly falls back to syncing your public repo collections and blobs. |

## Authentication & App Passwords

`atlens` authenticates with `com.atproto.server.createSession` and proactively refreshes sessions via `com.atproto.server.refreshSession` (every 45 minutes or on `ExpiredToken`).

- On public PDSs (such as `bsky.social`), use a dedicated **App Password** for `PDS_ACCOUNT_PASSWORD` rather than your main account password.
- When syncing private Spaces or writing records via `push-session`, ensure your session/account has permission to access the target `personalspace`.

## XRPC Endpoints Used

**Authentication**
- `com.atproto.server.createSession`
- `com.atproto.server.refreshSession`

**ATProto Spaces (`personalspace`)**
- `com.atproto.space.listSpaces` (read — skipped cleanly if unsupported)
- `com.atproto.space.listRepoOps` (incremental read via `since` rev cursor)
- `com.atproto.space.getBlob` (read, bounded by `--max-blob-bytes`)
- `com.atproto.space.putRecord` / `com.atproto.repo.uploadBlob` (only used by `atlens push-session`)
- `com.atproto.space.createSpace` / `com.atproto.space.deleteRecord` (library client helpers)

**Public Repository**
- `com.atproto.repo.describeRepo`
- `com.atproto.repo.listRecords`
- `com.atproto.sync.getBlob` (bounded by `--max-blob-bytes`)
