# NeroFS — Configuration reference

> Status: **Accepted**; schema version 1 **Implemented** (WP-1.1c). Keys are added by the work package that
> first reads them; a key that nothing reads does not exist.

One declarative TOML file, `/etc/nerofs/nerofs.toml` by convention (`DEPLOYMENT_ARCHITECTURE.md`
§2.2). A complete example with every default is in
[`config/nerofs.example.toml`](../config/nerofs.example.toml).

## Rules

- **Unknown keys are errors**, at every level. A misspelt key never becomes a silently ignored
  setting.
- **`config_version` is required** and must be a top-level key (before the first `[table]`). A
  syntactically valid file written for a newer schema is refused with an upgrade message before
  any schema check, so its new keys are not reported as typos.
- **`config_version` is an integer in every schema.** The version probe reads it as an integer
  before any schema check, so a binary that meets a newer schema can say "newer than this binary
  supports". A future schema may change the other keys but not the type of `config_version`.
- The file must be UTF-8 and at most 1 MiB. Errors give the line and column when the problem has
  a position.
- Secrets are never inlined (`DEPLOYMENT_ARCHITECTURE.md` §2.2); schema version 1 has none.

## Commands

| Command | Effect | Exit status |
|---|---|---|
| `nerofs-server check --config <path>` | Validates the file and prints `configuration is valid` | 0 valid · 1 invalid or unreadable · 2 usage error |
| `nerofs-server --config <path>` | Loads the file, starts logging, then refuses to start because no service is implemented yet (Phase 1) | 1 |

## Keys (schema version 1)

| Key | Type | Default | Meaning |
|---|---|---|---|
| `config_version` | integer | required | Schema version; must be `1` |
| `log.level` | `error` \| `warn` \| `info` \| `debug` \| `trace` | `info` | Most verbose level written |
| `log.format` | `text` \| `json` | `text` | Log format on standard error; `json` writes one object per line |
