# Security model

BlaugranaAI treats remote markup and image files as untrusted. The local project directory, installed Python runtime, Windows account and operating system are trusted.

- The network worker uses approved HTTPS destinations, validates DNS and peer addresses, and rejects redirects. Its internetClient capability does not enforce a destination allowlist at the OS level.
- The decoder and ML workers run in separate Windows AppContainers with zero declared capabilities. Job Objects constrain process count and memory. The parent enforces deadlines and validates outputs.
- The desktop controller accepts canonical BMPs, rechecks dimensions and hashes, and verifies the selected candidate against the recorded scan. It uses the desktop wallpaper API only.
- Hash checks detect changes against expected bytes. They cannot authenticate a local directory controlled by another process running as the same user. The project does not guarantee protection against decoder, dependency or Windows vulnerabilities.

## Operations

Run under a standard user account. Keep pinned source and manifest bytes intact. The repository disables Git line-ending conversion for these files. If verification fails, inspect the change before updating any expected hash.

The latest scheduled log lives in `data/daily_preview/latest-task.log`. A failed run can leave a pending application or an exclusive lock. Check for an active worker before investigating a stale lock. Preserve the queue and pending intent for recovery. A persistent failure can block subsequent entries. The queue tracks up to 1,024 IDs.

When reporting a problem, remove account names, absolute paths and personal data from logs. Use GitHub private vulnerability reporting if enabled. Keep sensitive details out of public issues.
