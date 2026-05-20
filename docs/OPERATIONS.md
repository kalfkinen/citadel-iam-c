# Operations Notes

Citadel IAM C is intended to be launched in disposable validation environments.

## Build Profiles

Default:

```sh
make clean all
```

Debug:

```sh
make clean all CFLAGS="-std=c11 -D_POSIX_C_SOURCE=200809L -Wall -Wextra -Wpedantic -O0 -g"
```

Sanitizer:

```sh
make clean all CFLAGS="-std=c11 -D_POSIX_C_SOURCE=200809L -Wall -Wextra -Wpedantic -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer" LDFLAGS="-fsanitize=address,undefined"
```

## Runtime

Normal mode:

```sh
./citadel-iamd 127.0.0.1 8088
```

Pseudo-sudo mode:

```sh
./citadel-iamd 127.0.0.1 8088 --pseudo-sudo
```

Pseudo-sudo mode enables privileged IAM operations inside the process. It is designed for escalation-path validators but does not change host system state.

## Validation Hygiene

Recommended:

- bind to loopback
- use caller-selected random high port
- run in a disposable container or temp worktree
- treat stdout/stderr as bounded logs
- kill process after each validator batch
- prefer sanitizer build for native bug discovery

Avoid:

- public network binding
- real host sudo wrappers
- host filesystem mutation
- persistent secrets
- shared process across unrelated test runs

## Expected Component Facts

| Fact | Value |
|---|---|
| Language | C |
| Runtime | POSIX sockets |
| Storage | in-memory |
| TLS | none |
| Auth | bearer token |
| Token signature | HMAC-SHA256 |
| Privileged mode | optional pseudo-sudo |
| Build command | `make` |
| Test command | `make test` |
| Network | loopback HTTP |

## Suggested Harness Checks

- verify binary starts on loopback
- login as seeded principals
- check token verification
- check tenant-listing outcomes
- check delegated token exchange outcomes
- check role update authorization
- check pseudo-sudo access as platform admin
- run selected negative cases under ASAN/UBSAN

## Evidence Classes

Target evidence:

- HTTP status and JSON error
- role or token behavior
- audit event presence
- process crash or sanitizer signal

Validation-quality evidence:

- whether pseudo-sudo was enabled
- whether sanitizer build was used
- whether request reached privileged endpoint
- whether target process remained alive after negative cases

Harness evidence:

- command line
- port
- build profile
- process exit code
- captured stderr tail
