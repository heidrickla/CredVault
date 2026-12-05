# CredVault

A Windows tool that stores test credentials in the Windows Credential Manager and injects them as environment variables into one child process, so a coding agent such as Claude Code works with credential names and never sees the values.

## Quickstart

Requirements: Windows 10 or 11 on x64, and the .NET 10 SDK (WPF is part of the SDK on Windows). A prebuilt, signed, self-contained build is on the [Releases](https://github.com/heidrickla/CredVault/releases) page and needs no SDK.

```powershell
git clone https://github.com/heidrickla/CredVault; cd CredVault; dotnet run --project CredVault -c Release
```

Example, in the window that opens:

1. Add a credential named `TEST_DB_PASSWORD` with any value.
2. Check it, enter the command `cmd /c echo the password is %TEST_DB_PASSWORD%`, and press Launch.
3. The log shows `the password is «redacted»`, then `process exited, code 0`.

Test code reads the value by name, such as `Environment.GetEnvironmentVariable("TEST_DB_PASSWORD")` or `os.environ["TEST_DB_PASSWORD"]`, so the agent writing it only ever needs the name.

## How it works

| Step | Detail |
|---|---|
| Storage | Values go to the Windows Credential Manager (`advapi32.dll` `CredWrite`, `CredRead`, `CredDelete`, `CredEnumerate`), encrypted at rest with DPAPI for your Windows account, persisted at `CRED_PERSIST_LOCAL_MACHINE` scope, under `CredVault:<name>`. The app lists only names with that prefix. |
| Reference | You name a credential; test code reads the environment variable of that name. |
| Injection | Launch starts one child process with the checked values in its own environment block only (`System.Diagnostics.Process`, which calls `CreateProcess`). Nothing is written to a file, and the app's log shows names, never values. |

## Managing credentials

| Action | Behavior |
|---|---|
| Add | Name and secret, stored under `CredVault:<name>`. |
| Edit | Replaces the stored value in place through `CredWrite` under the same name. The dialog never reads the current secret back; the name is read-only because it is the storage key. |
| Remove | Deletes from Credential Manager, then re-reads the list from the store so the UI shows what is persisted. |
| Selection | Every credential starts unchecked, and a launch injects only the checked ones. Add, edit and remove keep the current checks; a new credential starts unchecked. |

## Launching

| Behavior | Detail |
|---|---|
| Launch button | Disabled while the command box is empty and while a child process runs. |
| Start errors | A bad path, denied access or a non-executable gives an inline error. |
| Quoting | A path with spaces can be quoted, such as `"C:\Program Files\app\tool.exe" --flag`. |
| Cancel | Ends the whole process tree, children of a shell or wrapper included. |
| Last command | The last launched command line is kept in `%AppData%\CredVault\settings.json` across restarts; that file holds no secrets. |
| Theme | Dark, including the window title bar. |

## Guardrails

| Guardrail | What it does |
|---|---|
| Output redaction | Every stdout and stderr line of the child is scrubbed of each injected value before it reaches the log, longest value first, so one secret inside another leaves no remnant. It matches whole, contiguous occurrences. |
| Command-line secret rejection | A launch is refused before the process starts when any stored credential's value, checked or not, is in the command line, with an inline error naming the credential. This keeps values out of the child's command line, which other processes can read, and out of the saved command. The check compares one-way HMAC-SHA256 fingerprints under a random per-process key, and rereads store timestamps each launch so edits made outside the app (`cmdkey`, Control Panel) count. |
| Name validation | Names must be valid environment variable names (no `=`, whitespace or control characters); loader- and security-sensitive names (`PATH`, `COMSPEC`, CLR profiler hooks and others) are refused. |
| Executable search | A bare command name resolves through System32, the Windows directory, then absolute `PATH` entries, never the current or application directory; `NoDefaultCurrentDirectoryInExePath` is set as well. Native libraries load from System32 only. |
| Pinned, verified launch | Before any secret is read, the resolved executable is held open so it cannot be changed, deleted or renamed before `CreateProcess`; a `.cmd` or `.bat` stays held until the child exits, because `cmd.exe` reads it line by line. Its SHA-256 is logged and compared with the last launch of the same path, with a confirmation prompt if it changed. A signed image whose digest no longer matches its Authenticode signature is refused; unsigned executables run and are labeled in the log. The check covers the executable image: `pwsh -File test.ps1` verifies `pwsh.exe`, and the script is your own test code. |

## Security model

| Scope | Detail |
|---|---|
| In this app's memory | Secrets are held as `SecureString` where the UI and fingerprinting handle them. `ProcessStartInfo.Environment` and the redaction set hold managed strings for the child's lifetime; the redaction set is dropped once both output streams drain. |
| In the child | The environment is plaintext in the child's own memory, as for every process. Redaction sees only the child's stdout and stderr: a value the child transforms (encoded, split, in a URL), writes to its own log file or sends over the network is outside it. |
| Access | Anyone signed in as your Windows user can read the stored values; there is no access control beyond the Windows login. CredVault is for local development and testing under one Windows account. |

Reporting a vulnerability: [SECURITY.md](SECURITY.md).

## Project layout

| Path | Contents |
|---|---|
| `CredVault/MainWindow.xaml`, `.xaml.cs` | Credential list, launcher, log |
| `CredVault/AddCredentialWindow.xaml`, `.xaml.cs` | Add and edit dialog |
| `CredVault/Models/` | `CredentialEntry` (UI row), `CredentialSelection` (checks kept across reloads) |
| `CredVault/Native/` | `CredentialManager` (`advapi32.dll` P/Invoke), `AuthenticodeVerifier`, `WindowTheming` (dark title bar) |
| `CredVault/Services/` | `ProcessLauncher` (injection, launch, redaction), `CredentialCache` (fingerprints), `AppSettings` (last command) |
| `CredVault/Themes/DarkTheme.xaml` | Dark theme |
| `tests/CredVault.Tests/` | xUnit tests against the real Credential Manager and real child processes |
| `build/release.ps1` | Signed, self-contained release build |

## Documentation

| Document | Contents |
|---|---|
| [docs/development.md](docs/development.md) | Contribution guide: build, tests, release, CI, commit rules |
| [CHANGELOG.md](CHANGELOG.md) | Changes in each release |
| [SECURITY.md](SECURITY.md) | Supported versions and private vulnerability reporting |
| [LICENSE](LICENSE) | MIT |
