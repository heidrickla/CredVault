# Development

How to build, test and release CredVault. Usage is in the [README](../README.md).

## Build

Windows with the .NET 10 SDK:

| Command | Does |
|---|---|
| `dotnet build CredVault.sln` | Builds the app and the tests. |
| `dotnet run --project CredVault` | Runs the app. |
| `dotnet test CredVault.sln` | Runs the tests (below). |
| `dotnet list CredVault.sln package --vulnerable --include-transitive` | Dependency advisories; fix by upgrading. |

On Linux or macOS the solution compiles with `-p:EnableWindowsTargeting=true`; the tests and the app need Windows.

## Tests

The xUnit tests in `tests/CredVault.Tests/` use the real Windows Credential Manager of the signed-in user and spawn real child processes, so they run one at a time. Test credentials are named `CredVault:CVTEST_<id>` and removed by each test; anything left under that prefix after an interrupted run can be deleted in Credential Manager.

## Release

Changes go under the Unreleased heading of `CHANGELOG.md`. The version lives in `CredVault/CredVault.csproj` (`<Version>`) and changes only in the commit that prepares a release, which also turns Unreleased into that version's section. `build/release.ps1 -Version vX.Y.Z`, with the same version, publishes a self-contained single-file `win-x64` build, signs it with the code-signing certificate named by thumbprint in `CurrentUser\My` (unsigned with a warning when the certificate is absent), and writes the zip and its SHA-256 to `dist/`.

## CI

`.github/workflows/ci.yml` on push to `main` or `dev` and on pull requests:

| Job | Where | Runs |
|---|---|---|
| Secret scan (gitleaks) | forge and GitHub | gitleaks over the whole history |
| Build and test | GitHub, `windows-latest` | restore, Release build, `dotnet test` |

A local gitleaks hook (`.pre-commit-config.yaml`) blocks a hardcoded secret at commit time: `pip install pre-commit && pre-commit install`, once.

Dependabot (`.github/dependabot.yml`) proposes NuGet and GitHub Actions updates.

## Changes

- A fix comes with a test that fails without it.
- Secrets never go into a command line, a log line or a test's output.
- Commit messages follow Conventional Commits (`type(scope): description`).
