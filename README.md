# ProjectAnalyser

\<p align="center">   \<img src="docs/images/projectanalyser-banner.png" alt="ProjectAnalyser Banner" width="100%"> \</p>

\<p align="center">   \<strong>A Lightweight, Privacy-Focused, Multi-Language Static Code Analysis & Security Scanning Tool.\</strong> \</p>

\<p align="center">   Analyze source code, identify potential security risks, detect code quality issues, and generate detailed reports — without executing your code. \</p>

\<p align="center">   \<img src="[https://img.shields.io/badge/Python-3.10%2B-blue?logo=python](https://img.shields.io/badge/Python-3.10%2B-blue?logo=python)" alt="Python 3.10+">   \<img src="[https://img.shields.io/badge/Languages-14-green](https://img.shields.io/badge/Languages-14-green)" alt="14 Languages">   \<img src="[https://img.shields.io/badge/Platform-Windows%20%7C%20Linux-lightgrey](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux-lightgrey)" alt="Platforms">   \<img src="[https://img.shields.io/badge/Analysis-Static%20Analysis-purple](https://img.shields.io/badge/Analysis-Static%20Analysis-purple)" alt="Static Analysis">   \<img src="[https://img.shields.io/badge/Privacy-Local--First-success](https://img.shields.io/badge/Privacy-Local--First-success)" alt="Local First">   \<img src="[https://img.shields.io/badge/License-Apache%202.0-blue](https://img.shields.io/badge/License-Apache%202.0-blue)" alt="Apache 2.0"> \</p>

---

## Table of Contents

- [Overview](#overview)
- [Project Links](#project-links)
- [Key Features](#key-features)
- [Supported Languages](#supported-languages)
- [Screenshots](#screenshots)
- [Analysis Architecture](#analysis-architecture)
- [Security Analysis](#security-analysis)
- [Requirements](#requirements)
- [Installation](#installation)
- [Quick Start](#quick-start)
- [Usage](#usage)
- [Configuration](#configuration)
- [Dependency Vulnerability Lookup](#dependency-vulnerability-lookup)
- [Reports](#reports)
- [Exclusions](#exclusions)
- [Security and Privacy](#security-and-privacy)
- [File Size Limits](#file-size-limits)
- [Development and Testing](#development-and-testing)
- [Known Limitations](#known-limitations)
- [Roadmap](#roadmap)
- [Contributing](#contributing)
- [Author and Maintainer](#author-and-maintainer)
- [License](#license)

---

## Overview

**ProjectAnalyser** is a local-first static code analysis and security CLI tool designed to inspect source code, identify potential security vulnerabilities, detect structural and code quality issues, and generate comprehensive analysis reports.

It analyzes source code without executing it and supports **14 programming languages** through Python's built-in AST and Tree-sitter grammars.

ProjectAnalyser combines syntax analysis, code quality checks, security pattern detection, secret scanning, limited taint analysis, dependency vulnerability checks, and infrastructure configuration analysis in a single command-line application.

The tool is designed for developers who want an accessible way to analyze their projects while keeping their source code local.

### Why ProjectAnalyser?

- Analyze multiple programming languages using one CLI tool.
- Detect syntax errors and selected structural issues.
- Identify potentially dangerous code patterns.
- Scan for accidentally exposed credentials and tokens.
- Track selected input-to-sink flows in supported languages.
- Inspect dependency manifests for known vulnerabilities.
- Analyze selected infrastructure and configuration files.
- Generate Terminal, JSON, and standalone HTML reports.
- Keep source code and analysis processing local during ordinary scans.

## Project Links

| Resource               | Link                                                                     |
| ---------------------- | ------------------------------------------------------------------------ |
| Homepage / Repository  | [ProjectAnalyser](https://github.com/hamada-cool/ProjectAnalyser)        |
| GitHub Repository      | [View Source Code](https://github.com/hamada-cool/ProjectAnalyser)       |
| Issues and Bug Reports | [Report an Issue](https://github.com/hamada-cool/ProjectAnalyser/issues) |
| Maintainer Profile     | [@hamada-cool](https://github.com/hamada-cool)                           |

---

## Key Features

### 1. Multi-Language Analysis

Supports 14 programming languages through Python's standard-library AST and Tree-sitter grammars.

### 2. Syntax Analysis

Detects parser-level syntax errors in supported source files.

### 3. Code Quality Analysis

Identifies selected structural issues, long lines, and TODO/FIXME comments.

### 4. Security Analysis

Detects selected potentially dangerous code patterns, security-related function calls, and interpolated-string patterns.

### 5. Secret Scanning

Identifies common credential and token formats while ensuring detected secret values are not exposed in finding evidence.

### 6. Limited Taint Analysis

Tracks selected input-to-sink flows in Python, JavaScript, and TypeScript.

The analysis supports selected direct calls to unique top-level helpers within the same file.

### 7. Dependency Vulnerability Analysis

Checks supported local dependency manifests and optionally queries OSV.dev for known vulnerability information.

### 8. Infrastructure Security Checks

Analyzes selected configurations involving:

- Docker
- Docker Compose
- Kubernetes
- GitHub Actions
- Environment configuration
- TLS configuration

### 9. Configurable Rules

Supports:

- Rule enablement and disablement.
- Rule severity customization.
- Language-specific settings.
- JSON configuration.
- File and directory exclusions.

### 10. Multiple Reporting Formats

Generates three types of reports:

- Terminal output.
- Structured JSON.
- Standalone HTML.

### 11. Local-First Privacy

Ordinary scans run locally without uploading source code or making network requests.

---

## Supported Languages

ProjectAnalyser supports 14 programming languages.

| Language   | Parser / AST Engine  | Analysis Coverage                                                              |
| ---------- | -------------------- | ------------------------------------------------------------------------------ |
| Python     | Standard-library AST | Syntax, selected quality and security checks, bounded same-file taint analysis |
| JavaScript | Tree-sitter          | Syntax, selected structural and security checks, limited taint analysis        |
| TypeScript | Tree-sitter          | Syntax, selected structural and security checks, limited taint analysis        |
| Java       | Tree-sitter          | Syntax, selected function, class, call, and security checks                    |
| PHP        | Tree-sitter          | Syntax, selected function, class, call, and security checks                    |
| Go         | Tree-sitter          | Syntax, selected function, type, call, and security checks                     |
| C          | Tree-sitter          | Syntax, selected function, struct, call, and security checks                   |
| C++        | Tree-sitter          | Syntax, selected function, class, call, and security checks                    |
| C#         | Tree-sitter          | Syntax, selected function, class, call, and security checks                    |
| Rust       | Tree-sitter          | Syntax, selected function, type, call, and security checks                     |
| Ruby       | Tree-sitter          | Syntax, selected function, class, call, and security checks                    |
| Kotlin     | Tree-sitter          | Syntax, selected function, class, call, and security checks                    |
| Swift      | Tree-sitter          | Syntax, selected function, class, and call checks                              |
| Dart       | Tree-sitter          | Syntax, selected function, class, and call checks                              |

**Important:** Analysis coverage differs between languages. Python, JavaScript, and TypeScript currently have limited same-file taint analysis. Other languages do not have equivalent taint coverage.

---

## Screenshots

Screenshots of actual ProjectAnalyser output can be added here.

### Terminal Analysis

\<p align="center">   \<img src="docs/images/terminal-report.png" alt="ProjectAnalyser Terminal Report" width="90%"> \</p>

### JSON Report

\<p align="center">   \<img src="docs/images/json-report.png" alt="ProjectAnalyser JSON Report" width="90%"> \</p>

### HTML Report

\<p align="center">   \<img src="docs/images/html-report.png" alt="ProjectAnalyser HTML Report" width="90%"> \</p>

*Replace these image paths with screenshots captured from the actual application.*

---

## Analysis Architecture

ProjectAnalyser uses a shared parsing architecture to avoid unnecessary repeated parsing during analysis.

### Parsing Engines

- Python files are parsed using the standard-library AST.
- The other 13 languages use their corresponding Tree-sitter grammars.

### Shared Parse Service

A shared Parse Service caches each file's source and parse result during a scan.

Compatible analyzers reuse these results, and the orchestrator releases them after analysis to limit parser memory usage.

### Tree-sitter Adapters

Tree-sitter adapters expose normalized information about:

- Functions.
- Classes.
- Calls.
- Selected language-specific structures.

Some language-specific structures, such as Go, C, and Rust type records, do not infer methods represented separately by their grammars.

### Generic Quality Analysis

The generic quality analyzer applies language-neutral checks across all 14 configured languages, including:

- Long-line detection.
- TODO comment detection.
- FIXME comment detection.

---

## Security Analysis

ProjectAnalyser combines selected static security checks with limited taint analysis.

### Security Checks

Current security checks include:

- AST-visible call-name indicators.
- Interpolated-string patterns.
- Selected potentially dangerous function calls.
- Secret and credential pattern detection.
- Selected input-to-sink flows.

### Taint Analysis

The taint engine tracks selected request-input sources to security-sensitive sinks.

Supported languages:

- Python.
- JavaScript.
- TypeScript.

Selected sink categories include:

- SQL operations.
- HTML output.
- Network operations.
- File operations.
- Shell operations.

The engine can follow direct calls to unique top-level helper functions within the same file.

### Taint Analysis Limitations

This is bounded analysis, not comprehensive data-flow tracking.

It does not fully model:

- Return-value flows.
- Indirect function calls.
- Aliased calls.
- Cross-file data flows.
- Type information.
- Sanitizers.
- Framework-specific sources.

Other supported languages do not currently have equivalent taint analysis coverage.

---

## Requirements

Before installing ProjectAnalyser, ensure that your system has:

- Python 3.10 or newer.
- Windows or Linux.
- Internet access only when explicitly enabling OSV.dev lookups.

### Dependencies

The `tree-sitter-language-pack` dependency provides the configured language grammars.

No external language runtime or project-specific dependency installation is required to scan supported source files.

---

## Installation

### Windows

**1. Clone the repository**

```bash
git clone https://github.com/hamada-cool/ProjectAnalyser.git
cd ProjectAnalyser
```

**2. Create a virtual environment**

```bash
python -m venv .venv
```

**3. Activate the environment**

PowerShell:

```powershell
.\.venv\Scripts\Activate.ps1
```

**4. Install ProjectAnalyser**

For development installation with testing and linting dependencies:

```bash
python -m pip install -e ".[dev]"
```

For regular installation:

```bash
python -m pip install .
```

**5. Verify the installation**

```bash
projectanalyser --help
projectanalyser version
```

### Linux

**1. Clone the repository**

```bash
git clone https://github.com/hamada-cool/ProjectAnalyser.git
cd ProjectAnalyser
```

**2. Create a virtual environment**

```bash
python3 -m venv .venv
```

**3. Activate the environment**

```bash
source .venv/bin/activate
```

**4. Install ProjectAnalyser**

Development installation:

```bash
python -m pip install -e ".[dev]"
```

Regular installation:

```bash
python -m pip install .
```

**5. Verify the installation**

```bash
projectanalyser --help
projectanalyser version
```

---

## Quick Start

After installation, run your first analysis.

### Windows

```powershell
projectanalyser scan C:\path\to\your-project
```

### Linux

```bash
projectanalyser scan /path/to/your-project
```

ProjectAnalyser will analyze the selected project and display findings in the terminal.

### Generate Reports

Generate JSON and HTML reports:

```bash
projectanalyser scan /path/to/your-project --json report.json --html report.html
```

The reports are generated locally.

---

## Usage

### Basic Scanning

Run a complete project scan:

```bash
projectanalyser scan C:\path\to\project
```

Run security analysis only:

```bash
projectanalyser scan C:\path\to\project --security-only
```

Run code quality analysis only:

```bash
projectanalyser scan C:\path\to\project --quality-only
```

Scan selected programming languages:

```bash
projectanalyser scan C:\path\to\project --language Python,TypeScript
```

### Analyzer Selection

Run a specific analyzer:

```bash
projectanalyser scan C:\path\to\project --analyzer "Secrets Analyzer"
```

Run the same-file taint analyzer:

```bash
projectanalyser scan C:\path\to\project --analyzer "Same-file Taint Analyzer"
```

### Rule Filtering

Disable a specific rule:

```bash
projectanalyser scan C:\path\to\project --disable-rule SEC-CODE-001
```

Restrict findings to a specific rule:

```bash
projectanalyser scan C:\path\to\project --enable-rule LANG-SYN-001
```

**Rule filtering behavior:**

- `--enable-rule` restricts findings to the listed rule IDs.
- `--disable-rule` suppresses the listed rule IDs.

Rule filtering currently affects findings after analyzers run. It does not prevent files from being parsed.

### Excluding Files and Directories

Exclude generated files:

```bash
projectanalyser scan C:\path\to\project --exclude "generated/**" --exclude "vendor/"
```

The `--exclude` option:

- Can be specified multiple times.
- Applies only to the current scan.
- Does not modify project files.

---

## Configuration

ProjectAnalyser automatically discovers `.projectanalyser.json` in the project root.

You can also explicitly specify a configuration file:

```bash
projectanalyser scan C:\path\to\project --config .projectanalyser.json
```

### Example Configuration

```json
{
  "rules": {
    "SEC-CODE-001": {
      "enabled": false
    },
    "SEC-SQL-001": {
      "severity": "critical"
    }
  },
  "languages": {
    "JavaScript": {
      "LANG-QUAL-PARAMETERS": {
        "severity": "medium"
      }
    }
  },
  "exclude": [
    "generated/**",
    "vendor/"
  ]
}
```

### Configuration Validation

ProjectAnalyser validates configuration settings.

Only the following are accepted:

- Known rule IDs.
- Supported programming languages.
- Valid severity values.
- Relative exclusion patterns.

Unknown keys and malformed settings result in actionable configuration errors.

---

## Dependency Vulnerability Lookup

ProjectAnalyser supports offline dependency manifest checks and optional online vulnerability lookups through [OSV.dev](https://osv.dev/).

### Enable Online Lookup

Online lookup is disabled during ordinary scans.

To explicitly enable it:

```bash
projectanalyser scan C:\path\to\project --osv
```

### Supported Dependency Inputs

| Ecosystem  | Supported Files                                      |
| ---------- | ---------------------------------------------------- |
| Python     | `requirements*.txt`, `pyproject.toml`, `poetry.lock` |
| JavaScript | `package.json`, `package-lock.json`                  |
| Rust       | `Cargo.toml`, `Cargo.lock`                           |
| Go         | `go.mod`, `go.sum`                                   |
| Ruby       | `Gemfile.lock`                                       |
| PHP        | `composer.lock`                                      |
| Java       | `pom.xml`                                            |
| .NET       | `packages.lock.json`                                 |
| Gradle     | `gradle.lockfile`                                    |

### OSV Lookup Behavior

When enabled:

- Package ecosystem information is transmitted.
- Package names are transmitted.
- Pinned version coordinates are transmitted.
- Source files are not uploaded.
- Local project paths are not transmitted.

Only exact versions are queried.

Unsupported formats and unpinned version ranges are not queried.

OSV requests use a 10-second timeout and a bounded in-memory cache.

Network or response errors cause the OSV analyzer to fail and the CLI to exit with a non-zero status rather than silently reporting a clean result.

**Privacy note:** Ordinary scans do not make network requests. Online OSV lookup requires the explicit `--osv` option.

---

## Reports

ProjectAnalyser supports three reporting formats.

| Format   | Description                                     |
| -------- | ----------------------------------------------- |
| Terminal | Displays findings directly in the command line  |
| JSON     | Generates structured, machine-readable findings |
| HTML     | Generates a standalone HTML report              |

### Generate Reports

```bash
projectanalyser scan C:\path\to\project --json report.json --html report.html
```

### Report Contents

Reports include:

- Project metadata.
- Security findings.
- Code quality findings.
- Severity and category totals.
- Redacted evidence.
- Analyzer execution statuses.

All reports are generated locally and are not uploaded to external services.

---

## Exclusions

ProjectAnalyser supports `.projectanalyserignore` files.

Create a `.projectanalyserignore` file in the project root to define files and directories that should be excluded from scanning.

### Example

```text
# Version control
.git/

# Dependencies
node_modules/
vendor/

# Python environments
.venv/
venv/

# Cache directories
__pycache__/
.pytest_cache/

# Build directories
build/
dist/
```

### Exclusion Behavior

- Comments start with `#`.
- Patterns match normalized relative paths.
- Default exclusions include `.git`, virtual environments, cache directories, `node_modules`, build directories, vendor directories, and Rust `target` directories.
- Symlinks are not followed.
- Oversized and binary files are skipped.

---

## Security and Privacy

ProjectAnalyser is designed around local-first source code analysis.

### Privacy Principles

- Source code is analyzed without being executed.
- Analyzers do not modify project inputs.
- Ordinary scans make no network requests.
- OSV lookups require the explicit `--osv` option.
- OSV requests transmit package coordinates only.
- Source code and local paths are not uploaded.
- Secret values are not included in finding evidence.
- Syntax-error findings identify parser nodes without including source snippets.
- Reports are generated locally.

### Security Considerations

A finding may indicate a potentially dangerous function call without proving that attacker-controlled data can reach it.

Findings should be reviewed using their severity, confidence, and evidence before making security decisions.

ProjectAnalyser is intended to assist security reviews, not replace manual security assessment.

---

## File Size Limits

To manage resource consumption, ProjectAnalyser applies the following file size limits.

| Analysis Type       | Maximum File Size |
| ------------------- | ----------------: |
| Tree-sitter parsing |              2 MB |
| Python AST parsing  |              5 MB |
| Secret scanning     |              1 MB |

Files exceeding the applicable limits are skipped by the corresponding analysis stage.

---

## Development and Testing

Contributions and improvements are welcome.

### Clone the Repository

```bash
git clone https://github.com/hamada-cool/ProjectAnalyser.git
cd ProjectAnalyser
```

### Create a Virtual Environment

```bash
python -m venv .venv
```

Activate it using the Windows or Linux instructions above.

### Install Development Dependencies

```bash
python -m pip install -e ".[dev]"
```

### Run Tests

```bash
python -m pytest -q
```

### Run Ruff

```bash
ruff check src tests
```

### Build the Package

```bash
python -m build
```

### Test Coverage

The test suite covers:

- Parser-backed valid and invalid syntax for supported languages.
- Normalized syntax adapters.
- Code quality rules.
- Security rules.
- Report generation.
- CLI options.
- Exclusion handling.
- Analyzer failures.
- Offline behavior.
- Supported taint flows.
- Configuration validation.
- Mocked OSV responses.

### Continuous Integration

GitHub Actions is configured for Windows and Linux with Python 3.10–3.14.

Platform and Python-version combinations should be considered verified only after their corresponding CI jobs pass.

---

## Known Limitations

ProjectAnalyser is a static analysis tool with selected checks. It is not a complete compiler, linter, or enterprise-grade SAST platform.

Current limitations include:

1. Tree-sitter provides syntax and structural parsing but does not perform type checking, dependency resolution, or complete compiler semantic analysis.

2. Python, JavaScript, and TypeScript have limited same-file taint analysis.

3. Taint analysis does not comprehensively support return-value flows, indirect calls, aliases, cross-file flows, framework sources, or sanitizers.

4. Other languages have selected AST-visible checks but do not have equivalent taint coverage.

5. Generic security checks use AST-visible call names and interpolated-string indicators. They do not resolve API identities or prove exploitability.

6. Authentication and authorization analysis is not implemented comprehensively.

7. Complete SQL injection, XSS, SSRF, path traversal, command injection, and dependency vulnerability coverage is not provided.

8. Native analyzers such as ESLint, SpotBugs, PHPStan, `go vet`, Clang, Roslyn, Clippy, RuboCop, Kotlin compiler analysis, SwiftSyntax, and Dart Analyzer are not invoked.

9. OSV lookup supports only the listed manifest formats and exact pinned versions.

10. OSV availability depends on network access.

11. Findings require human review. No scanner can guarantee detection of every vulnerability.

---

## Roadmap

The following are potential future improvements, not features currently claimed as implemented.

- [ ] Expand language-specific security rules.
- [ ] Improve taint analysis capabilities.
- [ ] Explore cross-file data-flow analysis.
- [ ] Improve false-positive reduction.
- [ ] Expand dependency vulnerability coverage.
- [ ] Add SARIF report support.
- [ ] Explore GitHub Actions integration.
- [ ] Introduce baseline scanning for newly introduced findings.
- [ ] Improve HTML report visualization.
- [ ] Expand automated testing and platform coverage.

---

## Contributing

Contributions, suggestions, bug reports, and feature requests are welcome.

If you find an issue or have an improvement in mind:

1. Check existing [GitHub Issues](https://github.com/hamada-cool/ProjectAnalyser/issues).
2. Open an issue describing the problem or proposed feature.
3. Fork the repository.
4. Create a branch for your changes.
5. Implement and test your changes.
6. Submit a Pull Request.

Please include relevant tests when contributing new analysis rules or modifying existing behavior.

---

## Author and Maintainer

**Mohamed Ali Ismail Jami**

Creator and Maintainer of ProjectAnalyser.

- GitHub: [@hamada-cool](https://github.com/hamada-cool)
- Email: [mohamedali32947@gmail.com](mailto\:mohamedali32947@gmail.com)

---

## License

ProjectAnalyser is distributed under the **Apache License 2.0**.

See the [LICENSE](LICENSE) file for details.

---

\<p align="center">
&#x20; \<strong>ProjectAnalyser\</strong>
&#x20; \<br>
&#x20; Analyze Smarter. Code Safer.
&#x20; \<br>\<br>
&#x20; \<a href="[https://github.com/hamada-cool/ProjectAnalyser](https://github.com/hamada-cool/ProjectAnalyser)">GitHub Repository\</a>
&#x20; ·
&#x20; \<a href="[https://github.com/hamada-cool/ProjectAnalyser/issues](https://github.com/hamada-cool/ProjectAnalyser/issues)">Report an Issue\</a>
\</p>
