# ProjectAnalyser

<p align="center">
  <strong>A Lightweight, Privacy-Focused, Multi-Language Static Code Analysis & Security Scanning Tool</strong>
</p>

<p align="center">
  Analyze source code, detect potential security risks, and identify code quality issues — without executing your code.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.10%2B-blue?logo=python" alt="Python 3.10+">
  <img src="https://img.shields.io/badge/Languages-14-green" alt="14 Languages">
  <img src="https://img.shields.io/badge/Platform-Windows%20%7C%20Linux-lightgrey" alt="Windows and Linux">
  <img src="https://img.shields.io/badge/Privacy-Local--First-success" alt="Local First">
  <img src="https://img.shields.io/badge/License-Apache%202.0-blue" alt="Apache 2.0">
</p>

---

## Table of Contents

- [Overview](#overview)
- [Project Links](#project-links)
- [Features](#features)
- [Supported Languages](#supported-languages)
- [How It Works](#how-it-works)
- [Security Analysis](#security-analysis)
- [Requirements](#requirements)
- [Installation](#installation)
- [Quick Start](#quick-start)
- [Usage](#usage)
- [Configuration](#configuration)
- [Dependency Vulnerability Lookup](#dependency-vulnerability-lookup)
- [Reports](#reports)
- [Exclusions](#exclusions)
- [Privacy and Security](#privacy-and-security)
- [File Size Limits](#file-size-limits)
- [Development and Testing](#development-and-testing)
- [Known Limitations](#known-limitations)
- [Roadmap](#roadmap)
- [Contributing](#contributing)
- [Author](#author)
- [License](#license)

---

## Overview

**ProjectAnalyser** is a local-first command-line tool for static code analysis and security scanning.

It examines source code without executing it and helps developers identify syntax errors, selected code quality issues, potentially dangerous patterns, exposed secrets, and dependency vulnerabilities.

The tool supports **14 programming languages** using Python's built-in AST and Tree-sitter grammars.

It also generates Terminal, JSON, and standalone HTML reports.

## Project Links

| Resource | Link |
|---|---|
| Homepage | [ProjectAnalyser](https://github.com/hamada-cool/ProjectAnalyser) |
| Repository | [GitHub Repository](https://github.com/hamada-cool/ProjectAnalyser) |
| Bug Reports | [Report an Issue](https://github.com/hamada-cool/ProjectAnalyser/issues) |
| Maintainer | [@hamada-cool](https://github.com/hamada-cool) |

---

## Features

| Feature | Description |
|---|---|
| Multi-language analysis | Supports 14 programming languages. |
| Syntax analysis | Detects parser-level syntax errors. |
| Code quality | Checks selected structural issues, long lines, and TODO/FIXME comments. |
| Security analysis | Detects selected potentially dangerous code patterns. |
| Secret scanning | Identifies common credential and token formats. |
| Taint analysis | Tracks selected input-to-sink flows in Python, JavaScript, and TypeScript. |
| Dependency analysis | Checks supported dependency manifests for known vulnerabilities. |
| Infrastructure checks | Inspects selected Docker, Kubernetes, GitHub Actions, and TLS configurations. |
| Configurable rules | Supports rule filtering, severity settings, and exclusions. |
| Multiple reports | Produces Terminal, JSON, and HTML reports. |
| Local-first design | Keeps ordinary scans local without network requests. |

---

## Supported Languages

ProjectAnalyser supports 14 languages. Analysis coverage varies between languages.

| Language | Parser | Analysis Coverage |
|---|---|---|
| Python | Standard-library AST | Syntax, selected quality and security checks, limited same-file taint analysis |
| JavaScript | Tree-sitter | Syntax, selected structural and security checks, limited taint analysis |
| TypeScript | Tree-sitter | Syntax, selected structural and security checks, limited taint analysis |
| Java | Tree-sitter | Syntax and selected structural and security checks |
| PHP | Tree-sitter | Syntax and selected structural and security checks |
| Go | Tree-sitter | Syntax and selected structural and security checks |
| C | Tree-sitter | Syntax and selected structural and security checks |
| C++ | Tree-sitter | Syntax and selected structural and security checks |
| C# | Tree-sitter | Syntax and selected structural and security checks |
| Rust | Tree-sitter | Syntax and selected structural and security checks |
| Ruby | Tree-sitter | Syntax and selected structural and security checks |
| Kotlin | Tree-sitter | Syntax and selected structural and security checks |
| Swift | Tree-sitter | Syntax and selected structural checks |
| Dart | Tree-sitter | Syntax and selected structural checks |

**Note:** Limited same-file taint analysis is currently available only for Python, JavaScript, and TypeScript.

---

## How It Works

ProjectAnalyser uses two parsing engines:

- **Python AST:** Parses Python source files.
- **Tree-sitter:** Parses the other 13 supported languages.

A shared Parse Service caches source code and parsing results during a scan. Compatible analyzers reuse these results to reduce repeated parsing.

Tree-sitter adapters provide normalized information about functions, classes, calls, and selected language-specific structures.

The generic quality analyzer also checks long lines and TODO/FIXME comments across supported languages.

---

## Security Analysis

ProjectAnalyser provides selected static security checks, including:

- Potentially dangerous function calls.
- Interpolated-string patterns.
- Common credential and token formats.
- Selected input-to-sink data flows.

### Taint Analysis

Taint analysis currently supports:

- Python
- JavaScript
- TypeScript

It tracks selected request-input sources to security-sensitive sinks, including SQL, HTML, network, file, and shell operations.

The engine can follow selected direct calls to unique top-level helper functions within the same file.

**Limitations:** This is bounded analysis. It does not fully track return values, indirect calls, aliases, cross-file flows, types, sanitizers, or framework-specific sources.

Other languages do not currently have equivalent taint analysis.

---

## Requirements

| Requirement | Supported |
|---|---|
| Python | 3.10 or newer |
| Operating systems | Windows and Linux |
| Internet | Only when explicitly enabling OSV lookups |

The `tree-sitter-language-pack` dependency provides the configured language grammars.

No external language runtime is required to scan supported source files.

---

## Installation

### Windows

**1. Clone the repository**

```powershell
git clone https://github.com/hamada-cool/ProjectAnalyser.git
cd ProjectAnalyser
```

**2. Create a virtual environment**

```powershell
python -m venv .venv
```

**3. Activate it**

```powershell
.\.venv\Scripts\Activate.ps1
```

**4. Install the tool**

For development:

```powershell
python -m pip install -e ".[dev]"
```

For regular installation:

```powershell
python -m pip install .
```

**5. Verify the installation**

```powershell
projectanalyser --help
projectanalyser version
```

### Linux

**1. Clone the repository**

```bash
git clone https://github.com/hamada-cool/ProjectAnalyser.git
cd ProjectAnalyser
```

**2. Create and activate a virtual environment**

```bash
python3 -m venv .venv
source .venv/bin/activate
```

**3. Install the tool**

For development:

```bash
python -m pip install -e ".[dev]"
```

For regular installation:

```bash
python -m pip install .
```

**4. Verify the installation**

```bash
projectanalyser --help
projectanalyser version
```

---

## Quick Start

Run a complete scan of a project.

**Windows:**

```powershell
projectanalyser scan C:\path\to\your-project
```

**Linux:**

```bash
projectanalyser scan /path/to/your-project
```

ProjectAnalyser displays the findings in your terminal.

To generate JSON and HTML reports:

```bash
projectanalyser scan /path/to/your-project --json report.json --html report.html
```

---

## Usage

### Basic Scanning

| Command | Purpose |
|---|---|
| `projectanalyser scan PATH` | Scan a project |
| `projectanalyser scan PATH --security-only` | Run security analysis only |
| `projectanalyser scan PATH --quality-only` | Run quality analysis only |
| `projectanalyser scan PATH --language Python,TypeScript` | Scan selected languages |

Example:

```bash
projectanalyser scan C:\path\to\project
```

### Select an Analyzer

Run the secret scanner:

```bash
projectanalyser scan C:\path\to\project --analyzer "Secrets Analyzer"
```

Run the taint analyzer:

```bash
projectanalyser scan C:\path\to\project --analyzer "Same-file Taint Analyzer"
```

### Rule Filtering

Disable a rule:

```bash
projectanalyser scan C:\path\to\project --disable-rule SEC-CODE-001
```

Enable only selected rules:

```bash
projectanalyser scan C:\path\to\project --enable-rule LANG-SYN-001
```

- `--enable-rule` restricts findings to the listed rule IDs.
- `--disable-rule` suppresses the listed rule IDs.

**Important:** Rule filtering happens after analyzers run. It does not prevent files from being parsed.

### Exclude Files and Directories

```bash
projectanalyser scan C:\path\to\project --exclude "generated/**" --exclude "vendor/"
```

The `--exclude` option can be repeated and applies only to the current scan.

---

## Configuration

ProjectAnalyser automatically looks for `.projectanalyser.json` in the project root.

You can also specify a configuration file:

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

Configuration validation accepts known rule IDs, supported languages, valid severity values, and relative exclusion patterns.

Invalid settings produce an actionable configuration error.

---

## Dependency Vulnerability Lookup

ProjectAnalyser supports local dependency manifest checks and optional online vulnerability lookups through [OSV.dev](https://osv.dev/).

### Enable OSV Lookup

Online lookup is disabled by default.

To enable it:

```bash
projectanalyser scan C:\path\to\project --osv
```

### Supported Dependency Files

| Ecosystem | Supported Files |
|---|---|
| Python | `requirements*.txt`, `pyproject.toml`, `poetry.lock` |
| JavaScript | `package.json`, `package-lock.json` |
| Rust | `Cargo.toml`, `Cargo.lock` |
| Go | `go.mod`, `go.sum` |
| Ruby | `Gemfile.lock` |
| PHP | `composer.lock` |
| Java | `pom.xml` |
| .NET | `packages.lock.json` |
| Gradle | `gradle.lockfile` |

### How OSV Lookup Works

When enabled, ProjectAnalyser sends package ecosystem, package name, and pinned version coordinates to OSV.dev.

- Source files are not uploaded.
- Local project paths are not transmitted.
- Only exact versions are queried.
- Unsupported formats and unpinned version ranges are not queried.
- Requests use a 10-second timeout and a bounded in-memory cache.

Network or response errors cause the OSV analyzer to fail and the CLI to exit with a non-zero status.

Ordinary scans do not make network requests.

---

## Reports

ProjectAnalyser generates three report formats.

| Format | Description |
|---|---|
| Terminal | Displays findings in the command line |
| JSON | Structured, machine-readable results |
| HTML | Standalone HTML report |

Generate JSON and HTML reports:

```bash
projectanalyser scan C:\path\to\project --json report.json --html report.html
```

Reports include:

- Project metadata.
- Security and quality findings.
- Severity and category totals.
- Redacted evidence.
- Analyzer execution statuses.

All reports are generated locally.

---

## Exclusions

ProjectAnalyser supports `.projectanalyserignore` files.

Create this file in your project root to exclude files and directories.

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

### Exclusion Rules

- Lines beginning with `#` are comments.
- Patterns match normalized relative paths.
- Common directories such as `.git`, `node_modules`, virtual environments, caches, and build directories are excluded by default.
- Symlinks are not followed.
- Oversized and binary files are skipped.

---

## Privacy and Security

ProjectAnalyser is designed to keep source code local.

| Privacy Measure | Behavior |
|---|---|
| Source execution | Source code is not executed |
| File modification | Analyzers do not modify project inputs |
| Network access | No network requests during ordinary scans |
| OSV lookup | Requires explicit `--osv` option |
| Source uploads | Source code is not uploaded |
| Local paths | Not sent to OSV.dev |
| Secret evidence | Secret values are not included |
| Reports | Generated locally |

**Security note:** A finding may identify a potentially dangerous call without proving that attacker-controlled data can reach it. Findings should be reviewed before making security decisions.

ProjectAnalyser assists security reviews; it does not replace manual security assessment.

---

## File Size Limits

| Analysis Type | Maximum File Size |
|---|---:|
| Tree-sitter parsing | 2 MB |
| Python AST parsing | 5 MB |
| Secret scanning | 1 MB |

Files exceeding the applicable limit are skipped by the corresponding analysis stage.

---

## Development and Testing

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

- Syntax parsing for supported languages.
- Normalized syntax adapters.
- Quality and security rules.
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

A platform and Python-version combination should be considered verified only after its corresponding CI job passes.

---

## Known Limitations

ProjectAnalyser provides selected static analysis checks. It is not a complete compiler, linter, or enterprise-grade SAST platform.

Current limitations include:

1. Tree-sitter provides syntax and structural parsing, not complete compiler semantic analysis.
2. Taint analysis is limited to Python, JavaScript, and TypeScript.
3. Taint analysis does not comprehensively track return values, indirect calls, aliases, or cross-file flows.
4. Other languages do not have equivalent taint coverage.
5. Generic security checks do not prove exploitability.
6. Authentication and authorization analysis is not comprehensive.
7. Complete SQL injection, XSS, SSRF, path traversal, command injection, and dependency vulnerability coverage is not provided.
8. Native language analyzers such as ESLint, SpotBugs, PHPStan, `go vet`, Clang, Roslyn, Clippy, RuboCop, SwiftSyntax, and Dart Analyzer are not invoked.
9. OSV lookup supports only the listed manifest formats and exact pinned versions.
10. OSV lookups depend on network availability.
11. Findings require human review. No scanner can guarantee detection of every vulnerability.

---

## Roadmap

Future improvements may include:

- [ ] Expand language-specific security rules.
- [ ] Improve taint analysis.
- [ ] Explore cross-file data-flow analysis.
- [ ] Reduce false positives.
- [ ] Expand dependency vulnerability coverage.
- [ ] Add SARIF report support.
- [ ] Explore GitHub Actions integration.
- [ ] Introduce baseline scanning.
- [ ] Improve HTML report visualization.
- [ ] Expand automated testing and platform coverage.

---

## Contributing

Contributions, suggestions, bug reports, and feature requests are welcome.

To contribute:

1. Check existing [GitHub Issues](https://github.com/hamada-cool/ProjectAnalyser/issues).
2. Open an issue describing the problem or feature.
3. Fork the repository.
4. Create a branch for your changes.
5. Implement and test your changes.
6. Submit a Pull Request.

Please include relevant tests when adding or modifying analysis rules.

---

## Author

**Mohamed Ali Ismail Jami**

Creator and Maintainer of ProjectAnalyser.

- GitHub: [@hamada-cool](https://github.com/hamada-cool)
- Email: [mohamedali32947@gmail.com](mailto:mohamedali32947@gmail.com)

---

## License

ProjectAnalyser is distributed under the **Apache License 2.0**.

See the [LICENSE](LICENSE) file for details.

---

<p align="center">
  <strong>ProjectAnalyser</strong>
  <br>
  <em>Analyze Smarter. Code Safer.</em>
  <br><br>
  <a href="https://github.com/hamada-cool/ProjectAnalyser">GitHub Repository</a>
  &nbsp;·&nbsp;
  <a href="https://github.com/hamada-cool/ProjectAnalyser/issues">Report an Issue</a>
</p>