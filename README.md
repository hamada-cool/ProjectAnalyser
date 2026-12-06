ProjectAnalyser

ProjectAnalyser is a local-first static code analysis and security CLI tool. It analyzes source code without executing it, applies syntax, code quality, and selected security checks, and generates Terminal, JSON, or standalone HTML reports.

It supports 14 programming languages through Python's built-in AST and Tree-sitter grammars.

Project Links

- Homepage: "ProjectAnalyser" (https://github.com/hamada-cool/ProjectAnalyser)
- Repository: "GitHub Repository" (https://github.com/hamada-cool/ProjectAnalyser)
- Issues & Bug Reports: "Report an Issue" (https://github.com/hamada-cool/ProjectAnalyser/issues)

Key Features

- Multi-language analysis: Supports 14 programming languages.
- Syntax analysis: Detects parser-level syntax errors.
- Code quality checks: Identifies selected structural issues, long lines, and TODO/FIXME comments.
- Security analysis: Detects selected potentially dangerous code patterns and security sinks.
- Secret scanning: Detects common credential and token formats without exposing secret values in findings.
- Limited taint analysis: Tracks selected input-to-sink flows in Python, JavaScript, and TypeScript.
- Dependency analysis: Checks supported local dependency manifests and optionally queries OSV.dev.
- Infrastructure checks: Analyzes selected Docker, Compose, Kubernetes, GitHub Actions, environment, and TLS configurations.
- Configurable rules: Supports rule filters, JSON configuration, language selection, and exclusion patterns.
- Multiple report formats: Terminal, JSON, and standalone HTML.
- Local-first operation: No source-code uploads or network requests during ordinary scans.

Supported Languages

Language| Parser / AST Engine| Analysis Coverage
Python| Standard-library AST| Syntax, selected quality and security checks, bounded same-file taint analysis
JavaScript| Tree-sitter| Syntax, selected structural and security checks, limited taint analysis
TypeScript| Tree-sitter| Syntax, selected structural and security checks, limited taint analysis
Java| Tree-sitter| Syntax and selected function, class, call, and security checks
PHP| Tree-sitter| Syntax and selected function, class, call, and security checks
Go| Tree-sitter| Syntax and selected function, type, call, and security checks
C| Tree-sitter| Syntax and selected function, struct, call, and security checks
C++| Tree-sitter| Syntax and selected function, class, call, and security checks
C#| Tree-sitter| Syntax and selected function, class, call, and security checks
Rust| Tree-sitter| Syntax and selected function, type, call, and security checks
Ruby| Tree-sitter| Syntax and selected function, class, call, and security checks
Kotlin| Tree-sitter| Syntax and selected function, class, call, and security checks
Swift| Tree-sitter| Syntax and selected function, class, and call checks
Dart| Tree-sitter| Syntax and selected function, class, and call checks

Analysis Architecture

Python files are parsed using the standard-library AST. The other 13 languages use their corresponding Tree-sitter grammars.

A shared Parse Service caches each file's source and parse result during a scan. Compatible analyzers reuse these results, and the orchestrator releases them after analysis to limit parser memory usage.

The Tree-sitter adapters expose normalized function, class, and call information. Some language-specific structures, such as Go, C, and Rust type records, do not infer methods represented separately by their grammars.

The generic quality analyzer applies language-neutral long-line and TODO/FIXME-in-comment checks across all 14 configured languages.

Security Analysis

Security checks include selected AST-visible call-name indicators, interpolated-string patterns, and bounded taint analysis.

The taint engine follows selected request-input sources to SQL, HTML, network, file, and shell sinks in Python, JavaScript, and TypeScript. It can follow direct calls to unique top-level helpers within the same file.

This is limited analysis, not comprehensive data-flow tracking. It does not fully model return-value flows, indirect or aliased calls, cross-file flows, types, or sanitizers.

Other languages do not currently have equivalent taint coverage.

Requirements

- Python 3.10 or newer.
- Windows or Linux.
- Internet access only when explicitly enabling OSV.dev lookups.

The "tree-sitter-language-pack" dependency provides the configured language grammars. No external language runtime or project-specific dependency installation is required to scan supported source files.

Installation

Windows

1. Clone the repository

git clone https://github.com/hamada-cool/ProjectAnalyser.git
cd ProjectAnalyser

2. Create a virtual environment

python -m venv .venv

3. Activate the environment

.\.venv\Scripts\Activate.ps1

4. Install ProjectAnalyser

For development installation with testing and linting tools:

python -m pip install -e ".[dev]"

For a regular installation without development dependencies:

python -m pip install .

5. Verify the installation

projectanalyser --help
projectanalyser version

Linux

1. Clone the repository

git clone https://github.com/hamada-cool/ProjectAnalyser.git
cd ProjectAnalyser

2. Create a virtual environment

python3 -m venv .venv

3. Activate the environment

source .venv/bin/activate

4. Install ProjectAnalyser

For development installation:

python -m pip install -e ".[dev]"

For a regular installation:

python -m pip install .

5. Verify the installation

projectanalyser --help
projectanalyser version

Quick Start

Run a complete scan of a project.

Windows:

projectanalyser scan C:\path\to\your-project

Linux:

projectanalyser scan /path/to/your-project

ProjectAnalyser analyzes the selected project and displays findings in the terminal.

Generate JSON and HTML reports:

projectanalyser scan /path/to/your-project --json report.json --html report.html

Usage

Basic Scanning

# Full project scan
projectanalyser scan C:\path\to\project

# Security analysis only
projectanalyser scan C:\path\to\project --security-only

# Code quality analysis only
projectanalyser scan C:\path\to\project --quality-only

# Scan selected languages
projectanalyser scan C:\path\to\project --language Python,TypeScript

Analyzer Selection

Run a specific analyzer:

projectanalyser scan C:\path\to\project --analyzer "Secrets Analyzer"

projectanalyser scan C:\path\to\project --analyzer "Same-file Taint Analyzer"

Rule Filtering

Disable a specific rule:

projectanalyser scan C:\path\to\project --disable-rule SEC-CODE-001

Restrict findings to a specific rule:

projectanalyser scan C:\path\to\project --enable-rule LANG-SYN-001

"--enable-rule" restricts findings to the listed rule IDs. "--disable-rule" suppresses the listed rule IDs.

Rule filtering currently affects findings after analyzers run; it does not prevent files from being parsed.

Excluding Files and Directories

projectanalyser scan C:\path\to\project --exclude "generated/**" --exclude "vendor/"

The "--exclude" option is repeatable and applies only to the current scan. It does not modify project files.

Configuration

ProjectAnalyser automatically discovers ".projectanalyser.json" in the project root.

You can also specify a configuration file:

projectanalyser scan C:\path\to\project --config .projectanalyser.json

Example configuration:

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

Only known rule IDs, supported languages, valid severity values, and relative exclusion patterns are accepted.

Unknown keys and malformed settings result in an actionable configuration error.

Dependency Vulnerability Lookup

ProjectAnalyser supports offline dependency manifest checks and optional online OSV.dev advisory lookups.

Enable online lookup explicitly:

projectanalyser scan C:\path\to\project --osv

When enabled, the OSV analyzer sends package ecosystem, package name, and pinned version coordinates to "api.osv.dev".

It does not upload source files or local project paths.

Supported dependency inputs include:

- "requirements*.txt"
- "pyproject.toml"
- "poetry.lock"
- "package.json"
- "package-lock.json"
- "Cargo.toml"
- "Cargo.lock"
- "go.mod"
- "go.sum"
- "Gemfile.lock"
- "composer.lock"
- "pom.xml"
- "packages.lock.json"
- "gradle.lockfile"

Only exact versions are queried. Unsupported formats and unpinned version ranges are not queried.

OSV requests use a 10-second timeout and a bounded in-memory cache. Network or response errors cause the OSV analyzer to fail and the CLI to exit with a non-zero status rather than silently reporting a clean result.

Ordinary scans do not make network requests.

Reports

ProjectAnalyser supports three output formats:

Format| Description
Terminal| Displays findings directly in the command line
JSON| Generates structured machine-readable findings
HTML| Generates a standalone HTML report

Generate reports using:

projectanalyser scan C:\path\to\project --json report.json --html report.html

Reports include:

- Project metadata.
- Security and quality findings.
- Severity and category totals.
- Redacted evidence.
- Analyzer execution statuses.

Reports are generated locally and are not uploaded to external services.

Exclusions

Create a ".projectanalyserignore" file in the project root to define files and directories that should be excluded.

Comments start with "#", and patterns match normalized relative paths.

Default exclusions include:

- ".git"
- Virtual environments.
- Cache directories.
- "node_modules"
- Build directories.
- Vendor directories.
- Rust "target" directories.

Symlinks are not followed. Oversized and binary files are skipped.

Security and Privacy

ProjectAnalyser is designed to keep source code local.

- Source code is analyzed without being executed.
- Analyzers do not modify project inputs.
- Ordinary scans make no network requests.
- OSV lookups require the explicit "--osv" option.
- OSV requests transmit package coordinates only.
- Source code and local paths are not uploaded.
- Secret values are not included in finding evidence.
- Syntax-error findings identify parser nodes without including source snippets.

File Size Limits

Analysis Type| Maximum File Size
Tree-sitter parsing| 2 MB
Python AST parsing| 5 MB
Secret scanning| 1 MB

A finding may indicate a potentially dangerous call without proving that attacker-controlled data can reach it. Review its confidence and evidence before making security decisions.

Development

Install development dependencies:

python -m pip install -e ".[dev]"

Run the test suite:

python -m pytest -q

Run Ruff:

ruff check src tests

Build the package:

python -m build

The test suite covers parser-backed valid and invalid syntax for the supported languages, normalized syntax adapters, quality and security rules, report generation, CLI options, exclusions, analyzer failures, offline behavior, supported taint flows, configuration validation, and mocked OSV responses.

GitHub Actions is configured for Windows and Linux with Python 3.10–3.14. Platform and Python-version combinations should be considered verified only after their corresponding CI jobs pass.

Known Limitations

ProjectAnalyser is a static analysis tool with selected checks, not a complete compiler, linter, or enterprise-grade SAST platform.

Current limitations include:

- Tree-sitter provides syntax and structural parsing but does not perform type checking, dependency resolution, or complete compiler semantic analysis.
- Python, JavaScript, and TypeScript have limited same-file taint analysis.
- Taint analysis does not comprehensively support return-value flows, indirect calls, aliases, cross-file flows, framework sources, or sanitizers.
- Other languages have selected AST-visible checks but do not have equivalent taint coverage.
- Generic security checks use AST-visible call names and interpolated-string indicators; they do not resolve API identities or prove exploitability.
- Authentication and authorization analysis is not implemented comprehensively.
- Complete SQL injection, XSS, SSRF, path traversal, command injection, and dependency vulnerability coverage is not provided.
- Native analyzers such as ESLint, SpotBugs, PHPStan, "go vet", Clang, Roslyn, Clippy, RuboCop, Kotlin compiler analysis, SwiftSyntax, and Dart Analyzer are not invoked.
- OSV lookup supports only the listed manifest formats and exact pinned versions.
- OSV availability depends on network access.
- Findings require human review; no scanner can guarantee detection of every vulnerability.

Author & Maintainer

Name: Mohamed Ali Ismail Jami

Role: Creator & Maintainer of ProjectAnalyser

GitHub: "@hamada-cool" (https://github.com/hamada-cool)

Email: "mohamedali32947@gmail.com" (mailto:mohamedali32947@gmail.com)

License

ProjectAnalyser is distributed under the Apache License 2.0.

See the "LICENSE" (LICENSE) file for details.