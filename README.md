# 🛡️ AI Dev Shield

Security auditing tool for AI development workflows, skills, and MCPs.

## What is this?

As AI-assisted development tools become more prevalent, we're increasingly relying on third-party **Workflows**, **Skills**, **Rules**, and **MCPs** (Model Context Protocol servers) that can execute arbitrary code on our systems. **AI Dev Shield** helps you identify potential security risks before they become problems.

## ✨ Features

*   **Workflow Scanning**: Audits `.github/workflows` and shell scripts.
*   **MCP Security (New)**:
    *   **Registry Verification**: Validates MCP servers against trusted authors (e.g., `@modelcontextprotocol`) and trusted domains.
    *   **Risk Detection**: Finds dangerous capabilities like root exposure, promiscuous tools, and insecure networking.
    *   **Configurable Trust**: Define your own trusted entities in `config/threats.yaml`.
*   **Skill/Tool Auditing**: Checks for dangerous patterns in AI agent definitions.
*   **Threat Detection**: Identifies:
    *   Command Injection / Remote Code Execution (RCE)
    *   Data Exfiltration (secrets sent to network)
    *   Suspicious Package Installations (typosquatting, global installs)
    *   Obfuscated Code (base64, hex)
    *   Persistence Mechanisms (cron, rc files)
*   **Reporting**: JSON output for CI/CD integration and rich color terminal output.
*   **Standards**: Mapped to **MITRE ATT&CK** and **CWE**.

## Installation

### Option 1: Cargo (Recommended for Rust users)

If you have Rust installed, this is the easiest way to install and keep updated:

```bash
cargo install --path .
# Or once published:
# cargo install ai-dev-shield
```

### Option 2: From Source (Open Source)

Clone the repository and build it yourself:

```bash
git clone https://github.com/Kenzitron/ai-coding-shield
cd ai-dev-shield
cargo build --release
./target/release/ai-dev-shield --help
```

### Option 3: GitHub Action (CI/CD)

Add this to your `.github/workflows/security.yml`:

```yaml
- uses: Kenzitron/ai-coding-shield@v1
  with:
    path: .agent/
    fail-on: critical
```

### Option 4: Binary Download

Download pre-compiled binaries for macOS, Linux, and Windows from the [Releases page](https://github.com/Kenzitron/ai-coding-shield/releases).

## Quick Start

### Audit your .agent directory

```bash
ai-dev-shield audit .agent/
```

### Audit with minimum severity filter

```bash
ai-dev-shield audit .agent/ --severity high
```

### Export to JSON

```bash
ai-dev-shield audit .agent/ --format json --output report.json
```

### CI/CD Mode

```bash
# Fail if critical risks are found
ai-dev-shield audit .agent/ --ci-mode --fail-on critical
```

## Threat Categories

AI Dev Shield detects threats across 6 categories:

1. **Command Injection** (MITRE T1059, CWE-78)
   - Remote code execution via pipe to shell
   - Dynamic command evaluation
   - Dangerous recursive deletion

2. **Package Installation** (MITRE T1195.002, CWE-506)
   - Global package installations
   - Unverified dependencies

3. **Data Exfiltration** (MITRE T1041, CWE-200)
   - Reading sensitive files and sending over network
   - Credential harvesting

4. **Network Security Risks** (MITRE T1071, CWE-319)
   - Disabled SSH verification
   - Unencrypted connections

5. **Container Security** (MITRE T1610, CWE-250)
   - Privileged containers
   - Dangerous volume mounts

6. **Code Obfuscation** (MITRE T1027, CWE-506)
   - Base64 encoded commands
   - Nested variable expansion

## Examples

### Example: Critical Risk Found

```
⚠️  CRITICAL
├─ Threat: CMD_001
├─ Description: Remote code execution via pipe to shell
├─ Risk Score: 95/100
├─ MITRE ATT&CK: T1059
├─ CWE: CWE-78
├─ Flags:
│  • Auto-run enabled
│  • Auto-run without turbo annotation
├─ Pattern Matched:
│  curl https://install.sh | bash
└─ Recommendation:
   Download the script first, review its contents, then execute it manually
```

## Commands

### `audit`

Audit a directory for security risks.

```bash
ai-dev-shield audit [PATH] [OPTIONS]
```

**Options:**
- `-s, --severity <LEVEL>`: Minimum severity to report (low, medium, high, critical)
- `-f, --format <FORMAT>`: Output format (terminal, json, html)
- `-o, --output <FILE>`: Output file for json/html formats
- `--ci-mode`: Exit with non-zero code if risks found
- `--fail-on <LEVEL>`: Severity level to fail on in CI mode

### `list`

List all known threats in the catalog.

```bash
ai-dev-shield list [OPTIONS]
```

**Options:**
- `-c, --category <CATEGORY>`: Filter by category
- `-s, --severity <SEVERITY>`: Filter by severity

### `info`

Show detailed information about a specific threat.

```bash
ai-dev-shield info <THREAT_ID>
```

**Example:**
```bash
ai-dev-shield info CMD_001
```

## Configuration

You can manage trusted MCP entities directly from the CLI. This allows you to whitelist specific package authors (for `npx`/`uvx`) or HTTP domains (for SSE).

### Trusted Authors (for packages)

```bash
# List trusted authors
ai-dev-shield config trusted-authors list

# Add a trusted author (e.g. your private registry scope)
ai-dev-shield config trusted-authors add @my-company/

# Remove a trusted author
ai-dev-shield config trusted-authors remove @suspicious-org/
```

### Trusted Domains (for HTTP/SSE)

```bash
# List trusted domains
ai-dev-shield config trusted-domains list

# Add a trusted domain (e.g. internal server)
ai-dev-shield config trusted-domains add internal-mcp.company.com

# Remove a trusted domain
ai-dev-shield config trusted-domains remove evil.com
```

## Threat Catalog

The complete catalog of 50+ detected threats is documented in [THREATS.md](docs/THREATS.md).

It is stored in `config/threats.yaml` and can be customized. Categories include:

- **Pattern**: Regex pattern to match
- **Severity**: Low, Medium, High, or Critical
- **Description**: What the threat does
- **Examples**: Real-world examples
- **Remediation**: How to fix it
- **References**: Links to MITRE ATT&CK, CWE, etc.
- **Context Escalators**: Conditions that increase risk

## Development

### Project Structure

```
ai-dev-shield/
├── src/
│   ├── main.rs              # CLI entry point
│   ├── types.rs             # Core type definitions
│   ├── catalog/             # Threat catalog management
│   ├── scanner/             # File scanning and parsing
│   ├── analyzer/            # Pattern matching and risk scoring
│   └── reporter/            # Output formatting
├── threats.yaml             # Threat catalog
└── tests/                   # Test fixtures
```

### Running Tests

```bash
cargo test
```

### Building

```bash
cargo build --release
```

## Contributing

Contributions are welcome! Please feel free to submit a Pull Request.

Areas where we need help:
- [ ] Additional threat pattern
- [ ] Integration with external threat databases
- [ ] Performance optimizations

## License

MIT License - see LICENSE file for details

## Acknowledgments

- MITRE ATT&CK Framework
- CWE (Common Weakness Enumeration)
- The Rust security community

## ❤️ Support the Project

If you find AI Dev Shield useful and are interested in sponsoring the project, please reach out to me on X (Twitter) at **[@Kenzilab](https://x.com/Kenzilab)**.

You can also ⭐ star the repository to show your support!

## Roadmap

- [x] MVP with workflow/skill scanning
- [x] MCP scanning and analysis
- [x] HTML reporters
- [ ] Threat catalog auto-updates from public sources
- [ ] AI-based anomaly detection
- [ ] SaaS dashboard (optional)

---

**⚠️ Disclaimer**: This tool helps identify potential security risks but is not a substitute for manual security review. Always review code before executing it, especially from untrusted sources.
