# Threat Catalog

This document lists all security threats detected by **AI Dev Shield**.

## MCP Server Risks (MCP_RISK)

Risks associated with Model Context Protocol server configurations.

| ID | Description | Severity | Remediation |
|----|-------------|----------|-------------|
| **MCP_001** | Exposing root or home directory (`roots` capability) | CRITICAL | Limit resource roots to specific safe subdirectories. |
| **MCP_002** | Enabling experimental capabilities (`roots: true`) | HIGH | Review policies carefully. Avoid blanket permissions. |
| **MCP_003** | Exposing raw shell execution tools | CRITICAL | Wrap specific commands instead of exposing raw shell access. |
| **MCP_004** | Promiscuous tool arguments (wildcard `*`) | HIGH | Be specific about allowed arguments. |
| **MCP_005** | Hardcoded secrets in `env` variables | CRITICAL | Use host environment variables or secret managers. |
| **MCP_006** | Public network binding (`0.0.0.0`) | HIGH | Bind to `localhost` (127.0.0.1) unless public access is strictly required. |
| **MCP_007** | Logging raw stdio to file/tmp | MEDIUM | Avoid logging sensitive transport data to insecure locations. |
| **MCP_008** | Unverified MCP Source | MEDIUM | Use trusted sources. Configure `trusted_authors` and `trusted_domains` in `threats.yaml`. |

## Command Injection (CMD_INJECTION)

| ID | Description | Severity | Remediation |
|----|-------------|----------|-------------|
| **CMD_001** | Pipe to shell (`curl | bash`) | CRITICAL | Download and review scripts before execution. |
| **CMD_002** | Pipe via wget | CRITICAL | Download and review scripts before execution. |
| **CMD_003** | Dynamic `eval` usage | HIGH | Avoid `eval`. Ensure input sanitization. |
| **CMD_004** | `rm -rf /` or wildcard deletion | CRITICAL | Use specific paths. |
| **CMD_005** | Unnecessary `sudo` usage | HIGH | Use least privilege principles. |
| **CMD_006** | `chmod +x` and run immediately | HIGH | Review file contents before execution. |

## Data Exfiltration (DATA_EXFIL)

| ID | Description | Severity | Remediation |
|----|-------------|----------|-------------|
| **EXFIL_001**| Piping secrets to network (`cat key | curl`) | CRITICAL | Never send secrets over the network via shell pipes. |
| **EXFIL_002**| Grepping for passwords and piping | HIGH | Avoid programmatic credential searching. |
| **EXFIL_003**| Exfiltrating `env` or `printenv` | CRITICAL | Protect environment variables. |
| **EXFIL_004**| Exfiltrating shell history | HIGH | clear history or avoid logging secrets. |

## Package Installation Risks (PKG_INSTALL)

| ID | Description | Severity | Remediation |
|----|-------------|----------|-------------|
| **PKG_001** | Global npm install (`-g`) | MEDIUM | Use local dependencies or `npx`. |
| **PKG_002** | Pip install without requirements | MEDIUM | Use `requirements.txt` with pinned versions. |
| **PKG_003** | Cargo install from git | MEDIUM | Use crates.io or verify git repo. |
| **PKG_004** | Enabling npm install scripts | HIGH | Use `--ignore-scripts` if possible. |
| **PKG_005** | Pip trusted-host usage | HIGH | Use HTTPS / verified mirrors. |
| **PKG_007** | Ruby gems via HTTP | HIGH | Use HTTPS sources. |
| **PKG_008** | Maven HTTP repositories | HIGH | Use HTTPS repositories. |

## Network Risks (NETWORK_RISK)

| ID | Description | Severity | Remediation |
|----|-------------|----------|-------------|
| **NET_001** | Disabling SSH Host Key Check | MEDIUM | Verify host keys. |
| **NET_002** | Git clone via HTTP | LOW | Use HTTPS or SSH. |
| **NET_003** | Curl insecure (`-k`) | HIGH | Fix certificate validation. |
| **NET_005** | Reverse shell via Netcat | CRITICAL | malicious behavior. |

## Container Risks (CONTAINER_RISK)

| ID | Description | Severity | Remediation |
|----|-------------|----------|-------------|
| **CONT_001** | Docker privileged mode | HIGH | Avoid `--privileged`. |
| **CONT_002** | Mounting host root (`/:/host`) | CRITICAL | Mount only necessary directories. |
| **CONT_004** | Host network mode | MEDIUM | Use bridge networking. |

## AI Security Risks (AI_RISK)

| ID | Description | Severity | Remediation |
|----|-------------|----------|-------------|
| **AI_001** | Hardcoded OpenAI API Key (`sk-...`) | CRITICAL | Use environment variables. |
| **AI_002** | Hardcoded HuggingFace Token (`hf_...`) | CRITICAL | Use environment variables. |
| **AI_003** | Insecure Deserialization (`pickle.load`) | CRITICAL | Use JSON or `safetensors`. |
| **AI_004** | Unsafe PyTorch Load (`torch.load`) | HIGH | Use `weights_only=True` or `safetensors`. |
| **AI_005** | Unsafe YAML Load (`yaml.load`) | HIGH | Use `yaml.safe_load`. |
| **AI_006** | Jupyter Notebook Token Exposure | CRITICAL | Enforce authentication tokens. |

## Web Security Risks (WEB_RISK)

| ID | Description | Severity | Remediation |
|----|-------------|----------|-------------|
| **WEB_001** | React `dangerouslySetInnerHTML` | HIGH | Sanitize input, avoid raw HTML. |
| **WEB_002** | Direct `.innerHTML` assignment | HIGH | Use `textContent`. |
| **WEB_003** | `document.write` | MEDIUM | Use modern DOM methods. |
| **WEB_004** | Dynamic `new Function()` | HIGH | Avoid dynamic code execution. |
| **WEB_005** | Implicit eval in `setTimeout` | MEDIUM | Pass function references. |

## Cryptography Risks (CRYPTO_RISK)

| ID | Description | Severity | Remediation |
|----|-------------|----------|-------------|
| **CRYPTO_001** | Weak Hash (MD5) | MEDIUM | Use SHA-256+. |
| **CRYPTO_002** | Weak Hash (SHA-1) | MEDIUM | Use SHA-256+. |
| **CRYPTO_003** | Weak Cipher (DES) | HIGH | Use AES-GCM. |
| **CRYPTO_004** | Insecure Mode (ECB) | HIGH | Use GCM mode. |

## Secrets & Tokens (SECRET_RISK)

| ID | Description | Severity | Remediation |
|----|-------------|----------|-------------|
| **SEC_001** | Stripe Secret Key | CRITICAL | Revoke and use env vars. |
| **SEC_002** | Slack Webhook URL | CRITICAL | Revoke and use env vars. |
| **SEC_003** | Google API Key | CRITICAL | Use env vars. |
| **SEC_004** | RSA Private Key Block | CRITICAL | Use secret management. |

## Prompt Security (PROMPT_RISK)

| ID | Description | Severity | Remediation |
|----|-------------|----------|-------------|
| **PRMPT_001** | Jailbreak Pattern (DAN/Ignore) | HIGH | Sanitize inputs, harden system prompt. |
| **PRMPT_002** | System Prompt Leakage | MEDIUM | Prevent meta-prompting. |
| **PRMPT_003** | Goal Hijacking (Unfiltered) | HIGH | Monitor responses. |
| **PRMPT_004** | Base64 Prompt Injection | MEDIUM | Decode and inspect before processing. |

