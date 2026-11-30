# Security Guidance Skill

A security audit and secure-coding guard for AI-assisted and vibe-coded apps. It makes your coding agent check every change for the failures these apps ship with most often: secrets in the browser bundle, tables with no row-level security, API routes with no auth check, payment webhooks that trust the client, and packages hallucinated into `package.json`.

Written and collated by **Harshpreet Singh Bhasin**, HotBot Studios | Altfit.

## What it does

| Mode | Triggered by | What runs |
|---|---|---|
| Inline guard | Any coding task | Every diff checked against auth, authz, injection, secrets, payments, uploads, LLM and privacy rules |
| Full audit | "scan", "audit", "security check" | 5-layer pipeline: inventory, deterministic scanners, taint analysis, adversarial disproof, fix and verify |
| Pre-deploy gate | "deploy", "go live", "launch" | Blocks on any Critical or High finding |
| Live site scan | A URL you own | Passive header, TLS, exposed-file, bundle and CORS checks |

Every finding must cite `file:line` or tool output, is labelled `CONFIRMED`, `LIKELY` or `NEEDS-REVIEW`, and is scored by exploitability times impact. The skill forbids weakening a security control to make a build pass, and every report lists what was not covered.

Coverage includes Next.js, Vite, Express, FastAPI, Django, Supabase RLS, Firebase rules, Stripe and Razorpay webhooks, GitHub Actions, Docker, MCP server configs, AI agent instruction files (hidden-Unicode prompt injection), n8n, and keeping secrets away from AI agents (deny rules plus canary decoy variables).

## Install

### Claude Code: plugin (recommended, updates with the repo)

In a Claude Code session:

```
/plugin marketplace add harshpreet20/Security-Skill
```

```
/plugin install security-guidance@security-skill
```

Or from your shell:

```bash
claude plugin marketplace add harshpreet20/Security-Skill
```

```bash
claude plugin install security-guidance@security-skill
```

On Claude Code 2.1.275 or later, one step works too:

```
/plugin install security-guidance --marketplace harshpreet20/Security-Skill
```

Anthropic's official marketplace also has a plugin named `security-guidance`. They are different plugins; the `@security-skill` suffix selects this one.

### Claude Code: copy the skill directly

For every project on your machine:

```bash
git clone https://github.com/harshpreet20/Security-Skill.git
```

```bash
mkdir -p ~/.claude/skills && cp -r Security-Skill/skills/security-guidance ~/.claude/skills/
```

For one project only (commit it so your team gets it), copy into that project's `.claude/skills/` instead:

```bash
mkdir -p .claude/skills && cp -r Security-Skill/skills/security-guidance .claude/skills/
```

### Claude.ai and Claude Desktop

Build the upload zip, then upload `dist/security-guidance.zip` in the Skills section of Settings:

```bash
./scripts/package.sh
```

Pre-built zips are also attached to each [release](https://github.com/harshpreet20/Security-Skill/releases) once published.

### Other agents (Cursor, Codex, Windsurf, Copilot)

The skill is plain Markdown. Either use the open `skills` CLI, which installs skills from GitHub repos into supported agents:

```bash
npx skills add harshpreet20/Security-Skill
```

Or reference `skills/security-guidance/SKILL.md` from your agent's instruction file (`AGENTS.md`, `.cursor/rules`, `.windsurfrules`, `.github/copilot-instructions.md`).

## Usage

Once installed it applies automatically to coding tasks. To run it explicitly:

```
Run a full security audit of this repo using the security-guidance skill.
```

```
Pre-deploy security gate: we are launching tomorrow on Vercel with Supabase.
```

## Limits

A language model is not a vulnerability scanner. This skill raises the floor and forces evidence, but results depend on which scanners are installed (Semgrep, Gitleaks, OSV-Scanner and others listed in Section 2.2 of the skill) and on what the agent can reach. A clean report means no known patterns matched, not that the app is secure. Use it alongside, not instead of, professional review for high-risk systems.

## Repository layout

```
.claude-plugin/marketplace.json   Claude Code marketplace manifest
.claude-plugin/plugin.json        Plugin manifest
skills/security-guidance/SKILL.md The skill
scripts/package.sh                Builds the Claude.ai upload zip
```

## Contributing

Issues and pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md). To report a flaw in the skill's guidance that could lead users to ship insecure code, see [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE). Free for personal and commercial use; keep the copyright notice.
