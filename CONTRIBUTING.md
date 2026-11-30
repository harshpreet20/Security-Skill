# Contributing

Changes to `skills/security-guidance/SKILL.md` are held to the skill's own standard:

1. **Cite a source.** New checks, commands, flags or library APIs need a link to official documentation or a reproducible example. No invented CVEs, versions or CLI flags.
2. **Prioritize.** Say which severity the issue usually reaches and why it belongs in the skill rather than in a scanner rule.
3. **No weakening.** Changes must not relax an existing control or the evidence rules in Section 0.
4. **Style.** Plain ASCII, no em dashes, no hidden Unicode. Keep it concise; the skill is loaded into model context.
5. **Validate** before opening a PR:

```bash
claude plugin validate .
```

```bash
grep -rnP '[\x{200B}-\x{200F}\x{202A}-\x{202E}\x{2060}-\x{2064}]' skills/ || echo clean
```

Bump `version` in both `.claude-plugin/plugin.json` and `.claude-plugin/marketplace.json` and add a `CHANGELOG.md` entry.
