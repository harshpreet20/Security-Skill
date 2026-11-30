#!/usr/bin/env bash
# Builds dist/security-guidance.zip for upload to Claude.ai (Settings > Capabilities > Skills).
# The zip contains a single top-level folder: security-guidance/SKILL.md
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
mkdir -p "$root/dist"
rm -f "$root/dist/security-guidance.zip"
(cd "$root/skills" && zip -rq "$root/dist/security-guidance.zip" security-guidance)
echo "Built $root/dist/security-guidance.zip"
