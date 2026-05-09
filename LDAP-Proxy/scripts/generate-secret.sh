#!/usr/bin/env bash
# Print a cryptographically strong secret for ADMIN_SECRET.
set -euo pipefail
python3 -c "import secrets; print(secrets.token_urlsafe(48))"
