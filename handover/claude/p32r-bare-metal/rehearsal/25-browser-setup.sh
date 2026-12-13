#!/usr/bin/env bash
# Generator-side browser prerequisites, pinned to the accepted lockfile's @playwright/test 1.63.0.
set -euo pipefail
export PATH=/opt/node/bin:$PATH
d=/opt/lm-p32r/pw; install -d -m 755 "$d"; cd "$d"
[[ -f package.json ]] || printf '{"name":"p32r-pw","private":true}\n' > package.json
npm install --no-audit --no-fund --save-exact @playwright/test@1.63.0 >/dev/null
python3 - <<'PY'
import json
want = {"node_modules/@playwright/test": "sha512-oxMK4vllB9RK5NQ2l1pq1IfOf2AvnEuj/vYGDj0H2nMtmtZpKtCwt/l00GEO6xjGfpBNAvjovvYdCm50dRQkpQ==",
        "node_modules/playwright": "sha512-+7ziBLidS4NaNCdt57SUDT+wYmmd5fmiQejUic/kb+YsYSCPyOOE9sebzMjNmQrsnNpDJqd4WHvV/8lfKfUDUg==",
        "node_modules/playwright-core": "sha512-rYCsBF/M5HjUch52bbtVONEFjv6Xu8sm8h72dNlR5bzIE1fvC/bxgspzkjSfU+MweEMmPM8KJebG6nnyxo5mCg=="}
got = json.load(open("package-lock.json"))["packages"]
for k, v in want.items(): print(k, got[k]["version"], "integrity-matches-accepted-lock" if got[k]["integrity"] == v else "INTEGRITY-MISMATCH")
PY
PLAYWRIGHT_BROWSERS_PATH=$d/browsers npx playwright install --with-deps chromium 2>&1 | grep -v -E '^\s*$|\|' | tail -3
chmod -R a+rX "$d"
ls "$d/browsers"
