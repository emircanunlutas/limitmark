#!/usr/bin/env bash
# Post-matrix diagnostics (root, after pf.py's matrix unit ended). Each sweep runs every listed rate, without stopping at the
# first invalid one, so CPU saturation can be told apart from sporadic scheduler-late skips.
set -euo pipefail
PFPY="python3 -I /opt/lm-p32r-gen/pf/pf.py"; R=/root/p32r-results-diag.jsonl
! systemctl is-active --quiet p32r-preflight || { echo "matrix still running" >&2; exit 1; }
GC="--trace-gc"; HEAP="--max-semi-space-size=64"
$PFPY $R sweep direct fresh 30 100 1 $GC
$PFPY $R sweep direct reuse 30 400 1 $GC
$PFPY $R sweep direct fresh 30 50,100,150,200,260
$PFPY $R sweep direct fresh 30 100,150,200,260 1 $GC $HEAP
$PFPY $R sweep direct reuse 30 260,400,600,800,1000,1300,1600,2000
$PFPY $R sweep direct reuse 30 400,800 1 $GC $HEAP
$PFPY $R sweep ssh fresh 30 100,150,200,260
$PFPY $R sweep ssh reuse 30 400,600,800,1000
echo diag-done
