#!/usr/bin/env bash
# run_sim.sh - compile and run the AES-128 UVM testbench in Cadence Xcelium.
# Usage:  cd sim && ./run_sim.sh [seed]        (default seed: random)
set -euo pipefail
cd "$(dirname "$0")"

SEED="${1:-random}"
command -v xrun >/dev/null || { echo "xrun not found. Load Cadence Xcelium first."; exit 1; }

# xrun compiles the C reference model and links it for DPI-C by itself
xrun -64bit -sv -uvm -uvmhome CDNS-1.2 \
     -timescale 1ns/1ns -access +r \
     -coverage functional -covoverwrite \
     -svseed "$SEED" \
     -top Top -l sim.log \
     ../rtl/AES_Encrypt.v ../tb/tb_aes128_uvm.sv aes_ref_model.c

echo
grep -E "Total: |OVERALL|TESTS PASSED|FAILED \*\*\*" sim.log || true
if grep -q "ALL TESTS PASSED" sim.log && ! grep -qE "^UVM_(ERROR|FATAL) [^:]" sim.log; then
    echo "RESULT: PASS"
else
    echo "RESULT: FAIL (see sim/sim.log)"; exit 1
fi
