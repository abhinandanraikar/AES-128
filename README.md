# AES-128 Encryption Core — Layered UVM Verification

A complete UVM 1.2 verification environment for a combinational AES-128 encryption core, implementing the FIPS 197 standard. The testbench achieves **88.89% functional coverage** in the run recorded below (109 of 109 tests passed), using a DPI-C golden reference model for scoreboard checking. Two directed tests and one corrected pattern have since been added to close the remaining gaps.

---

## Table of contents

- [Overview](#overview)
- [Repository structure](#repository-structure)
- [Architecture](#architecture)
  - [RTL design](#rtl-design)
  - [Testbench hierarchy](#testbench-hierarchy)
- [Verification methodology](#verification-methodology)
  - [Test categories](#test-categories)
  - [Coverage model](#coverage-model)
  - [Scoreboard and DPI-C reference model](#scoreboard-and-dpi-c-reference-model)
- [Coverage results](#coverage-results)
- [How to run](#how-to-run)
- [Tools and dependencies](#tools-and-dependencies)

---

## Overview

This project implements and verifies AES-128 (Advanced Encryption Standard, 128-bit key) as specified in [NIST FIPS 197](https://csrc.nist.gov/publications/detail/fips/197/final).

The RTL is a fully **combinational** 10-round encryption datapath — no pipeline registers, output is available after combinational propagation delay. The UVM environment stress-tests the design using constrained-random stimulus, cross-coverage, and bit-accurate comparison against an independent C reference model via DPI-C.

---

## Repository structure

```
aes128-uvm/
├── rtl/
│   └── AES_Encrypt.v        # AES-128 encryption core (all modules)
├── tb/
│   └── tb_aes128_uvm.sv     # UVM testbench (interface + package + top module)
├── sim/
│   ├── run_sim.sh           # Xcelium simulation script
│   └── aes_ref_model.c      # DPI-C golden reference model (self-contained C)
└── docs/
    └── EDAPlayground_Output.png  # Screenshot of final coverage results
```

---

## Architecture

### RTL design

The encryption core is structured as a cascade of purely combinational submodules:

```
AES_Encrypt (top)
├── keyExpansion       -- derives 11 round keys (44 x 32-bit words) from 128-bit input key
├── addRoundKey        -- initial whitening XOR (Round 0)
└── encryptRound x9   -- Rounds 1–9: SubBytes → ShiftRows → MixColumns → AddRoundKey
    ├── subBytes       -- 16 parallel S-box lookups
    ├── shiftRows      -- cyclic row shifts (0/1/2/3 bytes)
    ├── mixColumns     -- GF(2^8) column mixing
    └── addRoundKey
    Final round (Round 10): SubBytes → ShiftRows → AddRoundKey (no MixColumns)
```

The key schedule implements the FIPS 197 key expansion algorithm: every 4th word uses `SubWord(RotWord(W[i-1])) XOR Rcon[i/4]`; all other words use `W[i-4] XOR W[i-1]`.

`MixColumns` performs polynomial multiplication over GF(2^8) with irreducible polynomial `x^8 + x^4 + x^3 + x + 1`. The `mb2` (multiply by {02}) and `mb3` (multiply by {03}) helper functions implement the field arithmetic using shift-and-XOR reduction.

### Testbench hierarchy

```
Top (module)
└── Enc_Test              [uvm_test]
    └── Enc_Env           [uvm_env]
        ├── Enc_Agent     [uvm_agent]
        │   ├── uvm_sequencer #(Enc_Sequence_Item)
        │   ├── Enc_Driver    [uvm_driver]   -- drives Message/Key via clocking block
        │   └── Enc_Monitor   [uvm_monitor]  -- samples DUT output, owns covergroup
        └── Enc_ScoreBoard    [uvm_scoreboard] -- DPI-C comparison, pass/fail tally
```

TLM connections:
- `Driver` ← `seq_item_port` / `seq_item_export` → `Sequencer`
- `Monitor` → `analysis_port` → `Agent.analysis_port` → `Scoreboard.analysis_export`

---

## Verification methodology

### Test categories

The sequence generates one instance of each of the 11 directed categories (in shuffled order), followed by 100 back-to-back fully random transactions:

| Category | Message / Key pattern | Purpose |
|---|---|---|
| `ALL_ZEROS` | `128'h0` / `128'h0` | FIPS 197 known-answer baseline |
| `RANDOM_FULL` | Fully random 128-bit | General-purpose random coverage |
| `SPARSE_DATA` | 1–12 bits set (constrained) | Boundary: near-zero Hamming weight |
| `RANDOM_SPARSE` | 1–16 bits, random positions | Hamming weight variation |
| `ALTERNATING_0xAA` | `0xAAAA...` / `0xAAAA...` | Checkerboard: tests alternating bit propagation |
| `ALTERNATING_0x55` | `0x5555...` / `0x5555...` | Inverse checkerboard |
| `LSB_ONES` | `0x...0FF` / `0x...0FF` | Boundary: only LSB byte active |
| `MSB_ONES` | `0xFF0...0` / `0xFF0...0` | Boundary: only MSB byte active |
| `BYTE7_ONES` | Byte 7 (bits [63:56]) = `0xFF`, rest zero | Middle-byte isolation |
| `MSG_ZERO_KEY_LSB` | `128'h0` / `0x...0FF` | Cross bin: message LSB `00`, key LSB `FF` |
| `MSG_LSB_KEY_ZERO` | `0x...0FF` / `128'h0` | Cross bin: message LSB `FF`, key LSB `00` |

`post_randomize()` in the sequence item applies deterministic patterns for the non-random categories after the `rand` solver completes, ensuring the patterns are exact regardless of randomization order.

### Coverage model

The covergroup is owned by the monitor and sampled on every valid transaction:

| Coverpoint | What it measures |
|---|---|
| `msg_lsb_cp` | Message LSB byte: zero / ones / other |
| `msg_byte7_cp` | Message byte 7: zero / ones / other |
| `msg_msb_cp` | Message MSB byte: zero / ones / other |
| `key_lsb_cp` | Key LSB byte: zero / ones / other |
| `key_byte7_cp` | Key byte 7: zero / ones / other |
| `key_msb_cp` | Key MSB byte: zero / ones / other |
| `msg_allzero_cp` | All-zero plaintext |
| `key_allzero_cp` | All-zero key |
| `msg_key_lsb_cross` | Cross: message LSB {`00`, `FF`} × key LSB {`00`, `FF`} (4 bins) |

### Scoreboard and DPI-C reference model

On every transaction broadcast by the monitor, the scoreboard calls `c_ref_model_encrypt()` via DPI-C. This C function computes the expected AES-128 ciphertext independently of the RTL, using a self-contained C implementation in `sim/aes_ref_model.c`. Its S-box is calculated from the FIPS 197 definition rather than copied from the RTL.

The scoreboard performs a bit-exact `===` comparison between the expected and actual ciphertext, reporting pass/fail per transaction and a summary at end-of-simulation.

---

## Coverage results

Recorded run, before the coverage fixes: 109 transactions (9 directed + 100 random).

| Coverpoint | Coverage |
|---|---|
| Message LSB | 100.00% |
| Message Byte7 | **50.00%** |
| Message MSB | 100.00% |
| Key LSB | 100.00% |
| Key Byte7 | 100.00% |
| Key MSB | 100.00% |
| Message All-Zero | 100.00% |
| Key All-Zero | 100.00% |
| Msg-Key LSB Cross | **50.00%** |
| **Overall** | **88.89%** |

Two coverpoints fell short of 100% in that run:

`msg_byte7_cp` (50.00%): the `BYTE7_ONES` pattern set bits [79:72], which is byte 9, so the `ones` bin at bits [63:56] was never hit by a directed test. The pattern now sets the correct byte.

`msg_key_lsb_cross` (50.00%): `default` bins are not crossed, so this cross has 4 bins. Every directed test used the same value for message and key, so only `00 × 00` and `FF × FF` were hit. `MSG_ZERO_KEY_LSB` and `MSG_LSB_KEY_ZERO` now cover the two mixed bins.

The monitor also missed an all-zero transaction if it came first after reset. That is fixed too. With these changes the directed tests alone hit every bin. The run needs to be repeated in Xcelium to record the new figure.

![Simulation output](docs/EDAPlayground_Output.png)

---

## How to run

**Option A — Local (Cadence Xcelium):**

Prerequisites: Cadence Xcelium with UVM 1.2. The script compiles the C reference model for you.

```bash
cd sim/
chmod +x run_sim.sh
./run_sim.sh
```

**Option B — EDA Playground (no local install):**

1. Go to [https://www.edaplayground.com](https://www.edaplayground.com)
2. Create a new playground, set simulator to **Cadence Xcelium** (or Aldec Riviera-PRO)
3. Paste `rtl/AES_Encrypt.v` into the Design tab and `tb/tb_aes128_uvm.sv` into the Testbench tab
4. Under Libraries, enable **UVM 1.2**
5. Note: EDA Playground does not support DPI-C external shared libraries. To run there, replace the `c_ref_model_encrypt` DPI-C call in the scoreboard with a known-answer SystemVerilog task, or disable scoreboard comparison and observe coverage only.
6. Click **Run**

View waveforms:
```bash
gtkwave dump.vcd
```

Check simulation log:
```bash
cat sim.log | grep -E "PASS|FAIL|COV|SCB"
```

---

## Tools and dependencies

| Tool | Version used |
|---|---|
| Cadence Xcelium | 23.x |
| UVM | 1.2 |
| GTKWave | 3.3.x |
| C compiler | gcc 9+ |
| Reference model | Self-contained C (`sim/aes_ref_model.c`) |
