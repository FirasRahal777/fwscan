# fwscan

Quick triage of a raw ARM Cortex-M firmware image: is the vector table sane,
which crypto lookup tables are inside, which strings look sensitive, and which
regions look encrypted or compressed.

    python3 -m venv .venv && . .venv/bin/activate
    pip install ".[test]"
    pytest
    fwscan firmware.bin --base 0x08000000

Layout: `src/scan.c` (C core), `src/bindings.cpp` (pybind11), `fwscan/` (Python CLI).

## Limits

- Table detection matches the first 16 bytes. AES done with T-tables only, or in
  hardware, is not detected.
- An empty result does not mean an image has no crypto.
