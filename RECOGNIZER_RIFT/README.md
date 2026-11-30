# RECOGNIZER_RIFT

**Classification:** reproduced local kernel denial of service from a non-admin Medium caller. The PM recognizer derives a pointer from attacker-controlled `payload+0xA8` without proving that the referenced data lies inside the `0xB0`-byte request. Selector `4`, descriptor `0x3F`, and offset `0xFFFFFFFF` reach an out-of-bounds dereference at `e1i68x64+0xA818`.

**Runtime evidence:** On Windows build 29639.0, two independent Medium-integrity tests completed the offset-zero add/remove control, then the one-field trigger bugchecked `0xD1` at the same driver RVA. A later read-observability audit found no user-visible return of the sampled bytes; this is not an `_EPROCESS` disclosure.

**PoC:** [poc.cpp](poc.cpp) uses `--control <device-path>` for the valid add/remove and `--trigger <device-path>` for the offset-only mutation. It is a cleaned source reconstruction of the tested input. The trigger can reboot the lab system.

**Fix direction:** validate descriptor offsets and the entire dereference width against the actual input buffer before deriving a recognizer pointer.
