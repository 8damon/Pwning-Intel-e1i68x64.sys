# UNDERTOW

**Classification:** reproduced controlled kernel heap overflow and local denial of service. The wake-pattern constructor calculates `MaskSize + PatternSize + 0x28` in 32 bits for allocation, then copies the original `MaskSize`. With `MaskSize=0xFFFFFFDF` and `PatternSize=1`, the allocation argument wraps to **8 bytes** while the first copy retains a huge length. The input contains a bounded 64 KiB attacker marker tail; a later out-of-bounds source read typically terminates the copy.

**Runtime evidence:** On Windows build 29639.0, three independent Medium-integrity tests bugchecked `0xD1` in the driver's copy engine at `+0x71C40`, with the mask-copy return site `+0x7486` on the stack. A separate valid add/remove control completed without a new crash. Later `PROCESSPAINT` experiments showed attacker bytes crossing a live `_EPROCESS`, including its Token field, but the target crashed; no Token replacement or privilege escalation survived. Other same-root terminals are indexed in [CODENAMES.md](../CODENAMES.md).

**PoC:** [poc.cpp](poc.cpp) runs a valid add/remove with `--control <device-path>` and the malformed add after the control with `--trigger <device-path>`. It is a cleaned source reconstruction of the root input, not a placement exploit for `_EPROCESS`. The trigger can crash or hang the lab system.

**Fix direction:** require `MaskSize <= actual_payload_length - 0x18`, check `PatternSize` and offset independently, and use checked wide arithmetic for the complete allocation size before any copy.
