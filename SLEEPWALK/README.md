# SLEEPWALK

**Classification:** reproduced local kernel denial of service from a non-admin Medium caller. The 24-byte `NDIS_PM_PACKET_PATTERN` has `PatternOffset=0x80000000` and `PatternSize=0x80000018`. Their 32-bit sum wraps to `0x18`, satisfying the driver's extent check. The checksum path then uses the unwrapped values and reads out of bounds at `e1i68x64+0xA8B1`.

**Runtime evidence:** On Windows build 29639.0, two independent Medium-integrity tests bugchecked `0xD1` at the same driver RVA with different ASLR bases. A valid supported-OID Medium query was the clean control. The checksum does not return the sampled bytes to the caller; arbitrary read and LPE are unproven.

**PoC:** [poc.cpp](poc.cpp) issues one malformed IntelPRO set for OID `0xFD010103` with `--trigger <device-path>`. It is a cleaned source reconstruction of the tested input, not the historical byte-identical executable. A trigger normally reboots the system, so a returned Win32 status is not required for the reproduced crash. Verify the driver version and run only on an authorized lab system.

**Fix direction:** validate `PatternOffset` and `PatternSize` independently with subtraction against the actual input length before computing pointers or checksums; use checked arithmetic for later allocation sizes.
