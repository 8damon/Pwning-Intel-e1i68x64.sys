# CPUINDEX

**Classification:** reproduced local kernel denial of service. In a normally sized RSS indirection table, `PROCESSOR_NUMBER={Group=0xFFFF, Number=0xFF, Reserved=0}` yields an inferred invalid index `0xFFFFFFFF` from `KeGetProcessorIndexFromNumber`. The Intel driver does not check that result and attempts to store the fixed byte `0x80` at its driver-allocated bitmap plus the index (`e1i68x64+0x24108`). The index value is supported by API behavior and the fault-address relation; the minidump does not independently capture the return register. This is a fixed-value attempted write and fault, not an arbitrary write to `_EPROCESS.Token`.

**Runtime evidence:** On Windows build 29708.1003, a 512-byte RSS table with a valid first entry completed cleanly; changing only that entry to `0x00FFFFFF` produced `0xD1` at `+0x24108`. Neither this path nor the related placement experiment changed `_EPROCESS.Token` or elevated the process.

**PoC:** [poc.cpp](poc.cpp) uses `--control <device-path>` for the valid entry and `--trigger <device-path>` for the invalid one. It is a cleaned source reconstruction of the tested input. The trigger can reboot the lab system.

**Fix direction:** check the return of `KeGetProcessorIndexFromNumber` against the bitmap's actual capacity before using it as a byte offset.
