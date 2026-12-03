# KEYHOLE

**Classification:** reproduced selected constrained kernel read, including a live `_EPROCESS.Token` fast-reference disclosure. The RSS setter checks aggregate sizes but does not establish `HashSecretKeyOffset + HashSecretKeySize <= logical input length`. At `e1i68x64+0x263C7`, it copies 40 bytes from `SystemBuffer + caller_offset` into the adapter RSS key; a valid query returns that key. A chosen positive 32-bit offset is constrained by allocation-base recurrence and target reachability. This is not a universal arbitrary kernel reader.

**Runtime evidence:** On Windows build 29708.1003, a debugger-free, non-admin Medium caller identified its own live `_EPROCESS` by a same-PID read from the `+0x1C8` window. It then selected `_EPROCESS+0x248` and returned a canonical Token fast reference. The run restored the RSS key and exited 0 on the same boot. An earlier selected process-list pointer matched `PsActiveProcessHead` and supported a KASLR image-base calculation, but that wider run later crashed on an invalid probe. There is no demonstrated Token-body read, Token mutation, arbitrary write, or LPE. Live addresses and process identifiers are intentionally omitted from this repository.

## PoCs

- [src/poc.cpp](src/poc.cpp) is the small root-cause probe: `--probe` first proves an out-of-object offset with a controlled 40-byte marker, then attempts a 40-byte read beyond the shared IO buffer. It is compiled but **has not been run in this cleaned form**. It may crash and does not identify `_EPROCESS`.
- [validated/e1i_token_direct.cpp](validated/e1i_token_direct.cpp) is a **sanitized adaptation of the source that disclosed `_EPROCESS.Token`**. It discovers the device interface automatically and writes output in its working directory. The discovery and selected-read logic is retained, but this adapted source has not been rerun against the driver. [Disclosure-path notes](validated/README.md) explain the bounded discovery, build, and release gate.

**Fix direction:** validate the complete 40-byte key window against the logical input buffer using subtraction before copying. Querying the key must not make an unchecked setter offset into an information-disclosure channel.
