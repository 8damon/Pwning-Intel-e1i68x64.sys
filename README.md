# Intel `e1i68x64.sys` vulnerability research

Six distinct defects in Intel `e1i68x64.sys` 12.19.1.32 are documented here. Each directory contains a small, commented source PoC and a finding-specific README. The tested driver was 576,000 bytes.

| Severity | Root codename | Defect | Best demonstrated impact | PoC |
| --- | --- | --- | --- | --- |
| High | [ORIGAMI](ORIGAMI/README.md) | RSS table size doubles with a 16-bit wrap before allocation | Chosen-byte cross-object kernel write; a placement test zeroed a live `_EPROCESS.Token`, then crashed. No surviving privilege change. | [source](ORIGAMI/poc.cpp) |
| High | [UNDERTOW](UNDERTOW/README.md) | Mask size wraps allocation, then drives a large copy | Controlled kernel heap overflow reached a live `_EPROCESS`, including Token; the target crashed. No privilege escalation. | [source](UNDERTOW/poc.cpp) |
| Medium | [KEYHOLE](KEYHOLE/README.md) | Unbounded relative RSS key offset | Debugger-free, non-admin read of the caller's live `_EPROCESS.Token` fast reference; constrained kernel pointer disclosure. | [minimal source](KEYHOLE/poc.cpp), [validated Token path](KEYHOLE/validated/e1i_token_direct.cpp) |
| Medium | [MISFIRE](MISFIRE/README.md) | Invalid processor index used for a byte store | Repeatable kernel `0xD1` denial of service; the fixed `0x80` byte store faulted without a useful completed write. | [source](MISFIRE/poc.cpp) |
| Medium | [SLEEPWALK](SLEEPWALK/README.md) | Wake-pattern extent sum wraps | Non-admin Medium caller caused repeatable kernel `0xD1` denial of service through an out-of-bounds read. | [source](SLEEPWALK/poc.cpp) |
| Medium | [PHANTOMTAG](PHANTOMTAG/README.md) | Unchecked PM recognizer offset | Non-admin Medium caller caused repeatable kernel `0xD1` denial of service through an out-of-bounds read. | [source](PHANTOMTAG/poc.cpp) |

Severity is a qualitative ranking of the demonstrated effects, not a CVSS score. The three denial-of-service findings have the same demonstrated impact; their order does not imply a different severity. Privileged observation or placement used in some memory-corruption experiments does not establish a non-admin route to a chosen target.

These are **root causes**, not a count of every crash or experiment. [CODENAMES.md](CODENAMES.md) maps the additional impact and terminal names to their roots. No local privilege escalation, arbitrary kernel write, or code execution has been demonstrated. The `_EPROCESS` Token *read* in KEYHOLE and the Token *corruption* in ORIGAMI are distinct effects; neither shows a surviving privilege change.

## Scope and reproduction

The primary tests used Windows builds 29639.0 and 29708.1003, Intel 82574L, a fresh non-admin Medium-integrity caller, Driver Verifier off, and normal security controls. The relevant buffered IntelPRO IOCTLs are query `0x00172800` and set `0x00172804`. The PoCs accept the target's IntelPRO device interface path at runtime; no environment-specific interface identifier is embedded. They do not install the driver or change security configuration.

Build with the existing Visual Studio C++ toolchain in an x64 Developer Command Prompt:

```bat
cl /nologo /std:c++17 /EHsc /W4 /WX SLEEPWALK\poc.cpp /Fe:SLEEPWALK.exe /link Advapi32.lib
```

Replace the directory/name for the other five small PoCs. Supply `--control`, `--trigger`, or `--probe` followed by the device interface path as shown in each source's usage message. The KEYHOLE [disclosure path](KEYHOLE/validated/) has separate build/run instructions. The six small PoCs require a non-admin Medium token. `--trigger` paths can crash or hang a system; run only in an authorized disposable lab target. Packaging/build validation of this repository does not itself reproduce the historical results.

## Evidence standard

Each finding README states the observed runtime effect and its limits. Full logs and dumps are held outside this repository. A fresh run must verify the driver version, OS build, attacker identity, debugger/Verifier state, and postconditions before extending a claim.
