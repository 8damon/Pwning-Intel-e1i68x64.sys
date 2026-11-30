# Intel `e1i68x64.sys` vulnerability research

Six distinct defects in Intel `e1i68x64.sys` 12.19.1.32 are documented here. Each directory contains a small, commented source PoC and a finding-specific README. The tested driver was 576,000 bytes.

| Root codename | Defect | Strongest demonstrated effect | PoC |
| --- | --- | --- | --- |
| [WAKEWRAP](WAKEWRAP/README.md) | Wake-pattern extent sum wraps | Medium caller, repeatable kernel `0xD1` denial of service | [source](WAKEWRAP/poc.cpp) |
| [RECOGNIZER_RIFT](RECOGNIZER_RIFT/README.md) | Unchecked PM recognizer offset | Medium caller, repeatable kernel `0xD1` denial of service | [source](RECOGNIZER_RIFT/poc.cpp) |
| [MASKWRAP](MASKWRAP/README.md) | Mask size wraps allocation, then drives a large copy | Controlled heap overflow; cross-object corruption and kernel denial of service | [source](MASKWRAP/poc.cpp) |
| [KEYRIFT](KEYRIFT/README.md) | Unbounded relative RSS key offset | Selected 40-byte kernel read of the caller's live `_EPROCESS.Token` fast reference; constrained image-pointer disclosure | [minimal source](KEYRIFT/poc.cpp), [validated Token path](KEYRIFT/validated/e1i_token_direct.cpp) |
| [TABLEWRAP](TABLEWRAP/README.md) | RSS table size doubles with a 16-bit wrap before allocation | Chosen-byte cross-page/cross-object write; one observed zeroed live `_EPROCESS.Token`; kernel denial of service | [source](TABLEWRAP/poc.cpp) |
| [CPUINDEX](CPUINDEX/README.md) | Invalid processor index used for a byte store | Fixed-value, fixed-offset attempted kernel write and `0xD1` denial of service | [source](CPUINDEX/poc.cpp) |

These are **root causes**, not a count of every crash or experiment. [CODENAMES.md](CODENAMES.md) maps the additional impact and terminal names to their roots. No local privilege escalation, arbitrary kernel write, or code execution has been demonstrated. The `_EPROCESS` Token *read* in KEYRIFT and the Token *corruption* in TABLEWRAP are distinct effects; neither shows a surviving privilege change.

## Scope and reproduction

The primary tests used Windows builds 29639.0 and 29708.1003, Intel 82574L, a fresh non-admin Medium-integrity caller, Driver Verifier off, and normal security controls. The relevant buffered IntelPRO IOCTLs are query `0x00172800` and set `0x00172804`. The PoCs accept the target's IntelPRO device interface path at runtime; no environment-specific interface identifier is embedded. They do not install the driver or change security configuration.

Build with the existing Visual Studio C++ toolchain in an x64 Developer Command Prompt:

```bat
cl /nologo /std:c++17 /EHsc /W4 /WX WAKEWRAP\poc.cpp /Fe:WAKEWRAP.exe /link Advapi32.lib
```

Replace the directory/name for the other five small PoCs. Supply `--control`, `--trigger`, or `--probe` followed by the device interface path as shown in each source's usage message. The KEYRIFT [disclosure path](KEYRIFT/validated/) has separate build/run instructions. The six small PoCs require a non-admin Medium token. `--trigger` paths can crash or hang a system; run only in an authorized disposable lab target. Packaging/build validation of this repository does not itself reproduce the historical results.

## Evidence standard

Each finding README states the observed runtime effect and its limits. Full logs and dumps are held outside this repository. A fresh run must verify the driver version, OS build, attacker identity, debugger/Verifier state, and postconditions before extending a claim.
