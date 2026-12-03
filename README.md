> Submitted to Intel via Intigriti Vulnerability Disclosure Program (VDP) EST: 4 months ago, still in triage, too slow. I haven't spent a lot of time on these, I found them indirectly/by accident while analyzing Windows's kernel networking stack.

# Intel `e1i68x64.sys` Vulnerabilities

Six distinct driver defects in version 12.19.1.32, with small source PoCs and evidence limits for each finding.

| Severity | Root codename | Defect | Best demonstrated impact | PoC |
| --- | --- | --- | --- | --- |
| High | [ORIGAMI](origami/README.md) | RSS table size doubles with a 16-bit wrap before allocation | Chosen-byte cross-object kernel write; a placement test zeroed a live `_EPROCESS.Token`, then crashed. No surviving privilege change. | [source](origami/src/poc.cpp) |
| High | [UNDERTOW](undertow/README.md) | Mask size wraps allocation, then drives a large copy | Controlled kernel heap overflow reached a live `_EPROCESS`, including Token; the target crashed. No privilege escalation. | [source](undertow/src/poc.cpp) |
| Medium | [KEYHOLE](keyhole/README.md) | Unbounded relative RSS key offset | Debugger-free, non-admin read of the caller's live `_EPROCESS.Token` fast reference; constrained kernel pointer disclosure. | [minimal source](keyhole/src/poc.cpp), [validated Token path](keyhole/validated/e1i_token_direct.cpp) |
| Medium | [MISFIRE](misfire/README.md) | Invalid processor index used for a byte store | Repeatable kernel `0xD1` denial of service; the fixed `0x80` byte store faulted without a useful completed write. | [source](misfire/src/poc.cpp) |
| Medium | [SLEEPWALK](sleepwalk/README.md) | Wake-pattern extent sum wraps | Non-admin Medium caller caused repeatable kernel `0xD1` denial of service through an out-of-bounds read. | [source](sleepwalk/src/poc.cpp) |
| Medium | [PHANTOMTAG](phantomtag/README.md) | Unchecked PM recognizer offset | Non-admin Medium caller caused repeatable kernel `0xD1` denial of service through an out-of-bounds read. | [source](phantomtag/src/poc.cpp) |

Severity is a qualitative ranking of the demonstrated effects, not a CVSS score. The three denial-of-service findings have the same demonstrated impact; their order does not imply a different severity. Privileged observation or placement used in some memory-corruption experiments does not establish a non-admin route to a chosen target.

These are **root causes**, not a count of every crash or experiment. [CODENAMES.md](CODENAMES.md) maps the additional impact and terminal names to their roots. No local privilege escalation, arbitrary kernel write, or code execution has been demonstrated. The `_EPROCESS` Token *read* in KEYHOLE and the Token *corruption* in ORIGAMI are distinct effects; neither shows a surviving privilege change.

## Reproduce

The primary tests used Windows builds 29639.0 and 29708.1003, Intel 82574L, a fresh non-admin Medium-integrity caller, Driver Verifier off, and normal security controls. The relevant buffered IntelPRO IOCTLs are query `0x00172800` and set `0x00172804`. The PoCs discover the target's IntelPRO DOS device link automatically and check it with a read-only RSS query; no environment-specific interface identifier is embedded. They reject zero or multiple matching devices. They do not install the driver or change security configuration.

Build the six small PoCs from an x64 Visual Studio Developer Command Prompt:

```bat
tools\build-all.cmd
```

Supply `--control`, `--trigger`, or `--probe` as shown in each source's usage message. The KEYHOLE [disclosure path](keyhole/validated/) runs without arguments, has a read-only `--check-device` mode, and has separate build/run instructions. The six small PoCs require a non-admin Medium token. `--trigger` paths can crash or hang a system; run only in an authorized disposable lab target. Packaging/build validation of this repository does not itself reproduce the historical results.
