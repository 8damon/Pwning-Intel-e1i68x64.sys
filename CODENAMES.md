# Codename index

The six lowercase finding folders identify independent input-validation or arithmetic defects. Names below identify a demonstrated impact, crash terminal, or research lead under one of those defects; they are not extra vulnerabilities by themselves.

| Name | Parent root | Evidence level and meaning |
| --- | --- | --- |
| `SLEEPWALK` | SLEEPWALK | Reproduced wake-pattern offset/size wrap and `0xD1` OOB read. |
| `PHANTOMTAG` | PHANTOMTAG | Reproduced recognizer OOB read and `0xD1`. Read data was not returned to user mode. |
| `UNDERTOW` | UNDERTOW | Reproduced allocation/copy mismatch and controlled heap overflow. |
| `PROCESSPAINT` | UNDERTOW | Observed attacker bytes across a live `_EPROCESS`, including Token; the system crashed and no elevation survived. |
| `CLOCKPAINT` | UNDERTOW | Observed natural `0x3D` timer/DPC terminal after attacker-pattern corruption; no independent root or LPE. |
| `RUNQUEUEBLACKOUT` | UNDERTOW | Reproduced persistent hard hang. |
| `NTFSSTARFALL` | UNDERTOW | Observed attacker-influenced Ntfs pointer and `0x1E`. |
| `APCGLASS` | UNDERTOW | Observed attacker-influenced APC/dump pointer and `0x1E`. |
| `LOCKSTAR` | UNDERTOW | Repeated natural `0x3B`; attempted write to attacker marker address, without a completed useful write. |
| `RECOVERYGLASS` | UNDERTOW | Recovery-screen terminal; prior-reset confound limits attribution. |
| `MAPGLASS` | UNDERTOW | Debugger-observed overwrite of a live AFD MDL field; no natural follow-on write consumer established. |
| `IDLELEDGER` | UNDERTOW | Tentative debugger-observed PPM idle-accounting terminal; causal repeat incomplete. |
| `KEYHOLE` | KEYHOLE | Missing bound on RSS key offset, enabling a selected constrained 40-byte kernel read. |
| `KEYHOLE_TOKENGLASS` | KEYHOLE | Reproduced debugger-free Medium read of own live `_EPROCESS.Token` fast reference on 29708.1003. |
| `KEYHOLE_LINKGLASS` | KEYHOLE | Selected process-identity/list-link read; image-pointer/KASLR relevance. |
| `KEYHOLE_FARFALL` | KEYHOLE | Unmapped-source `0xD1` terminal when a selected read reaches invalid memory. |
| `KEYHOLE_TABLE` | KEYHOLE | Table-offset variant; downstream CPU-index fault, no additional read/write primitive established. |
| `ORIGAMI` | ORIGAMI | Reproduced wrapped allocation with larger RSS table copy. |
| `ORIGAMI_TOKENFIELD` | ORIGAMI | Observed zeroing of another live `_EPROCESS.Token`, followed by crash; no chosen Token install or LPE. |
| `MISFIRE` | MISFIRE | Reproduced invalid `PROCESSOR_NUMBER` to `0xFFFFFFFF` index and fixed `0x80` byte-store fault. |

Other run labels and chain audits are experiment names. They do not increase the independent vulnerability count. The exact evidence and negative controls are described in the finding READMEs and original research corpus.
