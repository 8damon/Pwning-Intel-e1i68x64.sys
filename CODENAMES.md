# Codename index

The six directory names identify independent input-validation or arithmetic defects. Names below identify a demonstrated impact, crash terminal, or research lead under one of those defects; they are not extra vulnerabilities by themselves.

| Name | Parent root | Evidence level and meaning |
| --- | --- | --- |
| `WAKEWRAP` | WAKEWRAP | Reproduced wake-pattern offset/size wrap and `0xD1` OOB read. |
| `RECOGNIZER_RIFT` | RECOGNIZER_RIFT | Reproduced recognizer OOB read and `0xD1`. Read data was not returned to user mode. |
| `MASKWRAP` | MASKWRAP | Reproduced allocation/copy mismatch and controlled heap overflow. |
| `PROCESSPAINT` | MASKWRAP | Observed attacker bytes across a live `_EPROCESS`, including Token; the system crashed and no elevation survived. |
| `CLOCKPAINT` | MASKWRAP | Observed natural `0x3D` timer/DPC terminal after attacker-pattern corruption; no independent root or LPE. |
| `RUNQUEUEBLACKOUT` | MASKWRAP | Reproduced persistent hard hang. |
| `NTFSSTARFALL` | MASKWRAP | Observed attacker-influenced Ntfs pointer and `0x1E`. |
| `APCGLASS` | MASKWRAP | Observed attacker-influenced APC/dump pointer and `0x1E`. |
| `LOCKSTAR` | MASKWRAP | Repeated natural `0x3B`; attempted write to attacker marker address, without a completed useful write. |
| `RECOVERYGLASS` | MASKWRAP | Recovery-screen terminal; prior-reset confound limits attribution. |
| `MAPGLASS` | MASKWRAP | Debugger-observed overwrite of a live AFD MDL field; no natural follow-on write consumer established. |
| `IDLELEDGER` | MASKWRAP | Tentative debugger-observed PPM idle-accounting terminal; causal repeat incomplete. |
| `KEYRIFT` | KEYRIFT | Missing bound on RSS key offset, enabling a selected constrained 40-byte kernel read. |
| `KEYRIFT_TOKENGLASS` | KEYRIFT | Reproduced debugger-free Medium read of own live `_EPROCESS.Token` fast reference on 29708.1003. |
| `KEYRIFT_LINKGLASS` | KEYRIFT | Selected process-identity/list-link read; image-pointer/KASLR relevance. |
| `KEYRIFT_FARFALL` | KEYRIFT | Unmapped-source `0xD1` terminal when a selected read reaches invalid memory. |
| `KEYRIFT_TABLE` | KEYRIFT | Table-offset variant; downstream CPU-index fault, no additional read/write primitive established. |
| `TABLEWRAP` | TABLEWRAP | Reproduced wrapped allocation with larger RSS table copy. |
| `TABLEWRAP_TOKENFIELD` | TABLEWRAP | Observed zeroing of another live `_EPROCESS.Token`, followed by crash; no chosen Token install or LPE. |
| `CPUINDEX` | CPUINDEX | Reproduced invalid `PROCESSOR_NUMBER` to `0xFFFFFFFF` index and fixed `0x80` byte-store fault. |

Other run labels and chain audits are experiment names. They do not increase the independent vulnerability count. The exact evidence and negative controls are described in the finding READMEs and original research corpus.
