# ORIGAMI

**Classification:** reproduced RSS table size-wrap kernel heap overflow, with a chosen-byte cross-page write and cross-object corruption. The driver doubles a 16-bit table size for allocation at `e1i68x64+0x2626E`, but copies the original size at `+0x2638B`. For `S=0xF001`, the 16-bit allocation argument is `0xE002`; the last table byte is beyond that requested size, at buffer+`0xF000` in the next page. The exact pool charge for this run was not directly measured. An observer saw the chosen `0x5A` byte there. Other placement tests showed four chosen bytes in a live named-pipe record and one zeroed live `_EPROCESS.Token`, each followed by a bugcheck. Placement in those tests used privileged observation; no Medium-only arbitrary destination, surviving Token change, or LPE was shown.

**Runtime evidence:** On Windows build 29708.1003, the boundary write experiment ended in `0x139/0x1D`. A separate experiment wrote zero into an unrelated live process's Token and then bugchecked; this is security-object corruption, not a working privilege escalation. A named-pipe test returned `WRT1` to a Medium `PeekNamedPipe` before `0x13A`, but required privileged placement and prefix capture. Detailed logs and dumps are held outside this repository.

**PoC:** [poc.cpp](poc.cpp) sets a normal-sized key, valid complete table entries, and one trailing `0x5A` boundary marker with `--trigger`. This cleaned source represents the boundary-write input; it is **compiled but not run in this form** and makes no `_EPROCESS` placement claim. The trigger can bugcheck the system.

**Fix direction:** calculate the table allocation and copy lengths in checked wide arithmetic; ensure the allocated extent covers every copied byte and validate the table offset/length against the actual request.
