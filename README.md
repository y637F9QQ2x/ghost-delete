# ghost-delete

Multi-mode stealth file deletion exploiting divergent IRP generation across NT file disposition pathways.

## Mechanism

Five deletion modes that exploit different NT kernel code paths, each generating a distinct IRP footprint.  The operator selects the mode that best evades the target's specific minifilter/EDR stack.

| Mode | API Chain | Key Property |
|------|-----------|-------------|
| **0 - supersede** | `NtCreateFile(FILE_SUPERSEDE)` + `NtClose` | Content + all ADS destroyed within IRP_MJ_CREATE processing. Zero IRP_MJ_SET_INFORMATION. Bypasses read-only attribute. |
| **1 - direct** | `NtDeleteFile` | Single-call removal. No handle created through ObpCreateHandle (kernel uses stack-allocated dummy). Zero IRP_MJ_SET_INFORMATION. |
| **2 - posix** | `NtOpenFile` + `NtSetInformationFile(FileDispositionInformationEx, 0x3/0x13)` + `NtClose` | POSIX semantics: name removed immediately on last close. Optional read-only bypass with `FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE`. |
| **3 - truncate** | `NtOpenFile` + `NtSetInformationFile(FileAllocationInfo=0)` + `NtSetInformationFile(FileEofInfo=0)` + `NtClose` | Content destroyed via truncation. USN journal records DATA_TRUNCATION, not delete. Minifilters on class 13 do not trigger. |
| **4 - combo** | Mode 0 then Mode 1 | Supersede destroys content + all ADS (zero SET_INFO IRP), then NtDeleteFile removes directory entry (no handle). Maximum stealth. |

## ETW-TI / Telemetry Profile

| Event | Generated? | Notes |
|-------|-----------|-------|
| ETW-TI `ALLOCVM_REMOTE` | No | No remote memory operations |
| ETW-TI `WRITEVM_REMOTE` | No | No remote memory operations |
| ETW-TI `PROTECTEXECVM` | No | No executable memory created |
| ETW-TI `SetContextThread` | No | No thread context manipulation |
| ETW-TI `QueueApcThread` | No | No APC usage |
| Minifilter `IRP_MJ_CREATE` | Yes | Unavoidable on any file open/create |
| Minifilter `IRP_MJ_SET_INFORMATION` class 13 | No (modes 0,1,3,4) | Only mode 2 uses FileDispositionInformationEx (class 64, not 13) |
| Minifilter `IRP_MJ_SET_INFORMATION` class 64 | Mode 2 only | FileDispositionInformationEx |
| Minifilter `IRP_MJ_SET_INFORMATION` class 19/20 | Mode 3 only | FileAllocationInformation / FileEndOfFileInformation |
| Minifilter `IRP_MJ_CLEANUP` | Yes | Standard file close |
| Minifilter `IRP_MJ_CLOSE` | Yes | Standard file close |
| `ObRegisterCallbacks` | Mode 1 only: No handle | Modes 0,2,3: handle created normally |
| USN Journal | Mode 3: DATA_TRUNCATION | Other modes: standard delete/rename records |
| Kernel callbacks (`PsSet*`) | No | No process/thread creation |

## Handle Access Masks

| Mode | Access Mask | Rationale |
|------|------------|-----------|
| 0 (supersede) | `DELETE \| SYNCHRONIZE` | Minimum for FILE_SUPERSEDE disposition |
| 1 (direct) | None (no handle) | NtDeleteFile creates no user-visible handle |
| 2 (posix) | `DELETE \| SYNCHRONIZE` | Minimum for FileDispositionInformationEx |
| 3 (truncate) | `FILE_WRITE_ATTRIBUTES \| SYNCHRONIZE` (R/O clear) then `FILE_WRITE_DATA \| SYNCHRONIZE` | Minimum for attribute clear + truncation |
| 4 (combo) | Mode 0 then Mode 1 | See above |

## Indirect Syscall Coverage

All NT API calls dispatched via Hell's Hall SSN resolution + indirect syscall gadget (`syscall;ret` in ntdll `.text`).  Return-address spoofing on all calls except NtCreateFile (11 parameters exceeds SCALL10 trampoline limit; NtCreateFile fires IRP_MJ_CREATE which is unavoidable).

## Detection Logic / Sigma Rule Mapping

| Detection Vector | Applicable Modes | Notes |
|-----------------|-----------------|-------|
| Sigma `file_delete` rules (Sysmon EventID 23/26) | All | Sysmon FileDelete events fire on actual deletion. Mode 3 (truncate) does NOT trigger Sysmon file deletion events since the file is not deleted, only truncated. |
| Sigma `file_event` rules (Sysmon EventID 11) | Mode 0 | FILE_SUPERSEDE creates a new zero-byte file (EventID 11 FileCreate), which is unusual for deletion workflows. |
| Minifilter `IRP_MJ_SET_INFORMATION` class 13/64 correlation | Modes 0, 1, 4 evade | Modes 0, 1, 4 generate zero IRP_MJ_SET_INFORMATION. EDR rules correlating FileDispositionInformation (class 13) will miss these modes entirely. |
| `FileAllocationInformation` + `FileEndOfFileInformation` set to zero sequence | Mode 3 | Unusual pattern. No known public Sigma rule, but custom EDR rules could detect sequential truncation-to-zero as a data destruction indicator. |
| `NtDeleteFile` direct call detection | Modes 1, 4 | NtDeleteFile is rarely called by legitimate applications (most use `DeleteFileW` -> `NtSetInformationFile`). An EDR monitoring this specific syscall would flag it, but few do. |
| USN Journal `USN_REASON_DATA_TRUNCATION` without subsequent delete | Mode 3 | Forensic artifact. Truncation without deletion is anomalous. USN journal analysis tools would surface this in post-incident review. |
| Handle access pattern: `DELETE` without `FILE_READ_DATA` | Modes 0, 2 | Legitimate applications typically open files with read access before deleting. Opening with only `DELETE|SYNCHRONIZE` is a low-frequency pattern detectable via `ObRegisterCallbacks`. |
| `FileDispositionInformationEx` with `POSIX_SEMANTICS` flag | Mode 2 | POSIX delete semantics are uncommon on Windows. EDR rules inspecting the `FileInformationClass` and flags could detect this. |
| Stack frame analysis at syscall boundary | NtCreateFile (mode 0, 3) | NtCreateFile dispatched without return-address spoofing. Kernel ETW call stack collection (Elastic 2025) would see BOF memory (MEM_PRIVATE) in the call chain for this specific call. All other syscalls are spoofed. |

**Note**: No single mode is undetectable. The operator should select the mode that evades the specific EDR/minifilter stack deployed on the target. Mode 4 (combo) produces the fewest `IRP_MJ_SET_INFORMATION` events (zero), making it hardest for minifilter-based correlation rules but it still generates `IRP_MJ_CREATE` events that are unavoidable.

## Build

```
cd src/ghost-delete
make
make verify
```

Requires `x86_64-w64-mingw32-gcc` (MinGW-w64 cross-compiler).

## Usage

```
# Mode 0: supersede (destroy content + ADS, leave zero-byte entry)
ghost_delete.x64.o short:0 str:C:\path\target.txt

# Mode 1: direct (NtDeleteFile, single-call removal)
ghost_delete.x64.o short:1 str:C:\path\target.txt

# Mode 2: posix (immediate namespace removal on last close)
ghost_delete.x64.o short:2 str:C:\path\target.txt
# With read-only bypass:
ghost_delete.x64.o short:2 str:C:\path\readonly.txt short:1

# Mode 3: truncate (content destruction, no delete record)
ghost_delete.x64.o short:3 str:C:\path\target.txt
# With read-only bypass:
ghost_delete.x64.o short:3 str:C:\path\readonly.txt short:1

# Mode 4: combo (supersede + NtDeleteFile, maximum stealth)
ghost_delete.x64.o short:4 str:C:\path\target.txt
```

## OPSEC Notes

- Zero DFR symbols (`NTDLL$`, `KERNEL32$`, etc.) in COFF object
- Zero plaintext API/DLL name strings in binary
- All exports resolved via PEB walk + DJB2 hash at runtime
- `objcopy --strip-unneeded` applied to final object
- No CRT helper dependencies
- `volatile g_init` pattern for cli4bofs EAX zeroing


## Disclaimer

This tool is provided for authorized red-team engagements and security research only. Unauthorized use against systems you do not own or have explicit written permission to test is prohibited. The author assumes no responsibility for misuse or damage caused by this software.

## License

MIT, see [LICENSE](LICENSE).
