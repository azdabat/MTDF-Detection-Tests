# Hunt rule tests

Tests for hunt-grade rules from [Threat-Hunting-Queries](https://github.com/azdabat/Threat-Hunting-Queries).
Hunts rank results with a score and don't alert, so the tests check scores and named results, not deployability.
Every test is `maturity: experimental`, so failures are reported and do not block CI.

## Layout

    hunts/
      lab_batch2/                                  Sysmon export from the lab VM, 2026-12-17 (MDE-shaped, sanitised)
      <pack>/<hunt>/<SourceName>.kql               tested copy; name matches the source file in the hunt repo
      <pack>/<hunt>/lab_*.yml                      test cases
    tools/hunt_manifest.yml                        copy -> source mapping
    tools/hunt_sync_check.py                       copies must equal their source
    tools/hunt_check.py                            strict Defender schema compile check

## Commands

    python tools/hunt_sync_check.py --hunt-repo <path to Threat-Hunting-Queries>
    python tools/hunt_check.py hunts
    python tools/run_tests.py --root hunts         # needs Kustainer on localhost:8080

## Results: first lab run (2026-12-17)

Run on Kustainer against `lab_batch2` (427 process rows from the lab VM, Atomic T1490, T1218.005, T1218.010, T1053.005, T1127.001 and the masquerade variant).

| Test | Result | Why |
|---|---|---|
| Ransomware (normal): vssadmin shadow deletion | PASS | vssadmin fires; renamed svc.exe correctly not seen by the plain hunt |
| Ransomware (evasion): renamed vssadmin (svc.exe) | PASS | Masquerade caught via OriginalFileName, score >= 100 |
| Script proxy (normal): regsvr32 scriptlet | PASS | regsvr32 scores via scrobj.dll |
| Script proxy (normal): mshta local HTA | FAIL | Gap 1 below |
| Script proxy (evasion): mshta local HTA | FAIL | Gap 1 below |
| Scheduled task: schtasks /create from cmd | FAIL | Gap 3 below |
| DotNet: MSBuild csproj with inline task | FAIL | Gap 2 below |

Summary: 2 passed, 4 failed, 0 errors, 0 blocking.

## Gaps in the rules (scoring decisions needed)

1. **Script proxy: mshta running a local .hta.** The `.hta` run from the user Startup folder has no score component. Only HasNet, HasScript, BadDLLPath and BadParent contribute, and none apply. Options: add a score for mshta with a script-file argument, or for script hosts run from user-writable or Startup paths.
2. **DotNet: MSBuild with an inline task from cmd.exe.** cmd.exe adds 20 as a suspicious parent, which stays under the 50 cut-off. The csproj path is not in a suspicious directory. Options: score MSBuild on a project file outside the repo or the system folders, or lower the cut-off for this primitive.
3. **Scheduled task: plain schtasks /create.** `IsPersistence` gives a flat 40 to every row, including /delete calls, so a plain create from cmd stays under 50. Options: score /create on a non-system task separately, and stop scoring /delete as persistence.

None of these have been changed yet. Changing the scores will change the hunt output, so it needs a decision first.

## Not yet tested

- **certutil (T1105) and the evasion ingress hunt.** The lab VM blocked certutil with "Access is denied", so it produced no events. The obfuscation batch (`obf.bat`) ran, but nothing launched under it, so the caret question is still open.
- **WMIC (T1047) and the remote-exec hunt.** The Atomic command ran, but no wmic.exe process was logged. The lab build may not include WMIC. Not verified.
- **Obfuscation.** The theory is that caret-escaped commands show clean text in CommandLine and the carets survive in ParentCommandLine. This needs the certutil run to test.
- **Benign look-alikes.** No benign-activity tests have been written for any hunt.
- **Evasion ransomware: bcdedit, wevtutil, wbadmin, netsh.** No Atomic run for these yet.
- **Remaining hunts** (AD recon, secrets recon, CMSTP, debugger injection, full LOLBAS sweep, and the evasion counterparts) have no fixtures.

## Lab notes

- The lab VM is Windows with Sysmon 15-era config (`Microsoft-Windows-Sysmon/Operational`). The log was circular at 67 MB and wrapped during the first run. It has been set to 1 GB.
- `lab_batch2` contains VMware NAT addresses (192.168.5.x) in the network events. No hunt here reads network events, and the username and hostname have been replaced with `labuser` and `LAB-VM-01`.

## To do

1. Decide the scoring for gaps 1 to 3, then update the rule, the test expectations and the copies together.
2. Resolve the certutil block on the lab VM (policy or Defender), then rerun T1105 and the obfuscation batch.
3. Confirm whether WMIC exists on the lab build. If not, point the remote-exec test at another binary.
4. Compare CommandLine with ParentCommandLine for the obfuscated certutil runs, and decide whether the obfuscation signal needs to check the parent.
5. Write benign look-alike fixtures for the scored hunts.
6. Extend the Atomic run to the remaining hunts.
