# Flagship detections — full lifecycle, laid bare

Three composite detections taken from adversary telemetry through to a CI-validated KQL rule:
**PsExec / SMB service execution**, **AMSI bypass & runtime tampering**, and **LSASS credential
theft**. This document shows the whole pipeline — every attack capture, where it actually came
from, what telemetry it produced, how it was converted to the Microsoft Defender schema, and how
it was replayed and asserted in ADX.

## The pipeline

```mermaid
flowchart LR
  A["Adversary capture<br/>Empire / Covenant / native<br/>(OTRF Security-Datasets)"] --> C
  S["MTDF synthetic<br/>hand-built fixtures"] --> C
  A --> B["Sysmon events<br/>raw Mordor JSON"]
  B --> C["Convert to MDE schema<br/>mordor_to_mde.py / sysmon_to_mde.py"]
  C --> D["Fixtures<br/>trimmed Device* rows"]
  D --> E["Lint<br/>lint_kql.py"]
  E --> F["Compile<br/>semantic_check.py<br/>MS Kusto, strict Defender schema"]
  F --> G["Replay + assert<br/>run_tests.py on Kustainer<br/>fixtures as let datatables"]
  G --> H{"must_fire /<br/>severity /<br/>row_count 0 ?"}
  H -->|CI pass| I["Rule validated"]
  D -. lab replay .-> J["ingest_to_adx.py<br/>→ real Device* tables"]
  J -. paste .-> K["ADX web UI / Kusto Explorer<br/>localhost:8080"]
```

Two ways a rule meets the telemetry:

- **CI (the proof).** Each test is one self-contained Kusto query: the fixture rows are bound as
  `let` datatables in front of the unchanged rule and run on a Kustainer (ADX emulator). **Nothing
  is ingested.** The rule is linted (`lint_kql.py`), compiled against the strict Defender schema
  with Microsoft's own Kusto language service (`semantic_check.py` — a column Defender doesn't have
  is an error), then asserted (`run_tests.py`): `must_fire`, a severity, or `row_count: 0` for the
  benign control. Runs on every push.
- **Lab replay (what it looks like).** `tenant_setup.py` shapes a local Kustainer DB into the
  Defender schema, `ingest_to_adx.py --all-detections` loads the recorded attacks into the real
  `Device*` tables, and any rule can be pasted into the ADX web UI (`localhost:8080`) or Kusto
  Explorer and run exactly as it would in Defender Advanced Hunting.

`lab.ps1` runs the whole thing locally in one command. Docker:
`docker run -d -p 8080:8080 -e ACCEPT_EULA=Y mcr.microsoft.com/azuredataexplorer/kustainer-linux:latest`.

## Where the attacks come from — read this first

Honest provenance, because it matters:

- **OTRF Security-Datasets** — most captures are recorded Empire / Covenant / native-tool runs from
  the Open Threat Research Forge (MIT), converted from Sysmon to the Defender schema. Fixtures are
  trimmed, schema-converted excerpts; each test links its source capture.
- **MTDF synthetic** — fixtures I built by hand to test a specific edge (a masquerade payload, a
  benign look-alike). Mine, not a recording.
- **Self-run (lab)** — a small number run live on a Windows 11 Defender VM. The AMSI Atomic test is
  the notable one, and Defender blocked it — documented as a lab finding below.

I validate against recorded telemetry rather than claiming a live red-team estate. That is the
honest, repeatable method and it is what the CI proves on every push.

---

## 1. PsExec / SMB service execution (Composite L2.5)

- **Rule:** `detections/lateral_movement/psexec_smb_service_execution/PsExec_SMB_Service_Execution_REVISED.kql`
- **ATT&CK:** T1021.002 (SMB / Windows Admin Shares), T1569.002 (Service Execution), T1543.003 (Windows Service), T1036.005 (masquerade — synthetic test)
- **Minimum truth:** `services.exe` starts an uncommon child process within the correlation window of an inbound SMB/RPC (445/135) connection to the same host.
- **Telemetry:** DeviceProcessEvents, DeviceNetworkEvents, DeviceFileEvents
- **Scoring:** base 55, threshold 75.

| Test | Attack | Source | Expect |
|---|---|---|---|
| `test.yml` | Empire PsExec (svcctl over TCP) | OTRF `empire_psexec_dcerpc_tcp_svcctl` | HIGH |
| `test_smbexec.yml` | Empire smbexec (svcctl over SMB) | OTRF `empire_smbexec_dcerpc_smb_svcctl` | HIGH |
| `test_sysinternals_psexec.yml` | Sysinternals PsExec + LSA secrets dump | OTRF `cmd_psexec_lsa_secrets_dump` | HIGH |
| `test_synthetic_masquerade.yml` | Payload copied over SMB as `C:\Windows\Temp\svchost.exe` | MTDF synthetic | CRITICAL |
| `test_synthetic_benign.yml` | Genuine svchost + SCCM `CcmExec` after inbound SMB | MTDF synthetic | silent (row 0) |

**Doctrine exception (D4):** PowerShell's own `__PSScriptPolicyTest_<8>.<3>.ps1` write is ignored
in the staging-write check — otherwise both Empire recordings scored +25 for staging they never
did. Narrow match (exact name pattern, written by `powershell.exe`); it removes only that one
reinforcement, never the alert.

---

## 2. AMSI bypass & runtime tampering (Composite L2)

- **Rule:** `detections/defense_evasion/amsi_bypass_runtime_tampering/AMSI_Bypass_Runtime_Tampering_V4.kql`
- **ATT&CK:** T1562.001 (Impair Defenses), T1059.001 (PowerShell), T1027 (Obfuscated Files)
- **Minimum truth:** a script host whose command line — after decoding `-EncodedCommand` and removing quotes, `+` and backticks — references AMSI internals, or carries a two-step reflection or memory-patch primitive (resolve + write/protect).
- **Telemetry:** DeviceProcessEvents
- **Scoring:** base 50–65 (intent-first), threshold 75.

| Test | Attack | Source | Expect |
|---|---|---|---|
| `test.yml` | Empire VBS launcher (wscript) | OTRF `empire_launcher_vbs` | CRITICAL |
| `test_empire_psexec.yml` | Empire PsExec stager (services.exe → cmd.exe) | OTRF `empire_psexec_dcerpc_tcp_svcctl` | CRITICAL |
| `test_empire_sct_regsvr32.yml` | Empire SCT launcher (regsvr32) | OTRF `empire_launcher_sct_regsvr32` | CRITICAL |
| `test_empire_wmi.yml` | Empire WMI stager (WmiPrvSE.exe) | OTRF `empire_wmi_dcerpc_wmi_IWbemServices_ExecMethod` | CRITICAL |
| `test_synthetic_benign.yml` | SCCM reflection script + `Get-MpComputerStatus` AMSI query | MTDF synthetic | silent (row 0) |

**Lab finding (2026-12-12).** On a Windows 11 Defender VM, both the cleartext and the base64
`-EncodedCommand` `amsiInitFailed` bypass (Atomic Red Team T1562.001-13) were blocked at process
creation even with process and path exclusions set — Defender decodes `-EncodedCommand` and scans
the real script before it runs, so it recognises the naive bypass and refuses the launch. No Sysmon
process-creation event is produced for the blocked attempt. The only bypass that actually runs is
string-obfuscated (`'Amsi'+'Utils'`, backtick in `` GetFiE`Ld ``, reflection split across
concatenations) — which is what Empire uses. That is why the rule decodes `-EncodedCommand` and
then strips quotes, `+` and backticks before matching, and why it is tested against the recorded
Empire launchers rather than a lab-generated naive form.

**Boundary (documented, not claimed):** bypasses inside a `.ps1` or a downloaded second stage, and
in-memory patching with no command line, are not visible in process telemetry. The rule reads the
process command line because that is what the kernel records; AMSI and script-block events are
switched off by the bypass itself.

---

## 3. LSASS credential theft (Composite L3)

- **Rule:** `detections/credential_access/lsass_credential_theft/COMPOSITE_L3_LSASS_CREDENTIAL_THEFT_MASTER.kql`
- **ATT&CK:** T1003.001 (LSASS Memory), T1003.002 (Security Account Manager)
- **Minimum truth:** LSASS memory is touched or dumped — a dump command (comsvcs MiniDump, a known dumping tool), an LSASS dump file written, or a process handle opened on `lsass.exe`.
- **Telemetry:** DeviceProcessEvents, DeviceFileEvents, DeviceEvents
- **Scoring:** L3 convergence — base 50, threshold 60. Alerts on **distinct signal types** converging (`dcount(Technique) > 1`), not raw event count.

| Test | Attack | Source | Expect |
|---|---|---|---|
| `test.yml` | `rundll32 comsvcs.dll MiniDump` of lsass | OTRF `psh_lsass_memory_dump_comsvcs` | CRITICAL |
| `test_benign.yml` | 144 routine LSASS handle accesses, no theft | OTRF `empire_schtasks_creation_execution_elevated_user` | silent (row 0) |

**Precision fix (FIX-4):** the benign capture failed (2 rows) while convergence counted raw events;
counting distinct signal types (`dcount(Technique) > 1`) keeps a single signal type at 50, under the
threshold of 60.

**Honest maturity gap.** PsExec and AMSI each have 4–5 attack tests across multiple emulations
(Empire PsExec / smbexec / SCT / WMI / VBS, Sysinternals) plus synthetic edges. LSASS currently has
**one** attack test (comsvcs LOLBin MiniDump) and one benign control. The rule and the harness are
in place; the coverage breadth is not yet. To make it a true third flagship it needs the other
dumping techniques run through the same pipeline: direct `MiniDumpWriteDump` (procdump / taskmgr),
handle-open tools (Mimikatz-class, T1003.001), and the SAM path (T1003.002).

---

## How I'd summarise this in an interview

I take a technique, pull a recorded capture of it (OTRF Security-Datasets — Empire, Covenant,
native tooling), convert the Sysmon telemetry to the Microsoft Defender Advanced Hunting schema,
and write a composite KQL detection with a single minimum-truth anchor and scored reinforcement.
I lint it, compile it against the strict Defender schema with Microsoft's own Kusto engine, and
replay the capture in a local ADX (Kustainer) in CI to assert it fires at the right severity — and
that a benign look-alike stays silent. Every deviation from the scoring doctrine is documented in
the rule's `detection.yml`, including one case where Defender blocked my own Atomic test, which told
me which form of the attack actually runs in the wild.
