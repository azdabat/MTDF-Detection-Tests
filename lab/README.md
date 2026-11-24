# Lab emulations

Harmless reproductions run on an isolated lab VM with Sysmon, to record telemetry for detections whose
public datasets do not contain the minimum truth. Each script exports its own Sysmon window as JSON.

| Script | For | What it proves |
|---|---|---|
| [`mtdf_ps_cradle_lab.ps1`](mtdf_ps_cradle_lab.ps1) | `powershell_download_cradle`, `powershell_intent_first` | Fires on cleartext, encoded and staged cradles to a public host; silent on an internal cradle and a plain web request. Payload: [`mtdf_hello.ps1`](mtdf_hello.ps1), which only prints a line. |

The Empire captures stay in the suite as documented boundaries: Empire's lab C2 is `10.10.10.5`, an internal
address, and these rules' minimum truth is a download from an **external** host. Internal C2 is a separate,
lower-severity sensor rather than a loosened truth.
