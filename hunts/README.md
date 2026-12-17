# Hunt rule tests

Tests for hunt-grade rules from [Threat-Hunting-Queries](https://github.com/azdabat/Threat-Hunting-Queries).
Hunts rank results with a score. They don't alert, so the tests check scores, not deployability.

## Layout

    hunts/
      manifest.yml                    copy -> source mapping, checked by tools/hunt_sync_check.py
      <pack>/<hunt>/rule.kql          tested copy (must equal the source in the hunt repo)
      <pack>/<hunt>/<test>.yml        test case (Phase 2)
      <pack>/<hunt>/fixtures_*/       synthetic or lab-captured telemetry (Phase 2/3)

## Test case keys for hunts

    kind: hunt                        skips the Defender deploy-column check (output is aggregated)
    expect:
      scored:
        - match: {DeviceName: "host-a"}
          min_risk: 80                malicious host must score at least this
        - match: {DeviceName: "host-b"}
          max_risk: 49                benign look-alike must stay below the cut-off

## Checks

    python tools/hunt_sync_check.py --hunt-repo <path to Threat-Hunting-Queries>
    python tools/hunt_check.py hunts      # strict Defender schema compile (Kusto language service)

## Status

- Phase 0: all 21 hunts compile (strict schema).
- Phase 1: harness supports score assertions and hunt kind; drift guard in place.
- Phase 2: fixtures and test cases for the 9 selected hunts (not started).
- Phase 3: evasion fixtures from real lab execution (not started).
