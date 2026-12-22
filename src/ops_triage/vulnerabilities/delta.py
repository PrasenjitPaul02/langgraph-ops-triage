from ops_triage.schemas import VulnerabilityFinding


def compute_delta(
    previous_findings: list[VulnerabilityFinding],
    current_findings: list[VulnerabilityFinding],
) -> tuple[list[VulnerabilityFinding], list[VulnerabilityFinding], list[VulnerabilityFinding]]:
    """Partition findings into (new, persistent, resolved) keyed by (asset_id, cve)."""
    prev_map = {(f.asset_id, f.cve): f for f in previous_findings}
    curr_map = {(f.asset_id, f.cve): f for f in current_findings}

    prev_keys = set(prev_map)
    curr_keys = set(curr_map)

    new = [curr_map[k] for k in sorted(curr_keys - prev_keys)]
    persistent = [curr_map[k] for k in sorted(curr_keys & prev_keys)]
    resolved = [prev_map[k] for k in sorted(prev_keys - curr_keys)]
    return new, persistent, resolved
