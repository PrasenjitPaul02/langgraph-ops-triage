from typing import Literal

from pydantic import BaseModel, Field

AlertSource = Literal["datadog", "splunk"]


class StandardizedAlert(BaseModel):
    source: AlertSource
    alert_id: str
    service: str
    environment: str
    title: str
    raw_details: str
    severity: str = "UNKNOWN"


class TriageClassification(BaseModel):
    severity: Literal["P1", "P2", "P3", "P4"] = Field(description="Assessed severity by impact")
    category: Literal[
        "OOMKilled", "Network/Upstream", "Database", "Disk/CPU", "ApplicationError"
    ]
    extracted_error_signature: str = Field(description="Core error string for runbook search")
    is_noise: bool = Field(description="True if transient alert requiring no action")


class SOPGrade(BaseModel):
    is_relevant: bool = Field(description="True if the runbook directly addresses the alert")
    reasoning: str


class RemediationOutput(BaseModel):
    root_cause_summary: str = Field(description="Concise 2-sentence explanation of the failure")
    confidence_score: int = Field(ge=0, le=100, description="0-100 confidence score")
    diagnostic_commands: list[str] = Field(description="Read-only diagnostic commands")
    remediation_steps: list[str] = Field(description="Ordered remediation steps")


AlertOutcome = Literal["suppressed_noise", "grounded_remediation", "fallback_remediation"]


class AlertTriageResponse(BaseModel):
    alert_id: str
    source: AlertSource
    service: str
    environment: str
    outcome: AlertOutcome
    classification: TriageClassification | None = None
    remediation: RemediationOutput | None = None


class VulnerabilityFinding(BaseModel):
    asset_id: str
    hostname: str
    plugin_id: int
    cve: str
    cvss_v3: float = Field(ge=0.0, le=10.0)
    severity: str
    package: str
    description: str


class TenableScan(BaseModel):
    scan_id: str
    timestamp: str
    findings: list[VulnerabilityFinding]


class TenableTriageRequest(BaseModel):
    previous_scan: TenableScan
    current_scan: TenableScan


class EnrichedCVE(BaseModel):
    cve: str = Field(description="CVE identifier")
    asset_id: str = Field(description="Affected asset ID")
    exploitability: Literal["High", "Medium", "Low"]
    remediation_cmd: str = Field(description="Exact CLI command or package bump to fix")
    priority_score: int = Field(ge=1, le=5, description="1 (lowest) to 5 (immediate action)")
    business_impact: str = Field(description="Concise production risk summary")


class CVEAnalysisResult(BaseModel):
    status: Literal["ok", "error"]
    cve: str
    asset_id: str
    enrichment: EnrichedCVE | None = None
    error: str | None = None


class JiraTicketDraft(BaseModel):
    dedup_key: str
    action: Literal["open", "close"]
    summary: str
    description: str
    priority: Literal["Highest", "High", "Medium", "Low", "Lowest"]
    status: Literal["TO DO", "AUTO-CLOSED"]


class DeltaCounts(BaseModel):
    new: int
    persistent: int
    resolved: int
    failed: int


class TenableTriageResponse(BaseModel):
    previous_scan_id: str
    current_scan_id: str
    counts: DeltaCounts
    enriched_cves: list[CVEAnalysisResult]
    jira_tickets: list[JiraTicketDraft]
