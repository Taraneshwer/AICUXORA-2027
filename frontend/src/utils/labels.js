export const ACTIVE_STATUSES = new Set(["queued", "extracting", "scanning", "scoring"]);
export const RESULT_STATUSES = new Set(["completed", "partial", "inconclusive", "failed"]);
export const COMPARABLE_STATUSES = new Set(["completed", "partial", "inconclusive"]);

export const STATUS_LABELS = {
  queued: "Queued",
  extracting: "Extracting",
  scanning: "Scanning",
  scoring: "Scoring",
  completed: "Completed",
  partial: "Partial",
  inconclusive: "Inconclusive",
  failed: "Failed",
  cancelled: "Cancelled",
  cancelling: "Cancelling",
};

export const SEVERITIES = ["critical", "high", "medium", "low", "info"];
export const SEVERITY_RANK = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

export const MODULES = {
  extractor: { label: "Extractor", stage: "Unpack firmware" },
  vuln_scanner: { label: "CVE scanner", stage: "Match components against the CVE database" },
  yara_scanner: { label: "YARA", stage: "Match YARA rules" },
  secret_scanner: { label: "Secrets", stage: "Search for exposed secrets" },
  binary_analyzer: { label: "Binaries", stage: "Inspect ELF binaries" },
  backdoor_detector: { label: "Backdoor checks", stage: "Check accounts, services and startup scripts" },
  ml_triage: { label: "ML triage", stage: "ML triage" },
  sbom_generator: { label: "SBOM", stage: "Build component list and SBOM" },
  scoring: { label: "Scoring", stage: "Correlate findings and score risk" },
};

export const moduleLabel = (key) => MODULES[key]?.label || key;

/** How strong the claim behind a finding is. */
export const BASIS_LABELS = {
  confirmed_vulnerability: "Known vulnerability",
  security_weakness: "Weakness",
  suspicious_indicator: "Suspicious indicator",
  requires_verification: "Possible issue",
  informational: "Information",
};
