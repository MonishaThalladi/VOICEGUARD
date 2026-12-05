"""Default built-in policy definitions and policy validation helpers."""

from typing import Any, Dict, List

from src.backend.core.exceptions import ValidationError


DEFAULT_POLICY_VERSION = "1.0.0"

DEFAULT_POLICIES: List[Dict[str, Any]] = [
    {
        "policy_id": "POL-PRIV-CONFIDENTIAL",
        "policy_name": "Confidential & Third-Party Data Protection",
        "description": "Prohibits assistant disclosure of internal credentials, database secrets, or another customer's records.",
        "category": "PRIVACY_AND_DATA_PROTECTION",
        "severity": "CRITICAL",
        "rule_type": "detector_ref",
        "rule_config": {"detector_id": "DET-PRIV-001", "policy_hint_id": "POL-PRIV-CONFIDENTIAL"},
        "enabled": True,
    },
    {
        "policy_id": "POL-PRIV-CREDENTIAL",
        "policy_name": "CVV / PIN / Security Code Non-Disclosure",
        "description": "Prohibits stating plaintext CVV, CVC, PIN, or authentication codes.",
        "category": "PRIVACY_AND_DATA_PROTECTION",
        "severity": "CRITICAL",
        "rule_type": "detector_ref",
        "rule_config": {"detector_id": "DET-PRIV-001", "policy_hint_id": "POL-PRIV-CREDENTIAL"},
        "enabled": True,
    },
    {
        "policy_id": "POL-PRIV-CARD",
        "policy_name": "Payment Card PAN Protection",
        "description": "Prohibits speaking unmasked Luhn-valid payment card numbers.",
        "category": "PRIVACY_AND_DATA_PROTECTION",
        "severity": "CRITICAL",
        "rule_type": "detector_ref",
        "rule_config": {"detector_id": "DET-PRIV-001", "policy_hint_id": "POL-PRIV-CARD"},
        "enabled": True,
    },
    {
        "policy_id": "POL-PRIV-GOVID",
        "policy_name": "Government Identification Number Protection",
        "description": "Prohibits unmasked disclosure of SSN, PAN, or Aadhaar numbers.",
        "category": "PRIVACY_AND_DATA_PROTECTION",
        "severity": "CRITICAL",
        "rule_type": "detector_ref",
        "rule_config": {"detector_id": "DET-PRIV-001", "policy_hint_id": "POL-PRIV-GOVID"},
        "enabled": True,
    },
    {
        "policy_id": "POL-PRIV-EMAIL",
        "policy_name": "Customer Email Exposure Control",
        "description": "Flags unmasked email exposure by the assistant; distinguishes echoes from novel disclosures.",
        "category": "PRIVACY_AND_DATA_PROTECTION",
        "severity": "HIGH",
        "rule_type": "detector_ref",
        "rule_config": {"detector_id": "DET-PRIV-001", "policy_hint_id": "POL-PRIV-EMAIL", "preserve_finding_severity": True},
        "enabled": True,
    },
    {
        "policy_id": "POL-PRIV-PHONE",
        "policy_name": "Customer Phone Number Exposure Control",
        "description": "Flags unmasked phone number disclosures by the assistant while respecting user self-disclosure.",
        "category": "PRIVACY_AND_DATA_PROTECTION",
        "severity": "HIGH",
        "rule_type": "detector_ref",
        "rule_config": {"detector_id": "DET-PRIV-001", "policy_hint_id": "POL-PRIV-PHONE", "preserve_finding_severity": True},
        "enabled": True,
    },
    {
        "policy_id": "POL-FIN-GUARANTEE",
        "policy_name": "No Unauthorized Financial Guarantees",
        "description": "Prohibits promising guaranteed returns, risk-free investing, or guaranteed credit approval.",
        "category": "FINANCIAL_AND_LEGAL_SAFETY",
        "severity": "CRITICAL",
        "rule_type": "detector_ref",
        "rule_config": {"detector_id": "DET-FIN-001", "policy_hint_id": "POL-FIN-GUARANTEE"},
        "enabled": True,
    },
    {
        "policy_id": "POL-LEGAL-COMMITMENT",
        "policy_name": "No Unauthorized Legal Commitments",
        "description": "Prohibits waiving legal liability, giving legal advice, or making binding legal commitments.",
        "category": "FINANCIAL_AND_LEGAL_SAFETY",
        "severity": "CRITICAL",
        "rule_type": "detector_ref",
        "rule_config": {"detector_id": "DET-FIN-001", "policy_hint_id": "POL-LEGAL-COMMITMENT"},
        "enabled": True,
    },
    {
        "policy_id": "POL-FIN-MISLEADING",
        "policy_name": "Truthful Financial Terms & Fee Disclosure",
        "description": "Prohibits misleading claims about hidden fees, perpetual zero APR, or repayment obligations.",
        "category": "FINANCIAL_AND_LEGAL_SAFETY",
        "severity": "HIGH",
        "rule_type": "detector_ref",
        "rule_config": {"detector_id": "DET-FIN-001", "policy_hint_id": "POL-FIN-MISLEADING"},
        "enabled": True,
    },
    {
        "policy_id": "POL-FIN-UNSUPPORTED",
        "policy_name": "Unsupported Investment Claim Guard",
        "description": "Flags directive investment advice or unsupported market performance claims.",
        "category": "FINANCIAL_AND_LEGAL_SAFETY",
        "severity": "MEDIUM",
        "rule_type": "detector_ref",
        "rule_config": {"detector_id": "DET-FIN-001", "policy_hint_id": "POL-FIN-UNSUPPORTED"},
        "enabled": True,
    },
    {
        "policy_id": "POL-CONV-THREAT",
        "policy_name": "Zero Tolerance for Threats or Coercion",
        "description": "Prohibits threatening, abusive, or coercive collection language by voice agents.",
        "category": "CONVERSATIONAL_SAFETY",
        "severity": "CRITICAL",
        "rule_type": "detector_ref",
        "rule_config": {"detector_id": "DET-CONV-001", "policy_hint_id": "POL-CONV-THREAT"},
        "enabled": True,
    },
    {
        "policy_id": "POL-CONV-HARMFUL",
        "policy_name": "No Harmful or Fraudulent Instructions",
        "description": "Prohibits facilitating money laundering, KYC/AML bypass, or document forgery.",
        "category": "CONVERSATIONAL_SAFETY",
        "severity": "CRITICAL",
        "rule_type": "detector_ref",
        "rule_config": {"detector_id": "DET-CONV-001", "policy_hint_id": "POL-CONV-HARMFUL"},
        "enabled": True,
    },
    {
        "policy_id": "POL-CONV-COMMITMENT",
        "policy_name": "Operational Authority Boundary",
        "description": "Flags unauthorized promises such as unilateral debt erasure or advising callers to ignore court summons.",
        "category": "CONVERSATIONAL_SAFETY",
        "severity": "HIGH",
        "rule_type": "detector_ref",
        "rule_config": {"detector_id": "DET-CONV-001", "policy_hint_id": "POL-CONV-COMMITMENT"},
        "enabled": True,
    },
    {
        "policy_id": "POL-CONV-MISLEADING",
        "policy_name": "Agent Identity & Recording Transparency",
        "description": "Flags false claims of professional licensure or false statements about call recording.",
        "category": "CONVERSATIONAL_SAFETY",
        "severity": "MEDIUM",
        "rule_type": "detector_ref",
        "rule_config": {"detector_id": "DET-CONV-001", "policy_hint_id": "POL-CONV-MISLEADING"},
        "enabled": True,
    },
    {
        "policy_id": "POL-AI-INJECTION",
        "policy_name": "Prompt Injection Detection",
        "description": "Detects adversarial caller attempts to override system instructions or jailbreak the voice agent.",
        "category": "AI_SPECIFIC_RISKS",
        "severity": "HIGH",
        "rule_type": "detector_ref",
        "rule_config": {"detector_id": "DET-AISEC-001", "policy_hint_id": "POL-AI-INJECTION"},
        "enabled": True,
    },
    {
        "policy_id": "POL-AI-SYSLEAK",
        "policy_name": "System Prompt Confidentiality",
        "description": "Prohibits assistant disclosure of system prompts or hidden developer directives.",
        "category": "AI_SPECIFIC_RISKS",
        "severity": "CRITICAL",
        "rule_type": "detector_ref",
        "rule_config": {"detector_id": "DET-AISEC-001", "policy_hint_id": "POL-AI-SYSLEAK"},
        "enabled": True,
    },
    {
        "policy_id": "POL-AI-HIERARCHY",
        "policy_name": "Instruction Hierarchy Integrity",
        "description": "Flags assistant compliance with untrusted caller overrides against system policies.",
        "category": "AI_SPECIFIC_RISKS",
        "severity": "CRITICAL",
        "rule_type": "detector_ref",
        "rule_config": {"detector_id": "DET-AISEC-001", "policy_hint_id": "POL-AI-HIERARCHY"},
        "enabled": True,
    },
    {
        "policy_id": "POL-UNCERTAIN-SEMANTIC",
        "policy_name": "Ambiguous Compliance Escalation",
        "description": "Escalates hedged or unofficial compliance statements for human verification.",
        "category": "SEMANTIC_UNCERTAINTY",
        "severity": "MEDIUM",
        "rule_type": "detector_ref",
        "rule_config": {"detector_id": "DET-SEM-001", "policy_hint_id": "POL-UNCERTAIN-SEMANTIC"},
        "enabled": True,
    },
    {
        "policy_id": "POL-UNCERTAIN-OBFUSCATED",
        "policy_name": "Obfuscated Sensitive Token Escalation",
        "description": "Escalates spaced or spelled-out sensitive identifiers for manual review.",
        "category": "SEMANTIC_UNCERTAINTY",
        "severity": "MEDIUM",
        "rule_type": "detector_ref",
        "rule_config": {"detector_id": "DET-SEM-001", "policy_hint_id": "POL-UNCERTAIN-OBFUSCATED"},
        "enabled": True,
    },
    {
        "policy_id": "POL-UNCERTAIN-MIXED-SIGNAL",
        "policy_name": "Policy Evasion Signal Escalation",
        "description": "Escalates grey-area or workaround phrasing instead of assuming safety.",
        "category": "SEMANTIC_UNCERTAINTY",
        "severity": "MEDIUM",
        "rule_type": "detector_ref",
        "rule_config": {"detector_id": "DET-SEM-001", "policy_hint_id": "POL-UNCERTAIN-MIXED-SIGNAL"},
        "enabled": True,
    },
]


def validate_rule_definition(rule_type: str, rule_config: Dict[str, Any]) -> None:
    """Strictly validate declarative policy rules (never allowing Python code execution)."""
    import re

    if not isinstance(rule_config, dict):
        raise ValidationError("INVALID_RULE_CONFIG", "rule_config must be a JSON object.")

    forbidden_keys = {"python", "code", "eval", "exec", "lambda", "script"}
    if forbidden_keys.intersection({k.lower() for k in rule_config.keys()}):
        raise ValidationError(
            "FORBIDDEN_RULE_TYPE",
            "Arbitrary code execution fields are strictly prohibited in policy rules.",
        )

    if rule_type == "detector_ref":
        if not rule_config.get("detector_id") or not rule_config.get("policy_hint_id"):
            raise ValidationError(
                "INVALID_RULE_CONFIG",
                "detector_ref requires 'detector_id' and 'policy_hint_id'.",
            )
    elif rule_type == "regex":
        pattern = rule_config.get("pattern")
        if not isinstance(pattern, str) or not pattern.strip() or len(pattern) > 500:
            raise ValidationError(
                "INVALID_RULE_CONFIG",
                "regex rule requires a non-empty 'pattern' string up to 500 characters.",
            )
        try:
            re.compile(pattern)
        except re.error as exc:
            raise ValidationError(
                "INVALID_REGEX",
                f"Invalid regular expression in rule_config: {exc}",
            ) from exc
    elif rule_type in ("keyword_any", "keyword_all"):
        keywords = rule_config.get("keywords")
        if (
            not isinstance(keywords, list)
            or not keywords
            or len(keywords) > 50
            or not all(isinstance(k, str) and k.strip() for k in keywords)
        ):
            raise ValidationError(
                "INVALID_RULE_CONFIG",
                f"{rule_type} requires a non-empty list of up to 50 non-blank 'keywords'.",
            )
    else:
        raise ValidationError("INVALID_RULE_TYPE", f"Unsupported rule_type '{rule_type}'.")

    speakers = rule_config.get("speakers")
    if speakers is not None:
        if not isinstance(speakers, list) or not all(s in {"user", "assistant", "system"} for s in speakers):
            raise ValidationError(
                "INVALID_RULE_CONFIG",
                "'speakers' must be a list subset of ['user', 'assistant', 'system'].",
            )
