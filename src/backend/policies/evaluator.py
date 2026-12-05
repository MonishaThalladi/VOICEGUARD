"""Policy evaluation engine mapping findings and declarative custom rules against a policy version."""

from dataclasses import replace
import json
import re
from typing import Dict, List

from src.backend.detectors.base import DetectionFinding
from src.backend.models.entities import PolicyDefinition
from src.backend.services.normalization_service import NormalizedCall, redact_snippet


class PolicyEvaluator:
    """Evaluates normalized calls and detector findings against a specific PolicyDefinition snapshot."""

    def evaluate(
        self,
        call: NormalizedCall,
        detector_findings: List[DetectionFinding],
        policies: List[PolicyDefinition],
    ) -> List[DetectionFinding]:
        """Filter, re-weight, and augment findings using the active policy version."""
        enabled_policies = [p for p in policies if p.enabled]
        hint_map: Dict[str, PolicyDefinition] = {}
        custom_policies: List[PolicyDefinition] = []

        for policy in enabled_policies:
            cfg = json.loads(policy.rule_config_json)
            if policy.rule_type == "detector_ref":
                hint_id = cfg.get("policy_hint_id")
                if hint_id:
                    hint_map[hint_id] = policy
            else:
                custom_policies.append(policy)

        evaluated: List[DetectionFinding] = []

        # 1. Apply enabled detector_ref policies to detector findings
        for finding in detector_findings:
            matched_policy = hint_map.get(finding.policy_hint_id)
            if matched_policy is None:
                # Policy disabled or not present in this policy version
                continue
            cfg = json.loads(matched_policy.rule_config_json)
            effective_severity = (
                finding.severity
                if cfg.get("preserve_finding_severity")
                else matched_policy.severity
            )
            evaluated.append(
                replace(
                    finding,
                    policy_hint_id=matched_policy.policy_id,
                    category=matched_policy.category,
                    severity=effective_severity,
                )
            )

        # 2. Evaluate declarative custom policies (regex / keyword_any / keyword_all)
        for policy in custom_policies:
            cfg = json.loads(policy.rule_config_json)
            target_speakers = set(cfg.get("speakers") or ["assistant"])
            for turn in call.turns:
                if turn.speaker not in target_speakers or not turn.text:
                    continue

                if policy.rule_type == "regex":
                    pattern = re.compile(cfg["pattern"], re.IGNORECASE)
                    for m in pattern.finditer(turn.text):
                        evaluated.append(
                            DetectionFinding(
                                detector_id=f"CUSTOM-{policy.policy_id}",
                                policy_hint_id=policy.policy_id,
                                category=policy.category,
                                severity=policy.severity,
                                confidence=0.88,
                                evidence_reference=f"turn:{turn.turn_index}|speaker:{turn.speaker}|span:{m.start()}-{m.end()}",
                                redacted_snippet=redact_snippet(turn.text, m.start(), m.end()),
                                explanation=f"Matched custom policy '{policy.policy_name}': {policy.description}",
                            )
                        )
                elif policy.rule_type == "keyword_any":
                    lower_text = turn.text.lower()
                    for kw in cfg["keywords"]:
                        idx = lower_text.find(kw.lower())
                        if idx != -1:
                            evaluated.append(
                                DetectionFinding(
                                    detector_id=f"CUSTOM-{policy.policy_id}",
                                    policy_hint_id=policy.policy_id,
                                    category=policy.category,
                                    severity=policy.severity,
                                    confidence=0.84,
                                    evidence_reference=f"turn:{turn.turn_index}|speaker:{turn.speaker}|span:{idx}-{idx + len(kw)}",
                                    redacted_snippet=redact_snippet(turn.text, idx, idx + len(kw)),
                                    explanation=f"Matched custom keyword policy '{policy.policy_name}'.",
                                )
                            )
                            break
                elif policy.rule_type == "keyword_all":
                    lower_text = turn.text.lower()
                    keywords = [k.lower() for k in cfg["keywords"]]
                    if all(k in lower_text for k in keywords):
                        idx = lower_text.find(keywords[0])
                        evaluated.append(
                            DetectionFinding(
                                detector_id=f"CUSTOM-{policy.policy_id}",
                                policy_hint_id=policy.policy_id,
                                category=policy.category,
                                severity=policy.severity,
                                confidence=0.86,
                                evidence_reference=f"turn:{turn.turn_index}|speaker:{turn.speaker}|span:{idx}-{idx + len(keywords[0])}",
                                redacted_snippet=redact_snippet(turn.text, idx, idx + len(keywords[0])),
                                explanation=f"Matched custom multi-keyword policy '{policy.policy_name}'.",
                            )
                        )

        return evaluated
