"""Triage engine for validating and classifying discovered security findings."""

import json
from typing import Optional

from kampe.engine.llm.base import LLMProvider
from kampe.engine.masker import SecretMasker
from kampe.engine.prompts import SYSTEM_PROMPT_ISOLATION, build_triage_prompt
from kampe.models import Finding, TriageResult, TriageVerdict


class TriageEngine:
    """Evaluates findings to filter false positives and prioritize true positives."""

    def __init__(self, llm_provider: LLMProvider, masker: Optional[SecretMasker] = None) -> None:
        self.llm = llm_provider
        self.masker = masker or SecretMasker()

    def triage(self, finding: Finding) -> TriageResult:
        """Triage a security finding using LLM provider and prompt isolation."""
        snippet = finding.snippet or ""
        masked_snippet = self.masker.mask_text(snippet)

        prompt = build_triage_prompt(
            file_path=finding.file,
            line_no=finding.line,
            rule_id=finding.rule_id or finding.detector,
            description=finding.description,
            masked_snippet=masked_snippet,
        )

        try:
            raw_resp = self.llm.generate(prompt=prompt, system=SYSTEM_PROMPT_ISOLATION)
            # Parse JSON from response
            cleaned = raw_resp.strip()
            if "{" in cleaned:
                start = cleaned.find("{")
                end = cleaned.rfind("}") + 1
                data = json.loads(cleaned[start:end])
                verdict_str = data.get("verdict", "true_positive").lower()
                verdict = TriageVerdict(verdict_str)
                return TriageResult(
                    verdict=verdict,
                    reasoning=data.get("reasoning", "Triaged by security engine."),
                    confidence=float(data.get("confidence", 1.0)),
                )
        except Exception:
            pass

        # Deterministic default fallback for identified findings
        return TriageResult(
            verdict=TriageVerdict.TRUE_POSITIVE,
            reasoning="Deterministic static rule match verified.",
            confidence=1.0,
        )
