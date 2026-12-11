"""Deterministic business decisions. Model confidence never grants authority."""
from dataclasses import dataclass
from enum import StrEnum


class Route(StrEnum):
    REVIEW = "REVIEW"
    ESCALATE = "ESCALATE"
    REJECT = "REJECT"
    REQUEST_INFO = "REQUEST_INFO"
    AUTO = "AUTO"


class Risk(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    SECURITY = "security"


class SourceState(StrEnum):
    VALID = "valid"
    MISSING = "missing"
    EXPIRED = "expired"
    REVOKED = "revoked"


@dataclass(frozen=True)
class Facts:
    risk: Risk
    source_state: SourceState
    required_fields_present: bool = True
    suspicious: bool = False
    internal_only: bool = False
    model_available: bool = True

    def __post_init__(self):
        if not isinstance(self.risk, Risk) or not isinstance(self.source_state, SourceState):
            raise ValueError("Risk and source state must be validated enums")
        for value in (self.required_fields_present, self.suspicious, self.internal_only, self.model_available):
            if type(value) is not bool:
                raise ValueError("Policy flags must be booleans")


@dataclass(frozen=True)
class Decision:
    route: Route
    reason: str
    generate_draft: bool
    needs_knowledge: bool


def decide(facts: Facts) -> Decision:
    """Precedence is explicit; AUTO never means send a customer message."""
    if facts.suspicious or facts.risk == Risk.SECURITY:
        return Decision(Route.REJECT, "security_flag", False, False)
    if not facts.required_fields_present:
        return Decision(Route.REQUEST_INFO, "required_fields_missing", False, False)
    missing = facts.source_state != SourceState.VALID
    if facts.risk == Risk.HIGH:
        return Decision(Route.ESCALATE, "high_business_risk", not missing and facts.model_available, missing)
    if missing:
        return Decision(Route.REVIEW, "knowledge_unavailable", False, True)
    if not facts.model_available:
        return Decision(Route.REVIEW, "model_unavailable", False, False)
    if facts.internal_only and facts.risk == Risk.LOW:
        return Decision(Route.AUTO, "internal_routing_only", False, False)
    return Decision(Route.REVIEW, "customer_draft_requires_review", True, False)
