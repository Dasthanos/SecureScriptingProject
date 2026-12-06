"""Shared data structures used by every module. Change them only together with all callers.

Candidate  one unit of code sent to the analysis (a function, a top-level script block, or a
           window of a long function)
Finding    one reported vulnerability
"""
from dataclasses import dataclass, field, asdict
from typing import List

SEVERITIES = ("low", "medium", "high", "critical")


@dataclass
class Candidate:
    """A unit of code produced by the splitter."""
    file: str
    name: str             # function name, or "<top-level>" for code outside functions
    lang: str
    start: int            # first line, 1-based
    end: int
    code: str
    score: float = 0.0    # risk score from dangerous-pattern matches (only used for ordering)
    tags: List[str] = field(default_factory=list)   # matched pattern names (also used in the RAG query)
    part: str = ""        # "" or e.g. "2/3" when a long function is split into windows
    context: str = ""     # callers in the same file / function header (information for the model)

    @property
    def label(self):
        return f"{self.name} [part {self.part}]" if self.part else self.name

    def to_dict(self, with_code=False):
        d = asdict(self)
        if not with_code:
            d.pop("code")
            d.pop("context")
        return d


@dataclass
class Finding:
    """A vulnerability reported by the model and/or the deterministic rules."""
    file: str
    function: str
    line: int
    cwe: str
    severity: str
    title: str
    evidence: str          # the vulnerable line, copied exactly from the code
    attacker_path: str     # how attacker data or actions reach that line
    explanation: str
    confidence: float = 0.5
    model: str = ""
    fix: str = ""          # suggested secure fix (code or a precise change)
    detector: str = "llm"  # llm | static | llm+static
    disputed: str = ""     # set by the critic step: why it thinks this may be a false positive

    def to_dict(self):
        return asdict(self)
