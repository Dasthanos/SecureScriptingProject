"""Ortak veri yapilari. Uc kisi de bunlara gore kod yazar; haber vermeden degistirmeyin."""
from dataclasses import dataclass, field, asdict
from typing import List, Optional

SEVERITIES = ("low", "medium", "high", "critical")


@dataclass
class Candidate:
    """Splitter'in urettigi, LLM'e gidecek tek bir fonksiyon (ya da kod parcasi)."""
    file: str
    name: str
    lang: str
    start: int            # 1 tabanli baslangic satiri
    end: int
    code: str
    score: float = 0.0    # riskli-patern puani (sadece siralama icin)
    tags: List[str] = field(default_factory=list)   # eslesen patern adlari (RAG sorgusunda da kullanilir)

    def to_dict(self, with_code=False):
        d = asdict(self)
        if not with_code:
            d.pop("code")
        return d


@dataclass
class Finding:
    """Auditor'un buldugu ve dogruladigi acik."""
    file: str
    function: str
    line: int
    cwe: str
    severity: str
    title: str
    evidence: str          # koddan birebir alinan satir
    attacker_path: str     # saldirgan verisi bu satira nasil ulasiyor
    explanation: str
    confidence: float = 0.5
    verified: Optional[bool] = None   # verifier (Kisi 3) doldurur
    model: str = ""

    def to_dict(self):
        return asdict(self)
