"""
Модели данных для DataLeak-3P
"""

from pydantic import BaseModel, Field
from typing import List, Dict, Optional, Any
from enum import Enum
from datetime import datetime


class DataType(str, Enum):
    PII = "pii"  # Персональные данные
    PHI = "phi"  # Медицинские данные
    FINANCIAL = "financial"  # Финансовые данные
    IP = "ip"  # Интеллектуальная собственность
    CREDENTIALS = "credentials"  # Учетные данные


class EncryptionLevel(str, Enum):
    NONE = "none"
    AT_REST = "at_rest"
    IN_TRANSIT = "in_transit"
    BOTH = "both"


class MFAStatus(str, Enum):
    ENABLED = "enabled"
    DISABLED = "disabled"


class Participant(BaseModel):
    id: str
    name: str
    role: str  # "client", "third_party", "supplier"
    data_types: List[DataType]
    encryption: EncryptionLevel = EncryptionLevel.NONE
    mfa: MFAStatus = MFAStatus.DISABLED
    tls_version: str = "1.2"
    patch_age_days: int = 90
    has_key_access: bool = False


class Vulnerability(BaseModel):
    cve_id: str
    cvss_score: float = Field(ge=0.0, le=10.0)
    description: str
    exploitation_complexity: float = Field(ge=0.0, le=1.0, default=0.5)


class Scenario(BaseModel):
    id: str
    name: str
    description: str
    participants: List[Participant]
    data_volume: int = 1000  # Количество записей
    vulnerabilities: List[Vulnerability] = []
    human_factor_score: float = Field(ge=0.0, le=1.0, default=0.3)


class RiskResult(BaseModel):
    scenario_id: str
    r_score: float
    financial_impact: float  # В USD
    probability: float
    vulnerability_score: float
    cost_factor: float
    regulatory_weight: float
    human_factor: float
    timestamp: datetime = Field(default_factory=datetime.now)

    def to_dict(self):
        return {
            "scenario_id": self.scenario_id,
            "r_score": round(self.r_score, 2),
            "financial_impact": round(self.financial_impact, 2),
            "probability": round(self.probability, 3),
            "vulnerability_score": round(self.vulnerability_score, 3),
            "cost_factor": round(self.cost_factor, 2),
            "regulatory_weight": round(self.regulatory_weight, 2),
            "human_factor": round(self.human_factor, 3),
            "timestamp": self.timestamp.isoformat()
        }