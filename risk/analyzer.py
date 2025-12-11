"""
Risk Analyzer - анализ рисков с расширенной формулой
"""

import numpy as np
from typing import Dict, List
import hashlib
import json
from datetime import datetime

from core.models import Scenario, RiskResult
from .calculator import RiskCalculator
from .cvss_loader import CVSSLoader


class RiskAnalyzer:
    def __init__(self):
        self.calculator = RiskCalculator()
        self.cvss_loader = CVSSLoader()
        self.cache = {}

    def calculate_risk(self, scenario: Scenario, events: List[Dict], policies: List[Dict]) -> RiskResult:
        """Расчет риска по полной формуле"""

        # 1. Расчет показателя уязвимости (V)
        vulnerability_score = self._calculate_vulnerability_score(scenario)

        # 2. Расчет стоимости утечки (C)
        cost_factor = self._calculate_cost_factor(scenario)

        # 3. Расчет вероятности (P) с учетом человеческого фактора
        probability = self._calculate_probability(scenario, events)

        # 4. Регуляторный вес (w)
        regulatory_weight = self._calculate_regulatory_weight(scenario)

        # 5. Расчет R-score с взаимодействиями
        r_score = self.calculator.calculate_r_score(
            vulnerability_score=vulnerability_score,
            cost_factor=cost_factor,
            probability=probability,
            regulatory_weight=regulatory_weight,
            human_factor=scenario.human_factor_score
        )

        # 6. Финансовый ущерб (с калибровочным коэффициентом k=0.12)
        financial_impact = r_score * 0.12

        return RiskResult(
            scenario_id=scenario.id,
            r_score=r_score,
            financial_impact=financial_impact,
            probability=probability,
            vulnerability_score=vulnerability_score,
            cost_factor=cost_factor,
            regulatory_weight=regulatory_weight,
            human_factor=scenario.human_factor_score
        )

    async def quick_calculate(self, scenario: Scenario, use_cache: bool = True) -> RiskResult:
        """Быстрый расчет для What-If (с кешированием)"""

        # Генерация ключа кеша
        cache_key = self._generate_cache_key(scenario)

        if use_cache and cache_key in self.cache:
            print("🔄 Использование кешированного результата")
            return self.cache[cache_key]

        # Упрощенный расчет
        vulnerability_score = self._calculate_vulnerability_score(scenario)
        cost_factor = self._calculate_cost_factor(scenario)
        probability = 0.3  # Базовая вероятность
        regulatory_weight = self._calculate_regulatory_weight(scenario)

        r_score = self.calculator.calculate_r_score(
            vulnerability_score=vulnerability_score,
            cost_factor=cost_factor,
            probability=probability,
            regulatory_weight=regulatory_weight,
            human_factor=scenario.human_factor_score
        )

        financial_impact = r_score * 0.12

        result = RiskResult(
            scenario_id=scenario.id,
            r_score=r_score,
            financial_impact=financial_impact,
            probability=probability,
            vulnerability_score=vulnerability_score,
            cost_factor=cost_factor,
            regulatory_weight=regulatory_weight,
            human_factor=scenario.human_factor_score
        )

        # Кеширование
        if use_cache:
            self.cache[cache_key] = result
            # Ограничение размера кеша
            if len(self.cache) > 100:
                self.cache.pop(next(iter(self.cache)))

        return result

    def _calculate_vulnerability_score(self, scenario: Scenario) -> float:
        """Расчет показателя уязвимости V"""
        v_total = 0.0
        weights = {
            'cvss': 0.5,
            'patch_age': 0.2,
            'mfa': 0.2,
            'key_access': 0.1
        }

        for participant in scenario.participants:
            # CVSS из уязвимостей
            cvss_score = 0.0
            if scenario.vulnerabilities:
                cvss_score = sum(v.cvss_score for v in scenario.vulnerabilities) / len(scenario.vulnerabilities) / 10.0

            # Возраст патчей
            patch_age = min(1.0, participant.patch_age_days / 730)  # 24 месяца

            # MFA
            mfa_factor = 0.0 if participant.mfa == "enabled" else 1.0

            # Доступ к ключам
            key_factor = 1.0 if participant.has_key_access else 0.0

            v_participant = (
                    weights['cvss'] * cvss_score +
                    weights['patch_age'] * patch_age +
                    weights['mfa'] * mfa_factor +
                    weights['key_access'] * key_factor
            )

            v_total += v_participant

        return min(1.0, v_total / len(scenario.participants))

    def _calculate_cost_factor(self, scenario: Scenario) -> float:
        """Расчет стоимости утечки C"""
        cost_per_record = {
            "pii": 150,
            "phi": 250,
            "financial": 900,
            "ip": 1200,
            "credentials": 300
        }

        total_cost = 0
        for participant in scenario.participants:
            for data_type in participant.data_types:
                total_cost += cost_per_record.get(data_type.value, 100)

        return total_cost * scenario.data_volume / 1000000  # Нормализация

    def _calculate_probability(self, scenario: Scenario, events: List[Dict]) -> float:
        """Расчет вероятности P"""
        base_probability = 0.3

        # Влияние шифрования
        encryption_factors = {
            "none": 1.0,
            "at_rest": 0.7,
            "in_transit": 0.8,
            "both": 0.5
        }

        encryption_factor = 1.0
        for participant in scenario.participants:
            encryption_factor *= encryption_factors.get(participant.encryption.value, 1.0)

        # Влияние TLS
        tls_factors = {
            "1.0": 1.0,
            "1.1": 0.9,
            "1.2": 0.7,
            "1.3": 0.5
        }

        tls_factor = 1.0
        for participant in scenario.participants:
            tls_factor *= tls_factors.get(participant.tls_version, 1.0)

        # Человеческий фактор
        human_factor = scenario.human_factor_score

        return min(0.95, base_probability * encryption_factor * tls_factor * (1 + human_factor))

    def _calculate_regulatory_weight(self, scenario: Scenario) -> float:
        """Расчет регуляторного веса w"""
        weights = {
            "pii": 1.2,  # GDPR
            "phi": 1.5,  # HIPAA
            "financial": 1.3,  # PCI-DSS
            "ip": 1.1,
            "credentials": 1.2
        }

        max_weight = 1.0
        for participant in scenario.participants:
            for data_type in participant.data_types:
                weight = weights.get(data_type.value, 1.0)
                if weight > max_weight:
                    max_weight = weight

        return max_weight

    def _generate_cache_key(self, scenario: Scenario) -> str:
        """Генерация ключа для кеширования"""
        scenario_dict = scenario.dict(exclude={'name', 'description'})
        scenario_json = json.dumps(scenario_dict, sort_keys=True)
        return hashlib.md5(scenario_json.encode()).hexdigest()