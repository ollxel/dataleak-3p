"""
Core Engine - оркестратор сценариев
"""

import json
import asyncio
from typing import Dict, List, Optional
from datetime import datetime

from .models import Scenario, RiskResult
from policy.store import PolicyStore
from risk.analyzer import RiskAnalyzer
from mock.services import MockService
from reporting.generator import ReportGenerator


class CoreEngine:
    def __init__(self):
        self.policy_store = PolicyStore()
        self.risk_analyzer = RiskAnalyzer()
        self.mock_service = MockService()
        self.report_generator = ReportGenerator()
        self.active_sessions = {}

    async def run_scenario(self, scenario: Scenario) -> RiskResult:
        """Запуск сценария утечки"""
        print(f"🚀 Запуск сценария: {scenario.name}")

        # 1. Загрузка политик для участников
        policies = self.policy_store.get_policies_for_participants(
            [p.id for p in scenario.participants]
        )

        # 2. Имитация взаимодействия через mock сервисы
        events = await self.mock_service.simulate_interaction(scenario)

        # 3. Расчет риска
        risk_result = self.risk_analyzer.calculate_risk(
            scenario=scenario,
            events=events,
            policies=policies
        )

        # 4. Генерация отчета
        report = self.report_generator.generate_report(
            scenario=scenario,
            risk_result=risk_result,
            events=events
        )

        # 5. Сохранение результатов
        self._save_results(scenario.id, risk_result, report)

        return risk_result

    async def run_what_if(self, scenario: Scenario, parameter_changes: Dict) -> RiskResult:
        """Запуск What-If анализа"""
        print(f"🔍 What-If анализ для сценария: {scenario.name}")

        # Создание модифицированного сценария
        modified_scenario = self._apply_parameter_changes(scenario, parameter_changes)

        # Быстрый расчет (с кешированием)
        risk_result = await self.risk_analyzer.quick_calculate(
            modified_scenario,
            use_cache=True
        )

        return risk_result

    def _apply_parameter_changes(self, scenario: Scenario, changes: Dict) -> Scenario:
        """Применение изменений параметров"""
        # Создаем копию сценария с изменениями
        scenario_dict = scenario.dict()

        for key, value in changes.items():
            if key in scenario_dict:
                scenario_dict[key] = value
            elif key.startswith("participant_"):
                # Изменение параметров участника
                _, participant_id, param = key.split("_", 2)
                for i, p in enumerate(scenario.participants):
                    if p.id == participant_id:
                        setattr(scenario.participants[i], param, value)

        return Scenario(**scenario_dict)

    def _save_results(self, scenario_id: str, risk_result: RiskResult, report: Dict):
        """Сохранение результатов"""
        filename = f"results/scenario_{scenario_id}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"

        result_data = {
            "scenario_id": scenario_id,
            "risk_result": risk_result.to_dict(),
            "report": report
        }

        with open(filename, 'w', encoding='utf-8') as f:
            json.dump(result_data, f, ensure_ascii=False, indent=2)

        print(f"📄 Результаты сохранены в {filename}")

    def get_available_scenarios(self) -> List[Scenario]:
        """Получение доступных сценариев"""
        from core.scenarios import SCENARIO_TEMPLATES
        return SCENARIO_TEMPLATES