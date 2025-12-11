"""
Policy Store - хранилище политик
"""

import json
import os
from typing import Dict, List, Optional, Any
from datetime import datetime
from pathlib import Path


class PolicyStore:
    """Хранилище политик безопасности и договорных обязательств"""

    def __init__(self, policies_dir: str = "data/policies"):
        self.policies_dir = Path(policies_dir)
        self.policies = {}
        self.load_all_policies()

    def load_all_policies(self):
        """Загрузка всех политик из файлов"""
        if not self.policies_dir.exists():
            print(f"⚠️ Директория политик не найдена: {self.policies_dir}")
            return

        for policy_file in self.policies_dir.glob("*.json"):
            try:
                with open(policy_file, 'r', encoding='utf-8') as f:
                    policy_data = json.load(f)

                policy_id = policy_data.get("policy_id")
                if policy_id:
                    self.policies[policy_id] = policy_data
                    print(f"✅ Загружена политика: {policy_data.get('name')}")
                else:
                    print(f"⚠️ Политика без ID в файле: {policy_file}")
            except Exception as e:
                print(f"❌ Ошибка загрузки политики {policy_file}: {e}")

    def get_policy(self, policy_id: str) -> Optional[Dict]:
        """Получение политики по ID"""
        return self.policies.get(policy_id)

    def get_policies_by_regulation(self, regulation: str) -> List[Dict]:
        """Получение политик по регулятору"""
        result = []
        for policy in self.policies.values():
            regulations = policy.get("applicable_regulations", [])
            if regulation in regulations:
                result.append(policy)
        return result

    def get_policies_for_participants(self, participant_ids: List[str]) -> List[Dict]:
        """Получение политик для участников"""
        # В реальной системе здесь была бы связь участник-политика
        # В прототипе возвращаем все политики
        return list(self.policies.values())

    def add_policy(self, policy_data: Dict) -> bool:
        """Добавление новой политики"""
        policy_id = policy_data.get("policy_id")
        if not policy_id:
            print("❌ Политика должна иметь policy_id")
            return False

        if policy_id in self.policies:
            print(f"⚠️ Политика с ID {policy_id} уже существует")
            return False

        # Сохранение в файл
        policy_file = self.policies_dir / f"{policy_id}.json"
        try:
            with open(policy_file, 'w', encoding='utf-8') as f:
                json.dump(policy_data, f, ensure_ascii=False, indent=2)

            self.policies[policy_id] = policy_data
            print(f"✅ Политика {policy_data.get('name')} сохранена")
            return True
        except Exception as e:
            print(f"❌ Ошибка сохранения политики: {e}")
            return False

    def update_policy(self, policy_id: str, updates: Dict) -> bool:
        """Обновление существующей политики"""
        if policy_id not in self.policies:
            print(f"❌ Политика с ID {policy_id} не найдена")
            return False

        # Обновление данных
        current_policy = self.policies[policy_id]
        current_policy.update(updates)
        current_policy["updated_at"] = datetime.now().isoformat()

        # Сохранение в файл
        policy_file = self.policies_dir / f"{policy_id}.json"
        try:
            with open(policy_file, 'w', encoding='utf-8') as f:
                json.dump(current_policy, f, ensure_ascii=False, indent=2)

            print(f"✅ Политика {policy_id} обновлена")
            return True
        except Exception as e:
            print(f"❌ Ошибка обновления политики: {e}")
            return False

    def delete_policy(self, policy_id: str) -> bool:
        """Удаление политики"""
        if policy_id not in self.policies:
            print(f"❌ Политика с ID {policy_id} не найдена")
            return False

        # Удаление файла
        policy_file = self.policies_dir / f"{policy_id}.json"
        try:
            if policy_file.exists():
                policy_file.unlink()

            del self.policies[policy_id]
            print(f"✅ Политика {policy_id} удалена")
            return True
        except Exception as e:
            print(f"❌ Ошибка удаления политики: {e}")
            return False

    def search_policies(self, query: str) -> List[Dict]:
        """Поиск политик по запросу"""
        results = []
        query_lower = query.lower()

        for policy in self.policies.values():
            # Поиск по названию и описанию
            name = policy.get("name", "").lower()
            description = policy.get("description", "").lower()

            if query_lower in name or query_lower in description:
                results.append(policy)
            else:
                # Поиск по требованиям
                requirements = policy.get("requirements", {})
                for req_key, req_value in requirements.items():
                    if isinstance(req_value, dict):
                        req_desc = req_value.get("description", "").lower()
                        if query_lower in req_desc:
                            results.append(policy)
                            break

        return results

    def check_compliance(self, scenario_data: Dict, policies: List[str] = None) -> Dict:
        """Проверка соответствия сценария политикам"""
        if policies is None:
            policies = list(self.policies.keys())

        compliance_results = {}

        for policy_id in policies:
            policy = self.get_policy(policy_id)
            if not policy:
                continue

            checks = self._run_compliance_checks(policy, scenario_data)
            compliance_results[policy_id] = {
                "policy_name": policy.get("name"),
                "checks": checks,
                "compliance_score": self._calculate_compliance_score(checks),
                "violations": [c for c in checks if not c.get("passed", False)]
            }

        return compliance_results

    def _run_compliance_checks(self, policy: Dict, scenario_data: Dict) -> List[Dict]:
        """Выполнение проверок соответствия"""
        checks = []

        # Проверка шифрования
        if "encryption_requirements" in policy:
            encryption_req = policy["encryption_requirements"]
            for participant in scenario_data.get("participants", []):
                check = {
                    "check_id": f"encryption_{participant.get('id')}",
                    "description": f"Проверка шифрования для {participant.get('name')}",
                    "passed": participant.get("encryption") != "none",
                    "details": {
                        "required": encryption_req.get("data_in_transit", {}).get("required", True),
                        "actual": participant.get("encryption")
                    }
                }
                checks.append(check)

        # Проверка MFA
        if "requirements" in policy:
            requirements = policy["requirements"]
            for req_key, req_value in requirements.items():
                if "mfa" in req_key.lower() or "authentication" in req_key.lower():
                    for participant in scenario_data.get("participants", []):
                        check = {
                            "check_id": f"mfa_{participant.get('id')}",
                            "description": f"Проверка MFA для {participant.get('name')}",
                            "passed": participant.get("mfa") == "enabled",
                            "details": {
                                "required": req_value.get("required", True),
                                "actual": participant.get("mfa")
                            }
                        }
                        checks.append(check)

        return checks

    def _calculate_compliance_score(self, checks: List[Dict]) -> float:
        """Расчет оценки соответствия"""
        if not checks:
            return 1.0

        passed_checks = [c for c in checks if c.get("passed", False)]
        return len(passed_checks) / len(checks)

    def get_statistics(self) -> Dict:
        """Получение статистики по политикам"""
        total_policies = len(self.policies)

        # Анализ по регуляторам
        regulators = {}
        for policy in self.policies.values():
            for reg in policy.get("applicable_regulations", []):
                regulators[reg] = regulators.get(reg, 0) + 1

        # Анализ по версиям
        versions = {}
        for policy in self.policies.values():
            version = policy.get("version", "unknown")
            versions[version] = versions.get(version, 0) + 1

        return {
            "total_policies": total_policies,
            "by_regulator": regulators,
            "by_version": versions,
            "last_updated": datetime.now().isoformat()
        }