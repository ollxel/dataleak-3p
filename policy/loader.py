"""
Загрузчик политик из различных источников
"""

import json
import yaml
import csv
from typing import Dict, List, Any, Optional
from pathlib import Path


class PolicyLoader:
    """Загрузчик политик из различных форматов"""

    @staticmethod
    def load_from_json(filepath: str) -> Optional[Dict]:
        """Загрузка политики из JSON файла"""
        try:
            with open(filepath, 'r', encoding='utf-8') as f:
                return json.load(f)
        except Exception as e:
            print(f"❌ Ошибка загрузки JSON из {filepath}: {e}")
            return None

    @staticmethod
    def load_from_yaml(filepath: str) -> Optional[Dict]:
        """Загрузка политики из YAML файла"""
        try:
            with open(filepath, 'r', encoding='utf-8') as f:
                return yaml.safe_load(f)
        except Exception as e:
            print(f"❌ Ошибка загрузки YAML из {filepath}: {e}")
            return None

    @staticmethod
    def load_from_csv(filepath: str) -> List[Dict]:
        """Загрузка политик из CSV файла"""
        try:
            policies = []
            with open(filepath, 'r', encoding='utf-8') as f:
                reader = csv.DictReader(f)
                for row in reader:
                    policies.append(row)
            return policies
        except Exception as e:
            print(f"❌ Ошибка загрузки CSV из {filepath}: {e}")
            return []

    @staticmethod
    def load_from_directory(directory: str, pattern: str = "*.json") -> List[Dict]:
        """Загрузка всех политик из директории"""
        policies = []
        path = Path(directory)

        if not path.exists():
            print(f"⚠️ Директория не найдена: {directory}")
            return policies

        for filepath in path.glob(pattern):
            if filepath.suffix == '.json':
                policy = PolicyLoader.load_from_json(str(filepath))
            elif filepath.suffix in ['.yaml', '.yml']:
                policy = PolicyLoader.load_from_yaml(str(filepath))
            elif filepath.suffix == '.csv':
                # CSV может содержать несколько политик
                csv_policies = PolicyLoader.load_from_csv(str(filepath))
                policies.extend(csv_policies)
                continue
            else:
                print(f"⚠️ Неподдерживаемый формат: {filepath.suffix}")
                continue

            if policy:
                policies.append(policy)

        print(f"✅ Загружено {len(policies)} политик из {directory}")
        return policies

    @staticmethod
    def convert_to_standard_format(policy_data: Dict, source_format: str) -> Dict:
        """Конвертация политики в стандартный формат"""
        standard_policy = {
            "policy_id": policy_data.get("id") or policy_data.get("policy_id") or f"policy_{hash(str(policy_data))}",
            "name": policy_data.get("name") or policy_data.get("policy_name") or "Unnamed Policy",
            "description": policy_data.get("description") or policy_data.get("policy_description") or "",
            "version": policy_data.get("version") or "1.0",
            "source_format": source_format
        }

        # Копирование остальных полей
        for key, value in policy_data.items():
            if key not in standard_policy:
                standard_policy[key] = value

        return standard_policy

    @staticmethod
    def validate_policy(policy_data: Dict) -> Dict:
        """Валидация структуры политики"""
        validation_result = {
            "is_valid": True,
            "errors": [],
            "warnings": []
        }

        # Обязательные поля
        required_fields = ["policy_id", "name"]
        for field in required_fields:
            if field not in policy_data:
                validation_result["is_valid"] = False
                validation_result["errors"].append(f"Отсутствует обязательное поле: {field}")

        # Проверка версии
        version = policy_data.get("version")
        if version:
            try:
                # Простая проверка формата версии
                parts = str(version).split('.')
                if len(parts) < 1:
                    validation_result["warnings"].append(f"Странный формат версии: {version}")
            except:
                validation_result["warnings"].append(f"Некорректная версия: {version}")

        # Проверка дат
        date_fields = ["effective_date", "expiration_date", "created_at", "updated_at"]
        for field in date_fields:
            if field in policy_data:
                date_value = policy_data[field]
                if not isinstance(date_value, str) or len(date_value) < 8:
                    validation_result["warnings"].append(f"Некорректный формат даты в поле {field}: {date_value}")

        return validation_result