"""
Mock сервисы для эмуляции сторонних систем
"""

import asyncio
import random
from datetime import datetime
from typing import List, Dict, Any
from enum import Enum


class ServiceType(str, Enum):
    CLOUD_STORAGE = "cloud_storage"  # Облачное хранилище
    SAAS_CRM = "saas_crm"  # SaaS CRM система
    LDAP = "ldap"  # LDAP сервер
    MESSAGE_QUEUE = "message_queue"  # Очередь сообщений
    DATABASE = "database"  # База данных


class VulnerabilityTrigger(str, Enum):
    OPEN_BUCKET = "open_bucket"  # Открытый bucket
    WEAK_TLS = "weak_tls"  # Слабый TLS
    NO_MFA = "no_mfa"  # Отсутствие MFA
    OLD_SOFTWARE = "old_software"  # Устаревшее ПО
    EXPOSED_API_KEY = "exposed_api_key"  # Открытый API ключ


class MockService:
    """Эмулятор стороннего сервиса с уязвимостями"""

    def __init__(self, service_type: ServiceType, vulnerabilities: List[VulnerabilityTrigger]):
        self.service_type = service_type
        self.vulnerabilities = vulnerabilities
        self.is_running = False
        self.access_logs = []

    async def start(self):
        """Запуск mock сервиса"""
        self.is_running = True
        print(f"🔄 Запуск {self.service_type.value} сервиса")
        await asyncio.sleep(0.5)  # Имитация запуска
        return True

    async def stop(self):
        """Остановка mock сервиса"""
        self.is_running = False
        print(f"🛑 Остановка {self.service_type.value} сервиса")
        return True

    async def upload_data(self, data: Dict, metadata: Dict) -> Dict:
        """Эмуляция загрузки данных"""
        if not self.is_running:
            raise Exception("Сервис не запущен")

        event = {
            "timestamp": datetime.now().isoformat(),
            "service": self.service_type.value,
            "action": "upload",
            "data_size": len(str(data)),
            "metadata": metadata,
            "vulnerabilities_triggered": []
        }

        # Проверка уязвимостей
        for vuln in self.vulnerabilities:
            triggered = await self._check_vulnerability(vuln, data, metadata)
            if triggered:
                event["vulnerabilities_triggered"].append({
                    "type": vuln.value,
                    "severity": self._get_severity(vuln),
                    "description": self._get_vulnerability_description(vuln)
                })

        self.access_logs.append(event)
        return event

    async def download_data(self, query: Dict) -> Dict:
        """Эмуляция скачивания данных"""
        if not self.is_running:
            raise Exception("Сервис не запущен")

        event = {
            "timestamp": datetime.now().isoformat(),
            "service": self.service_type.value,
            "action": "download",
            "query": query,
            "vulnerabilities_triggered": []
        }

        # Проверка уязвимостей
        for vuln in self.vulnerabilities:
            if random.random() < 0.3:  # 30% шанс срабатывания
                event["vulnerabilities_triggered"].append({
                    "type": vuln.value,
                    "severity": self._get_severity(vuln),
                    "description": self._get_vulnerability_description(vuln)
                })

        self.access_logs.append(event)
        return event

    async def _check_vulnerability(self, vuln: VulnerabilityTrigger, data: Dict, metadata: Dict) -> bool:
        """Проверка срабатывания уязвимости"""
        if vuln == VulnerabilityTrigger.OPEN_BUCKET:
            # Открытый bucket - проверка публичного доступа
            return metadata.get("public_access", False)

        elif vuln == VulnerabilityTrigger.WEAK_TLS:
            # Слабый TLS - проверка версии
            tls_version = metadata.get("tls_version", "1.2")
            return tls_version in ["1.0", "1.1"]

        elif vuln == VulnerabilityTrigger.NO_MFA:
            # Отсутствие MFA
            return not metadata.get("mfa_enabled", False)

        elif vuln == VulnerabilityTrigger.OLD_SOFTWARE:
            # Устаревшее ПО
            patch_age = metadata.get("patch_age_days", 0)
            return patch_age > 180  # Более 6 месяцев

        elif vuln == VulnerabilityTrigger.EXPOSED_API_KEY:
            # Открытый API ключ
            return metadata.get("api_key_exposed", False)

        return False

    def _get_severity(self, vuln: VulnerabilityTrigger) -> str:
        """Получение уровня серьезности уязвимости"""
        severities = {
            VulnerabilityTrigger.OPEN_BUCKET: "high",
            VulnerabilityTrigger.WEAK_TLS: "medium",
            VulnerabilityTrigger.NO_MFA: "high",
            VulnerabilityTrigger.OLD_SOFTWARE: "medium",
            VulnerabilityTrigger.EXPOSED_API_KEY: "critical"
        }
        return severities.get(vuln, "low")

    def _get_vulnerability_description(self, vuln: VulnerabilityTrigger) -> str:
        """Получение описания уязвимости"""
        descriptions = {
            VulnerabilityTrigger.OPEN_BUCKET: "Облачное хранилище настроено с публичным доступом",
            VulnerabilityTrigger.WEAK_TLS: "Используется устаревшая версия TLS (1.0 или 1.1)",
            VulnerabilityTrigger.NO_MFA: "Отсутствует многофакторная аутентификация",
            VulnerabilityTrigger.OLD_SOFTWARE: "Используется устаревшее ПО без обновлений безопасности",
            VulnerabilityTrigger.EXPOSED_API_KEY: "API ключ доступен публично или в открытом репозитории"
        }
        return descriptions.get(vuln, "Неизвестная уязвимость")

    def get_logs(self) -> List[Dict]:
        """Получение логов доступа"""
        return self.access_logs

    def clear_logs(self):
        """Очистка логов"""
        self.access_logs = []


class MockServiceOrchestrator:
    """Оркестратор mock сервисов"""

    def __init__(self):
        self.services = {}
        self.interaction_log = []

    def register_service(self, service_id: str, service: MockService):
        """Регистрация mock сервиса"""
        self.services[service_id] = service

    async def start_all(self):
        """Запуск всех сервисов"""
        print("🚀 Запуск всех mock сервисов...")
        for service_id, service in self.services.items():
            await service.start()

    async def stop_all(self):
        """Остановка всех сервисов"""
        print("🛑 Остановка всех mock сервисов...")
        for service_id, service in self.services.items():
            await service.stop()

    async def simulate_interaction(self, scenario_data: Dict) -> List[Dict]:
        """Симуляция взаимодействия между участниками"""
        print("🔄 Симуляция взаимодействия...")

        events = []

        # Эмуляция передачи данных от клиента третьей стороне
        for i in range(3):  # 3 взаимодействия
            await asyncio.sleep(0.2)  # Имитация задержки сети

            # Выбор случайного сервиса
            if self.services:
                service_id = random.choice(list(self.services.keys()))
                service = self.services[service_id]

                # Эмуляция загрузки данных
                upload_event = await service.upload_data(
                    data={"sample": "data", "iteration": i},
                    metadata={
                        "encryption": scenario_data.get("encryption", "none"),
                        "tls_version": scenario_data.get("tls_version", "1.2"),
                        "mfa_enabled": scenario_data.get("mfa_enabled", False),
                        "public_access": random.random() < 0.2,  # 20% шанс
                        "patch_age_days": scenario_data.get("patch_age_days", 90)
                    }
                )

                events.append(upload_event)

                # Эмуляция скачивания данных (с меньшей вероятностью)
                if random.random() < 0.3:
                    download_event = await service.download_data(
                        query={"type": "data_retrieval", "iteration": i}
                    )
                    events.append(download_event)

        self.interaction_log.extend(events)
        return events

    def get_interaction_log(self) -> List[Dict]:
        """Получение логов взаимодействий"""
        return self.interaction_log

    def create_preconfigured_service(self, service_type: ServiceType) -> MockService:
        """Создание предварительно настроенного сервиса с типовыми уязвимостями"""
        vulnerabilities_map = {
            ServiceType.CLOUD_STORAGE: [
                VulnerabilityTrigger.OPEN_BUCKET,
                VulnerabilityTrigger.WEAK_TLS
            ],
            ServiceType.SAAS_CRM: [
                VulnerabilityTrigger.NO_MFA,
                VulnerabilityTrigger.EXPOSED_API_KEY
            ],
            ServiceType.LDAP: [
                VulnerabilityTrigger.OLD_SOFTWARE,
                VulnerabilityTrigger.WEAK_TLS
            ],
            ServiceType.MESSAGE_QUEUE: [
                VulnerabilityTrigger.OPEN_BUCKET,
                VulnerabilityTrigger.OLD_SOFTWARE
            ],
            ServiceType.DATABASE: [
                VulnerabilityTrigger.EXPOSED_API_KEY,
                VulnerabilityTrigger.NO_MFA
            ]
        }

        vulnerabilities = vulnerabilities_map.get(service_type, [])
        return MockService(service_type, vulnerabilities)