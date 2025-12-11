"""
Шаблоны уязвимостей для mock сервисов
"""

from dataclasses import dataclass
from typing import List, Dict, Optional
from enum import Enum


class VulnerabilityCategory(str, Enum):
    CONFIGURATION = "configuration"  # Ошибки конфигурации
    AUTHENTICATION = "authentication"  # Проблемы аутентификации
    ENCRYPTION = "encryption"  # Проблемы шифрования
    SOFTWARE = "software"  # Уязвимости ПО
    ACCESS_CONTROL = "access_control"  # Проблемы контроля доступа


@dataclass
class VulnerabilityTemplate:
    """Шаблон уязвимости"""
    id: str
    name: str
    category: VulnerabilityCategory
    description: str
    cvss_base_score: float  # 0-10
    exploitation_complexity: float  # 0-1 (1 = легко эксплуатировать)
    typical_services: List[str]  # Типы сервисов, где встречается
    mitigation: str  # Рекомендации по устранению
    cwe_id: Optional[str] = None  # Common Weakness Enumeration

    def to_dict(self) -> Dict:
        """Конвертация в словарь"""
        return {
            "id": self.id,
            "name": self.name,
            "category": self.category.value,
            "description": self.description,
            "cvss_base_score": self.cvss_base_score,
            "exploitation_complexity": self.exploitation_complexity,
            "typical_services": self.typical_services,
            "mitigation": self.mitigation,
            "cwe_id": self.cwe_id
        }


class VulnerabilityTemplates:
    """Коллекция шаблонов уязвимостей"""

    @staticmethod
    def get_all() -> List[VulnerabilityTemplate]:
        """Получение всех шаблонов уязвимостей"""
        return [
            # Ошибки конфигурации
            VulnerabilityTemplate(
                id="config-001",
                name="Публичный облачный bucket",
                category=VulnerabilityCategory.CONFIGURATION,
                description="Облачное хранилище настроено с публичным доступом для чтения/записи",
                cvss_base_score=7.5,
                exploitation_complexity=0.1,  # Очень легко
                typical_services=["cloud_storage", "s3", "blob_storage"],
                mitigation="Настроить ACL и bucket policies, запретить публичный доступ",
                cwe_id="CWE-284"
            ),

            VulnerabilityTemplate(
                id="config-002",
                name="Открытый порт базы данных",
                category=VulnerabilityCategory.CONFIGURATION,
                description="База данных доступна из интернета без firewall",
                cvss_base_score=8.8,
                exploitation_complexity=0.3,
                typical_services=["database", "sql_server", "nosql"],
                mitigation="Настроить firewall, использовать VPC/private subnet",
                cwe_id="CWE-200"
            ),

            # Проблемы аутентификации
            VulnerabilityTemplate(
                id="auth-001",
                name="Отсутствие MFA",
                category=VulnerabilityCategory.AUTHENTICATION,
                description="Многофакторная аутентификация не включена для критичных операций",
                cvss_base_score=8.2,
                exploitation_complexity=0.4,
                typical_services=["saas_crm", "admin_panels", "cloud_console"],
                mitigation="Включить MFA для всех пользователей с привилегированным доступом",
                cwe_id="CWE-306"
            ),

            VulnerabilityTemplate(
                id="auth-002",
                name="Слабые пароли по умолчанию",
                category=VulnerabilityCategory.AUTHENTICATION,
                description="Использование паролей по умолчанию или легко угадываемых паролей",
                cvss_base_score=6.5,
                exploitation_complexity=0.2,
                typical_services=["iot", "network_devices", "saas_applications"],
                mitigation="Требовать смены паролей по умолчанию, внедрить политику сложности паролей",
                cwe_id="CWE-521"
            ),

            # Проблемы шифрования
            VulnerabilityTemplate(
                id="enc-001",
                name="Устаревший TLS/SSL",
                category=VulnerabilityCategory.ENCRYPTION,
                description="Использование устаревших версий TLS (1.0, 1.1) или слабых шифров",
                cvss_base_score=6.5,
                exploitation_complexity=0.3,
                typical_services=["web_servers", "api_gateways", "load_balancers"],
                mitigation="Обновить до TLS 1.2 или выше, отключить слабые шифры",
                cwe_id="CWE-326"
            ),

            VulnerabilityTemplate(
                id="enc-002",
                name="Отсутствие шифрования данных на rest",
                category=VulnerabilityCategory.ENCRYPTION,
                description="Данные хранятся без шифрования на дисках",
                cvss_base_score=7.8,
                exploitation_complexity=0.5,
                typical_services=["database", "file_storage", "backup_storage"],
                mitigation="Включить encryption-at-rest, использовать managed keys",
                cwe_id="CWE-311"
            ),

            # Уязвимости ПО
            VulnerabilityTemplate(
                id="soft-001",
                name="Неустановленные обновления безопасности",
                category=VulnerabilityCategory.SOFTWARE,
                description="Критические обновления безопасности не установлены",
                cvss_base_score=8.1,
                exploitation_complexity=0.3,
                typical_services=["os", "middleware", "web_servers"],
                mitigation="Внедрить процесс управления обновлениями, регулярно применять патчи",
                cwe_id="CWE-1104"
            ),

            VulnerabilityTemplate(
                id="soft-002",
                name="Уязвимые зависимости",
                category=VulnerabilityCategory.SOFTWARE,
                description="Использование библиотек/пакетов с известными уязвимостями",
                cvss_base_score=7.4,
                exploitation_complexity=0.4,
                typical_services=["web_applications", "microservices", "apis"],
                mitigation="Регулярное сканирование зависимостей, использование dependency checking tools",
                cwe_id="CWE-1104"
            ),

            # Проблемы контроля доступа
            VulnerabilityTemplate(
                id="access-001",
                name="Избыточные привилегии",
                category=VulnerabilityCategory.ACCESS_CONTROL,
                description="Пользователи/сервисы имеют больше прав доступа, чем требуется",
                cvss_base_score=7.1,
                exploitation_complexity=0.5,
                typical_services=["cloud_iam", "internal_apis", "saas_applications"],
                mitigation="Внедрить принцип минимальных привилегий, регулярно ревьюить права доступа",
                cwe_id="CWE-250"
            ),

            VulnerabilityTemplate(
                id="access-002",
                name="Открытый API ключ в репозитории",
                category=VulnerabilityCategory.ACCESS_CONTROL,
                description="API ключи/секреты закоммичены в публичный репозиторий",
                cvss_base_score=9.0,
                exploitation_complexity=0.1,
                typical_services=["ci_cd", "source_code", "configuration_files"],
                mitigation="Использовать секреты менеджеры, сканировать репозитории на наличие секретов",
                cwe_id="CWE-798"
            )
        ]

    @staticmethod
    def get_by_category(category: VulnerabilityCategory) -> List[VulnerabilityTemplate]:
        """Получение уязвимостей по категории"""
        return [v for v in VulnerabilityTemplates.get_all() if v.category == category]

    @staticmethod
    def get_by_service_type(service_type: str) -> List[VulnerabilityTemplate]:
        """Получение уязвимостей для типа сервиса"""
        return [v for v in VulnerabilityTemplates.get_all()
                if service_type in v.typical_services]

    @staticmethod
    def get_by_cvss_threshold(min_score: float = 0.0, max_score: float = 10.0) -> List[VulnerabilityTemplate]:
        """Получение уязвимостей по диапазону CVSS"""
        return [v for v in VulnerabilityTemplates.get_all()
                if min_score <= v.cvss_base_score <= max_score]


class VulnerabilityGenerator:
    """Генератор уязвимостей для сценариев"""

    @staticmethod
    def generate_for_scenario(scenario_type: str, risk_level: str = "medium") -> List[Dict]:
        """
        Генерация набора уязвимостей для сценария

        Args:
            scenario_type: Тип сценария (gdpr, hipaa, pci, etc.)
            risk_level: Уровень риска (low, medium, high, critical)

        Returns:
            Список уязвимостей в формате словаря
        """
        risk_multipliers = {
            "low": 0.5,
            "medium": 1.0,
            "high": 1.5,
            "critical": 2.0
        }

        multiplier = risk_multipliers.get(risk_level, 1.0)

        # Выбор уязвимостей в зависимости от типа сценария
        if scenario_type.lower() in ["gdpr", "pii"]:
            # Для GDPR/PII важны уязвимости конфигурации и доступа
            categories = [
                VulnerabilityCategory.CONFIGURATION,
                VulnerabilityCategory.ACCESS_CONTROL
            ]
        elif scenario_type.lower() in ["hipaa", "phi"]:
            # Для HIPAA важны шифрование и аутентификация
            categories = [
                VulnerabilityCategory.ENCRYPTION,
                VulnerabilityCategory.AUTHENTICATION
            ]
        elif scenario_type.lower() in ["pci", "financial"]:
            # Для PCI важны все категории
            categories = list(VulnerabilityCategory)
        else:
            categories = list(VulnerabilityCategory)

        # Фильтрация уязвимостей
        all_vulnerabilities = VulnerabilityTemplates.get_all()
        filtered = [v for v in all_vulnerabilities if v.category in categories]

        # Выбор количества уязвимостей в зависимости от уровня риска
        num_vulnerabilities = min(len(filtered), int(3 * multiplier))

        # Случайный выбор уязвимостей (с учетом CVSS)
        selected = []
        for vuln in filtered:
            if len(selected) >= num_vulnerabilities:
                break

            # Увеличиваем вероятность выбора уязвимостей с высоким CVSS для высокого уровня риска
            selection_prob = (vuln.cvss_base_score / 10) * multiplier
            if selection_prob > 0.7:  # Порог выбора
                selected.append(vuln.to_dict())

        return selected