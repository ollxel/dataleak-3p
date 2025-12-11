"""
Конфигурация проекта DataLeak-3P
"""

import os
from typing import Dict, Any
from pathlib import Path
import json
from dataclasses import dataclass, asdict
from enum import Enum


class Environment(str, Enum):
    DEVELOPMENT = "development"
    TESTING = "testing"
    PRODUCTION = "production"


class LogLevel(str, Enum):
    DEBUG = "debug"
    INFO = "info"
    WARNING = "warning"
    ERROR = "error"
    CRITICAL = "critical"


@dataclass
class DatabaseConfig:
    """Конфигурация базы данных"""
    host: str = "localhost"
    port: int = 5432
    database: str = "dataleak3p"
    username: str = "dataleak_user"
    password: str = ""
    pool_size: int = 10
    echo_sql: bool = False

    @property
    def connection_string(self) -> str:
        """Строка подключения к PostgreSQL"""
        return f"postgresql://{self.username}:{self.password}@{self.host}:{self.port}/{self.database}"


@dataclass
class CacheConfig:
    """Конфигурация кеширования"""
    redis_host: str = "localhost"
    redis_port: int = 6379
    redis_password: str = ""
    default_ttl: int = 300  # 5 минут
    what_if_cache_ttl: int = 600  # 10 минут

    @property
    def redis_url(self) -> str:
        """URL для подключения к Redis"""
        if self.redis_password:
            return f"redis://:{self.redis_password}@{self.redis_host}:{self.redis_port}/0"
        return f"redis://{self.redis_host}:{self.redis_port}/0"


@dataclass
class APIConfig:
    """Конфигурация API"""
    host: str = "0.0.0.0"
    port: int = 8000
    debug: bool = True
    cors_origins: list = None
    rate_limit_per_minute: int = 60

    def __post_init__(self):
        if self.cors_origins is None:
            self.cors_origins = ["http://localhost:3000", "http://127.0.0.1:3000"]


@dataclass
class RiskModelConfig:
    """Конфигурация модели риска"""
    calibration_coefficient_k: float = 0.12
    interaction_coefficient_alpha: float = 0.3
    human_factor_weight: float = 0.2
    monte_carlo_iterations: int = 10000
    cache_enabled: bool = True
    sensitivity_analysis_variation: float = 0.1

    # Стоимость утечки по типам данных (USD per record)
    cost_per_record: Dict[str, float] = None

    def __post_init__(self):
        if self.cost_per_record is None:
            self.cost_per_record = {
                "pii": 150,
                "phi": 250,
                "financial": 900,
                "ip": 1200,
                "credentials": 300
            }


@dataclass
class MockServicesConfig:
    """Конфигурация mock сервисов"""
    enabled: bool = True
    simulation_delay_ms: int = 200
    vulnerability_trigger_probability: float = 0.3
    max_concurrent_simulations: int = 10

    # Предустановленные сервисы
    preconfigured_services: Dict[str, list] = None

    def __post_init__(self):
        if self.preconfigured_services is None:
            self.preconfigured_services = {
                "cloud_storage": ["open_bucket", "weak_tls"],
                "saas_crm": ["no_mfa", "exposed_api_key"],
                "ldap": ["old_software", "weak_tls"],
                "database": ["exposed_api_key", "no_mfa"]
            }


@dataclass
class ReportingConfig:
    """Конфигурация отчетов"""
    default_format: str = "html"
    enable_pdf_generation: bool = True
    templates_directory: str = "reporting/templates"
    output_directory: str = "reports"
    keep_reports_days: int = 30

    # Шаблоны для разных ролей
    role_templates: Dict[str, str] = None

    def __post_init__(self):
        if self.role_templates is None:
            self.role_templates = {
                "analyst": "detailed_report.html",
                "compliance": "compliance_report.html",
                "executive": "executive_summary.html",
                "user": "simple_report.html"
            }


@dataclass
class SecurityConfig:
    """Конфигурация безопасности"""
    enable_authentication: bool = True
    jwt_secret_key: str = "change-this-in-production"
    jwt_algorithm: str = "HS256"
    token_expire_minutes: int = 30
    password_min_length: int = 8
    require_mfa: bool = False

    # CORS настройки
    cors_enabled: bool = True
    cors_allowed_origins: list = None

    def __post_init__(self):
        if self.cors_allowed_origins is None:
            self.cors_allowed_origins = ["http://localhost:3000"]


@dataclass
class MonitoringConfig:
    """Конфигурация мониторинга"""
    enabled: bool = True
    prometheus_port: int = 9090
    metrics_update_interval: int = 30  # секунды
    log_level: LogLevel = LogLevel.INFO

    # Метрики для отслеживания
    track_metrics: list = None

    def __post_init__(self):
        if self.track_metrics is None:
            self.track_metrics = [
                "scenario_executions_total",
                "risk_calculations_total",
                "what_if_analyses_total",
                "average_calculation_time_ms",
                "cache_hit_rate",
                "error_rate"
            ]


@dataclass
class Config:
    """Основная конфигурация приложения"""
    environment: Environment = Environment.DEVELOPMENT
    app_name: str = "DataLeak-3P"
    version: str = "1.0.0"
    base_dir: Path = Path(__file__).parent.parent

    # Подконфигурации
    database: DatabaseConfig = DatabaseConfig()
    cache: CacheConfig = CacheConfig()
    api: APIConfig = APIConfig()
    risk_model: RiskModelConfig = RiskModelConfig()
    mock_services: MockServicesConfig = MockServicesConfig()
    reporting: ReportingConfig = ReportingConfig()
    security: SecurityConfig = SecurityConfig()
    monitoring: MonitoringConfig = MonitoringConfig()

    # Пути
    data_dir: Path = None
    logs_dir: Path = None
    reports_dir: Path = None

    def __post_init__(self):
        # Инициализация путей
        if self.data_dir is None:
            self.data_dir = self.base_dir / "data"

        if self.logs_dir is None:
            self.logs_dir = self.base_dir / "logs"

        if self.reports_dir is None:
            self.reports_dir = self.base_dir / "reports"

        # Создание директорий
        self._create_directories()

    def _create_directories(self):
        """Создание необходимых директорий"""
        directories = [
            self.data_dir,
            self.data_dir / "policies",
            self.data_dir / "scenarios",
            self.data_dir / "cvss",
            self.logs_dir,
            self.reports_dir,
            self.reports_dir / "html",
            self.reports_dir / "pdf",
            self.reports_dir / "json",
            self.reports_dir / "markdown"
        ]

        for directory in directories:
            directory.mkdir(parents=True, exist_ok=True)

    @classmethod
    def from_file(cls, filepath: str) -> 'Config':
        """Загрузка конфигурации из файла"""
        config_path = Path(filepath)

        if config_path.exists():
            with open(config_path, 'r', encoding='utf-8') as f:
                config_data = json.load(f)

            # Рекурсивное создание конфигурации
            return cls._from_dict(config_data)
        else:
            print(f"⚠️ Файл конфигурации не найден: {filepath}")
            print("   Используется конфигурация по умолчанию")
            return cls()

    @classmethod
    def _from_dict(cls, data: Dict[str, Any]) -> 'Config':
        """Создание конфигурации из словаря"""
        # Конвертация вложенных словарей в dataclass объекты
        config_data = {}

        for key, value in data.items():
            if hasattr(cls, key) and isinstance(value, dict):
                # Получение соответствующего dataclass
                field_type = cls.__annotations__.get(key)
                if field_type:
                    config_data[key] = field_type(**value)
                else:
                    config_data[key] = value
            else:
                config_data[key] = value

        return cls(**config_data)

    def to_dict(self) -> Dict[str, Any]:
        """Конвертация конфигурации в словарь"""
        return asdict(self)

    def save_to_file(self, filepath: str):
        """Сохранение конфигурации в файл"""
        config_path = Path(filepath)
        config_path.parent.mkdir(parents=True, exist_ok=True)

        with open(config_path, 'w', encoding='utf-8') as f:
            json.dump(self.to_dict(), f, ensure_ascii=False, indent=2)

        print(f"✅ Конфигурация сохранена в {filepath}")

    def get_log_filepath(self) -> Path:
        """Получение пути к файлу логов"""
        return self.logs_dir / f"{self.environment.value}.log"

    def is_development(self) -> bool:
        """Проверка, что это development среда"""
        return self.environment == Environment.DEVELOPMENT

    def is_production(self) -> bool:
        """Проверка, что это production среда"""
        return self.environment == Environment.PRODUCTION


# Глобальная конфигурация
config = Config()

# Пример конфигурации для development (config/development.json)
DEV_CONFIG = {
    "environment": "development",
    "database": {
        "host": "localhost",
        "database": "dataleak3p_dev",
        "username": "dev_user",
        "echo_sql": True
    },
    "api": {
        "debug": True,
        "port": 8000
    },
    "risk_model": {
        "calibration_coefficient_k": 0.12,
        "monte_carlo_iterations": 5000
    }
}

# Пример конфигурации для production (config/production.json)
PROD_CONFIG = {
    "environment": "production",
    "database": {
        "host": "db.dataleak3p.com",
        "database": "dataleak3p_prod",
        "username": "prod_user",
        "pool_size": 20,
        "echo_sql": False
    },
    "api": {
        "debug": False,
        "port": 443,
        "rate_limit_per_minute": 1000
    },
    "risk_model": {
        "calibration_coefficient_k": 0.15,
        "monte_carlo_iterations": 20000,
        "cache_enabled": True
    },
    "security": {
        "enable_authentication": True,
        "require_mfa": True
    },
    "monitoring": {
        "enabled": True,
        "log_level": "warning"
    }
}


def load_config(env: str = None) -> Config:
    """
    Загрузка конфигурации в зависимости от окружения

    Args:
        env: Окружение (development, testing, production)
            Если None, используется переменная окружения DATALEAK_ENV
    """
    if env is None:
        env = os.getenv("DATALEAK_ENV", "development")

    config_file = f"config/{env}.json"

    if Path(config_file).exists():
        return Config.from_file(config_file)
    else:
        # Используем предустановленные конфигурации
        if env == "production":
            return Config._from_dict(PROD_CONFIG)
        else:
            return Config._from_dict(DEV_CONFIG)


# Загружаем конфигурацию при импорте модуля
config = load_config()