"""
Шаблоны сценариев для DataLeak-3P
"""

from core.models import Scenario, Participant, DataType, EncryptionLevel, MFAStatus, Vulnerability

# Шаблоны уязвимостей
VULN_TEMPLATES = {
    "weak_tls": Vulnerability(
        cve_id="CVE-2023-1234",
        cvss_score=6.5,
        description="Слабая версия TLS (1.0/1.1)",
        exploitation_complexity=0.3
    ),
    "no_mfa": Vulnerability(
        cve_id="CVE-2023-5678",
        cvss_score=8.2,
        description="Отсутствие MFA",
        exploitation_complexity=0.4
    ),
    "exposed_bucket": Vulnerability(
        cve_id="CVE-2023-9012",
        cvss_score=7.8,
        description="Публичный S3 bucket",
        exploitation_complexity=0.2
    ),
    "old_openssl": Vulnerability(
        cve_id="CVE-2023-3456",
        cvss_score=9.1,
        description="Устаревшая версия OpenSSL",
        exploitation_complexity=0.5
    )
}

# Шаблоны сценариев
SCENARIO_TEMPLATES = [
    Scenario(
        id="gdpr_cloud_leak",
        name="GDPR: Утечка через облачное хранилище",
        description="Утечка персональных данных через неправильно сконфигурированное облачное хранилище",
        participants=[
            Participant(
                id="client_eu",
                name="Европейский банк",
                role="client",
                data_types=[DataType.PII, DataType.FINANCIAL],
                encryption=EncryptionLevel.AT_REST,
                mfa=MFAStatus.ENABLED,
                tls_version="1.3",
                patch_age_days=30,
                has_key_access=False
            ),
            Participant(
                id="cloud_provider",
                name="Cloud Storage Inc.",
                role="third_party",
                data_types=[DataType.PII],
                encryption=EncryptionLevel.NONE,  # Ошибка конфигурации
                mfa=MFAStatus.DISABLED,
                tls_version="1.1",  # Устаревший TLS
                patch_age_days=180,
                has_key_access=True
            )
        ],
        data_volume=100000,  # 100K записей
        vulnerabilities=[VULN_TEMPLATES["weak_tls"], VULN_TEMPLATES["exposed_bucket"]],
        human_factor_score=0.25
    ),

    Scenario(
        id="hipaa_saas_breach",
        name="HIPAA: Утечка через SaaS провайдера",
        description="Компрометация медицинских данных через уязвимости в SaaS приложении",
        participants=[
            Participant(
                id="hospital_us",
                name="Медицинский центр",
                role="client",
                data_types=[DataType.PHI],
                encryption=EncryptionLevel.BOTH,
                mfa=MFAStatus.ENABLED,
                tls_version="1.2",
                patch_age_days=45,
                has_key_access=False
            ),
            Participant(
                id="saas_ehr",
                name="EHR Systems Corp",
                role="third_party",
                data_types=[DataType.PHI],
                encryption=EncryptionLevel.IN_TRANSIT,
                mfa=MFAStatus.DISABLED,  # Нет MFA
                tls_version="1.2",
                patch_age_days=365,  # Старые патчи
                has_key_access=False
            )
        ],
        data_volume=50000,  # 50K записей
        vulnerabilities=[VULN_TEMPLATES["no_mfa"], VULN_TEMPLATES["old_openssl"]],
        human_factor_score=0.35
    ),

    Scenario(
        id="pci_supply_chain",
        name="PCI-DSS: Атака через цепочку поставок",
        description="Компрометация финансовых данных через подрядчика ИТ-услуг",
        participants=[
            Participant(
                id="payment_processor",
                name="Payment Solutions Ltd",
                role="client",
                data_types=[DataType.FINANCIAL, DataType.CREDENTIALS],
                encryption=EncryptionLevel.BOTH,
                mfa=MFAStatus.ENABLED,
                tls_version="1.3",
                patch_age_days=15,
                has_key_access=True
            ),
            Participant(
                id="it_vendor",
                name="IT Support Vendor",
                role="supplier",
                data_types=[DataType.FINANCIAL, DataType.CREDENTIALS],
                encryption=EncryptionLevel.NONE,
                mfa=MFAStatus.DISABLED,
                tls_version="1.0",  # Очень старый TLS
                patch_age_days=500,
                has_key_access=True  # Ключи у поставщика
            )
        ],
        data_volume=250000,  # 250K записей
        vulnerabilities=[VULN_TEMPLATES["weak_tls"], VULN_TEMPLATES["no_mfa"]],
        human_factor_score=0.4
    )
]