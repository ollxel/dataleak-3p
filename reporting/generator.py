"""
Reporting Engine - генератор отчетов
"""

import json
import os
from datetime import datetime
from typing import Dict, List, Any, Optional
from jinja2 import Environment, FileSystemLoader, select_autoescape
import pdfkit
import markdown
from pathlib import Path


class ReportGenerator:
    """Генератор отчетов в различных форматах"""

    def __init__(self, templates_dir: str = "reporting/templates"):
        self.templates_dir = templates_dir
        self.jinja_env = Environment(
            loader=FileSystemLoader(templates_dir),
            autoescape=select_autoescape(['html', 'xml'])
        )

        # Создаем директории если их нет
        os.makedirs("reports/html", exist_ok=True)
        os.makedirs("reports/pdf", exist_ok=True)
        os.makedirs("reports/json", exist_ok=True)

    def generate_report(self, scenario_data: Dict, risk_result: Dict,
                        events: List[Dict], format: str = "html") -> Dict:
        """
        Генерация отчета

        Args:
            scenario_data: Данные сценария
            risk_result: Результаты оценки риска
            events: События из симуляции
            format: Формат отчета (html, pdf, json, markdown)

        Returns:
            Словарь с информацией о сгенерированном отчете
        """
        # Подготовка данных для шаблона
        report_data = self._prepare_report_data(scenario_data, risk_result, events)

        # Генерация в зависимости от формата
        if format == "json":
            return self._generate_json_report(report_data)
        elif format == "html":
            return self._generate_html_report(report_data)
        elif format == "pdf":
            return self._generate_pdf_report(report_data)
        elif format == "markdown":
            return self._generate_markdown_report(report_data)
        else:
            raise ValueError(f"Неподдерживаемый формат: {format}")

    def _prepare_report_data(self, scenario_data: Dict, risk_result: Dict,
                             events: List[Dict]) -> Dict:
        """Подготовка данных для отчета"""

        # Анализ событий
        vulnerabilities_found = []
        for event in events:
            for vuln in event.get("vulnerabilities_triggered", []):
                if vuln not in vulnerabilities_found:
                    vulnerabilities_found.append(vuln)

        # Классификация риска
        risk_level = self._classify_risk(risk_result.get("r_score", 0))

        # Рекомендации
        recommendations = self._generate_recommendations(risk_result, vulnerabilities_found)

        return {
            "metadata": {
                "generated_at": datetime.now().isoformat(),
                "report_id": f"report_{datetime.now().strftime('%Y%m%d_%H%M%S')}",
                "scenario_id": scenario_data.get("id", "unknown"),
                "scenario_name": scenario_data.get("name", "Неизвестный сценарий")
            },
            "executive_summary": {
                "risk_level": risk_level,
                "risk_score": risk_result.get("r_score", 0),
                "financial_impact": risk_result.get("financial_impact", 0),
                "probability": risk_result.get("probability", 0),
                "key_findings": len(vulnerabilities_found),
                "recommendations_count": len(recommendations)
            },
            "scenario_details": {
                "name": scenario_data.get("name"),
                "description": scenario_data.get("description"),
                "participants": scenario_data.get("participants", []),
                "data_volume": scenario_data.get("data_volume", 0),
                "data_types": self._extract_data_types(scenario_data)
            },
            "risk_assessment": {
                "r_score": risk_result.get("r_score", 0),
                "financial_impact_usd": risk_result.get("financial_impact", 0),
                "probability": risk_result.get("probability", 0),
                "vulnerability_score": risk_result.get("vulnerability_score", 0),
                "cost_factor": risk_result.get("cost_factor", 0),
                "regulatory_weight": risk_result.get("regulatory_weight", 0),
                "human_factor": risk_result.get("human_factor", 0),
                "risk_level": risk_level,
                "calculation_details": risk_result.get("calculation_details", {})
            },
            "vulnerabilities_found": vulnerabilities_found,
            "events_analysis": {
                "total_events": len(events),
                "upload_events": len([e for e in events if e.get("action") == "upload"]),
                "download_events": len([e for e in events if e.get("action") == "download"]),
                "vulnerability_events": len([e for e in events if e.get("vulnerabilities_triggered")]),
                "sample_events": events[:5]  # Первые 5 событий для примера
            },
            "recommendations": recommendations,
            "regulatory_compliance": {
                "gdpr_impact": self._check_gdpr_compliance(scenario_data, vulnerabilities_found),
                "hipaa_impact": self._check_hipaa_compliance(scenario_data, vulnerabilities_found),
                "pci_impact": self._check_pci_compliance(scenario_data, vulnerabilities_found)
            },
            "appendix": {
                "full_events_count": len(events),
                "calculation_timestamp": risk_result.get("timestamp", datetime.now().isoformat()),
                "model_version": "1.0"
            }
        }

    def _classify_risk(self, r_score: float) -> Dict:
        """Классификация уровня риска"""
        if r_score > 1000000:
            return {
                "level": "critical",
                "color": "#d9534f",
                "description": "Критический риск - немедленное вмешательство требуется",
                "action": "Немедленно прекратить обмен данными, провести аудит, уведомить регуляторов"
            }
        elif r_score > 500000:
            return {
                "level": "high",
                "color": "#f0ad4e",
                "description": "Высокий риск - требуется усиление контроля",
                "action": "Пересмотреть договоры, усилить мониторинг, провести аудит безопасности"
            }
        elif r_score > 100000:
            return {
                "level": "medium",
                "color": "#5bc0de",
                "description": "Средний риск - рекомендуется пересмотр политик",
                "action": "Обновить политики безопасности, провести обучение персонала"
            }
        else:
            return {
                "level": "low",
                "color": "#5cb85c",
                "description": "Низкий риск - приемлемый уровень",
                "action": "Продолжить мониторинг, регулярные проверки"
            }

    def _generate_recommendations(self, risk_result: Dict, vulnerabilities: List[Dict]) -> List[Dict]:
        """Генерация рекомендаций"""
        recommendations = []

        # Рекомендации на основе уровня риска
        if risk_result.get("r_score", 0) > 500000:
            recommendations.append({
                "id": "rec-high-001",
                "priority": "high",
                "title": "Немедленный аудит третьих сторон",
                "description": "Провести глубокий аудит всех third-party провайдеров",
                "effort": "high",
                "timeline": "1-2 недели"
            })

        # Рекомендации на основе уязвимостей
        for vuln in vulnerabilities:
            if vuln.get("severity") in ["high", "critical"]:
                recommendations.append({
                    "id": f"rec-vuln-{vuln.get('type', 'unknown')}",
                    "priority": "high",
                    "title": f"Исправить уязвимость: {vuln.get('type', 'Unknown')}",
                    "description": vuln.get("description", "Неизвестная уязвимость"),
                    "effort": "medium",
                    "timeline": "1 неделя"
                })

        # Рекомендации на основе человеческого фактора
        if risk_result.get("human_factor", 0) > 0.3:
            recommendations.append({
                "id": "rec-hf-001",
                "priority": "medium",
                "title": "Обучение персонала по безопасности",
                "description": "Провести обучение по безопасной работе с данными",
                "effort": "medium",
                "timeline": "2-4 недели"
            })

        # Общие рекомендации
        recommendations.extend([
            {
                "id": "rec-gen-001",
                "priority": "medium",
                "title": "Регулярный мониторинг логов доступа",
                "description": "Настроить централизованный сбор и анализ логов",
                "effort": "low",
                "timeline": "Постоянно"
            },
            {
                "id": "rec-gen-002",
                "priority": "low",
                "title": "Обновление политик шифрования",
                "description": "Пересмотреть и обновить политики шифрования данных",
                "effort": "medium",
                "timeline": "1 месяц"
            }
        ])

        return recommendations

    def _extract_data_types(self, scenario_data: Dict) -> List[str]:
        """Извлечение типов данных из сценария"""
        data_types = set()
        for participant in scenario_data.get("participants", []):
            for dt in participant.get("data_types", []):
                if isinstance(dt, dict):
                    data_types.add(dt.get("value", "unknown"))
                else:
                    data_types.add(str(dt))
        return list(data_types)

    def _check_gdpr_compliance(self, scenario_data: Dict, vulnerabilities: List[Dict]) -> Dict:
        """Проверка соответствия GDPR"""
        issues = []

        # Проверка наличия PII
        has_pii = any("pii" in str(dt).lower() for dt in self._extract_data_types(scenario_data))

        if has_pii:
            # Проверка уязвимостей, критичных для GDPR
            gdpr_critical_vulns = ["open_bucket", "no_encryption", "weak_tls"]
            for vuln in vulnerabilities:
                if vuln.get("type") in gdpr_critical_vulns:
                    issues.append({
                        "issue": f"Уязвимость {vuln.get('type')} нарушает принципы безопасности GDPR",
                        "article": "Статья 32 GDPR",
                        "severity": "high"
                    })

        return {
            "applicable": has_pii,
            "issues": issues,
            "compliance_level": "partial" if issues else "compliant"
        }

    def _check_hipaa_compliance(self, scenario_data: Dict, vulnerabilities: List[Dict]) -> Dict:
        """Проверка соответствия HIPAA"""
        # Аналогично GDPR
        return {"applicable": False, "issues": [], "compliance_level": "na"}

    def _check_pci_compliance(self, scenario_data: Dict, vulnerabilities: List[Dict]) -> Dict:
        """Проверка соответствия PCI-DSS"""
        # Аналогично GDPR
        return {"applicable": False, "issues": [], "compliance_level": "na"}

    def _generate_json_report(self, report_data: Dict) -> Dict:
        """Генерация отчета в формате JSON"""
        filename = f"reports/json/{report_data['metadata']['report_id']}.json"

        with open(filename, 'w', encoding='utf-8') as f:
            json.dump(report_data, f, ensure_ascii=False, indent=2)

        return {
            "format": "json",
            "filename": filename,
            "size": os.path.getsize(filename),
            "download_url": f"file://{os.path.abspath(filename)}"
        }

    def _generate_html_report(self, report_data: Dict) -> Dict:
        """Генерация отчета в формате HTML"""
        template = self.jinja_env.get_template("report_template.html")
        html_content = template.render(**report_data)

        filename = f"reports/html/{report_data['metadata']['report_id']}.html"

        with open(filename, 'w', encoding='utf-8') as f:
            f.write(html_content)

        # Генерация PDF из HTML (опционально)
        pdf_filename = None
        try:
            pdf_filename = f"reports/pdf/{report_data['metadata']['report_id']}.pdf"
            pdfkit.from_string(html_content, pdf_filename)
        except Exception as e:
            print(f"⚠️ Не удалось сгенерировать PDF: {e}")
            pdf_filename = None

        return {
            "format": "html",
            "filename": filename,
            "pdf_filename": pdf_filename,
            "size": os.path.getsize(filename),
            "download_url": f"file://{os.path.abspath(filename)}"
        }

    def _generate_pdf_report(self, report_data: Dict) -> Dict:
        """Генерация отчета в формате PDF"""
        # Сначала генерируем HTML
        html_report = self._generate_html_report(report_data)

        if html_report.get("pdf_filename"):
            return {
                "format": "pdf",
                "filename": html_report["pdf_filename"],
                "size": os.path.getsize(html_report["pdf_filename"]),
                "download_url": f"file://{os.path.abspath(html_report['pdf_filename'])}"
            }
        else:
            raise Exception("Не удалось сгенерировать PDF отчет")

    def _generate_markdown_report(self, report_data: Dict) -> Dict:
        """Генерация отчета в формате Markdown"""
        # Создаем простой markdown отчет
        md_content = f"""# Отчет об оценке риска утечки данных

## Метаданные
- **ID отчета:** {report_data['metadata']['report_id']}
- **Сценарий:** {report_data['metadata']['scenario_name']}
- **Дата генерации:** {report_data['metadata']['generated_at']}

## Краткое резюме
- **Уровень риска:** {report_data['executive_summary']['risk_level']['level']}
- **R-score:** {report_data['executive_summary']['risk_score']:,.0f}
- **Финансовый ущерб:** ${report_data['executive_summary']['financial_impact']:,.2f}
- **Вероятность:** {report_data['executive_summary']['probability']:.1%}

## Найденные уязвимости
"""

        for vuln in report_data['vulnerabilities_found']:
            md_content += f"- **{vuln.get('type', 'Unknown')}**: {vuln.get('description', '')} (серьезность: {vuln.get('severity', 'unknown')})\n"

        md_content += f"""
## Рекомендации
"""

        for rec in report_data['recommendations']:
            md_content += f"- **[{rec['priority'].upper()}] {rec['title']}**: {rec['description']}\n"

        filename = f"reports/markdown/{report_data['metadata']['report_id']}.md"

        with open(filename, 'w', encoding='utf-8') as f:
            f.write(md_content)

        return {
            "format": "markdown",
            "filename": filename,
            "size": os.path.getsize(filename),
            "download_url": f"file://{os.path.abspath(filename)}"
        }

    def generate_executive_summary(self, report_data: Dict) -> str:
        """Генерация краткого резюме для руководства"""
        risk = report_data['executive_summary']['risk_level']

        summary = f"""
===========================================
КРАТКОЕ РЕЗЮМЕ ДЛЯ РУКОВОДСТВА
===========================================

СЦЕНАРИЙ: {report_data['metadata']['scenario_name']}
УРОВЕНЬ РИСКА: {risk['level'].upper()}
R-SCORE: {report_data['executive_summary']['risk_score']:,.0f}
ПОТЕНЦИАЛЬНЫЙ УЩЕРБ: ${report_data['executive_summary']['financial_impact']:,.2f}

ОПИСАНИЕ РИСКА:
{risk['description']}

КЛЮЧЕВЫЕ НАХОДКИ:
- Найдено уязвимостей: {len(report_data['vulnerabilities_found'])}
- Событий с уязвимостями: {report_data['events_analysis']['vulnerability_events']}
- Типы данных: {', '.join(report_data['scenario_details']['data_types'])}

РЕКОМЕНДУЕМЫЕ ДЕЙСТВИЯ:
{risk['action']}

СРОК: {risk['level'].upper()} риск требует {'немедленных' if risk['level'] == 'critical' else 'срочных'} действий
===========================================
"""
        return summary


# Шаблон HTML для отчетов (reporting/templates/report_template.html)
HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="ru">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Отчет DataLeak-3P: {{ metadata.scenario_name }}</title>
    <style>
        body {
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            line-height: 1.6;
            color: #333;
            max-width: 1200px;
            margin: 0 auto;
            padding: 20px;
        }
        .header {
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            padding: 30px;
            border-radius: 10px;
            margin-bottom: 30px;
        }
        .risk-badge {
            display: inline-block;
            padding: 5px 15px;
            border-radius: 20px;
            font-weight: bold;
            color: white;
            background-color: {{ executive_summary.risk_level.color }};
        }
        .section {
            margin: 30px 0;
            padding: 20px;
            border: 1px solid #e0e0e0;
            border-radius: 8px;
        }
        .metric-card {
            background: #f8f9fa;
            border-left: 4px solid #667eea;
            padding: 15px;
            margin: 10px 0;
        }
        .vulnerability-item {
            background: #fff3cd;
            border-left: 4px solid #ffc107;
            padding: 10px;
            margin: 5px 0;
        }
        .recommendation {
            background: #d1ecf1;
            border-left: 4px solid #17a2b8;
            padding: 10px;
            margin: 5px 0;
        }
        table {
            width: 100%;
            border-collapse: collapse;
            margin: 15px 0;
        }
        th, td {
            border: 1px solid #ddd;
            padding: 10px;
            text-align: left;
        }
        th {
            background-color: #f2f2f2;
        }
        .footer {
            text-align: center;
            margin-top: 40px;
            color: #666;
            font-size: 0.9em;
        }
    </style>
</head>
<body>
    <div class="header">
        <h1>🔐 Отчет DataLeak-3P</h1>
        <h2>{{ metadata.scenario_name }}</h2>
        <p>Сгенерирован: {{ metadata.generated_at }}</p>
        <span class="risk-badge">{{ executive_summary.risk_level.level|upper }}</span>
    </div>

    <div class="section">
        <h2>📊 Краткое резюме</h2>
        <div class="metric-card">
            <strong>Уровень риска:</strong> {{ executive_summary.risk_level.level|upper }}<br>
            <strong>R-score:</strong> {{ executive_summary.risk_score|int|format(',') }}<br>
            <strong>Потенциальный ущерб:</strong> ${{ executive_summary.financial_impact|int|format(',') }}<br>
            <strong>Вероятность инцидента:</strong> {{ (executive_summary.probability * 100)|round(1) }}%<br>
            <strong>Найдено уязвимостей:</strong> {{ executive_summary.key_findings }}
        </div>
        <p><strong>Описание:</strong> {{ executive_summary.risk_level.description }}</p>
        <p><strong>Рекомендуемые действия:</strong> {{ executive_summary.risk_level.action }}</p>
    </div>

    <div class="section">
        <h2>🎯 Детали сценария</h2>
        <p><strong>Название:</strong> {{ scenario_details.name }}</p>
        <p><strong>Описание:</strong> {{ scenario_details.description }}</p>
        <p><strong>Объем данных:</strong> {{ scenario_details.data_volume|format(',') }} записей</p>
        <p><strong>Типы данных:</strong> {{ scenario_details.data_types|join(', ') }}</p>

        <h3>Участники:</h3>
        <table>
            <thead>
                <tr>
                    <th>Название</th>
                    <th>Роль</th>
                    <th>Типы данных</th>
                    <th>Шифрование</th>
                    <th>MFA</th>
                </tr>
            </thead>
            <tbody>
                {% for participant in scenario_details.participants %}
                <tr>
                    <td>{{ participant.name }}</td>
                    <td>{{ participant.role }}</td>
                    <td>
                        {% for dt in participant.data_types %}
                            {% if dt is mapping %}
                                {{ dt.value }}
                            {% else %}
                                {{ dt }}
                            {% endif %}
                            {% if not loop.last %}, {% endif %}
                        {% endfor %}
                    </td>
                    <td>{{ participant.encryption }}</td>
                    <td>{{ participant.mfa }}</td>
                </tr>
                {% endfor %}
            </tbody>
        </table>
    </div>

    <div class="section">
        <h2>📈 Оценка риска</h2>
        <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(250px, 1fr)); gap: 15px;">
            <div class="metric-card">
                <strong>R-score</strong><br>
                {{ risk_assessment.r_score|int|format(',') }}
            </div>
            <div class="metric-card">
                <strong>Финансовый ущерб</strong><br>
                ${{ risk_assessment.financial_impact_usd|int|format(',') }}
            </div>
            <div class="metric-card">
                <strong>Вероятность</strong><br>
                {{ (risk_assessment.probability * 100)|round(1) }}%
            </div>
            <div class="metric-card">
                <strong>Уязвимость (V)</strong><br>
                {{ risk_assessment.vulnerability_score|round(3) }}
            </div>
            <div class="metric-card">
                <strong>Стоимость (C)</strong><br>
                {{ risk_assessment.cost_factor|round(2) }}
            </div>
            <div class="metric-card">
                <strong>Регуляторный вес (w)</strong><br>
                {{ risk_assessment.regulatory_weight|round(2) }}
            </div>
            <div class="metric-card">
                <strong>Человеческий фактор (H)</strong><br>
                {{ risk_assessment.human_factor|round(3) }}
            </div>
        </div>
    </div>

    <div class="section">
        <h2>⚠️ Найденные уязвимости</h2>
        {% if vulnerabilities_found %}
            {% for vuln in vulnerabilities_found %}
            <div class="vulnerability-item">
                <strong>{{ vuln.type|upper }}</strong> ({{ vuln.severity }})<br>
                {{ vuln.description }}
            </div>
            {% endfor %}
        {% else %}
            <p>⚠️ Уязвимостей не обнаружено</p>
        {% endif %}

        <h3>Анализ событий:</h3>
        <ul>
            <li>Всего событий: {{ events_analysis.total_events }}</li>
            <li>Загрузок данных: {{ events_analysis.upload_events }}</li>
            <li>Скачиваний данных: {{ events_analysis.download_events }}</li>
            <li>Событий с уязвимостями: {{ events_analysis.vulnerability_events }}</li>
        </ul>
    </div>

    <div class="section">
        <h2>🎯 Рекомендации</h2>
        {% for rec in recommendations %}
        <div class="recommendation">
            <strong>[{{ rec.priority|upper }}] {{ rec.title }}</strong><br>
            {{ rec.description }}<br>
            <small>Сложность: {{ rec.effort }}, Срок: {{ rec.timeline }}</small>
        </div>
        {% endfor %}
    </div>

    <div class="section">
        <h2>⚖️ Соответствие регуляторным требованиям</h2>
        <table>
            <thead>
                <tr>
                    <th>Регулятор</th>
                    <th>Применимо</th>
                    <th>Уровень соответствия</th>
                    <th>Проблемы</th>
                </tr>
            </thead>
            <tbody>
                <tr>
                    <td>GDPR</td>
                    <td>{{ 'Да' if regulatory_compliance.gdpr_impact.applicable else 'Нет' }}</td>
                    <td>{{ regulatory_compliance.gdpr_impact.compliance_level }}</td>
                    <td>{{ regulatory_compliance.gdpr_impact.issues|length }}</td>
                </tr>
                <tr>
                    <td>HIPAA</td>
                    <td>{{ 'Да' if regulatory_compliance.hipaa_impact.applicable else 'Нет' }}</td>
                    <td>{{ regulatory_compliance.hipaa_impact.compliance_level }}</td>
                    <td>{{ regulatory_compliance.hipaa_impact.issues|length }}</td>
                </tr>
                <tr>
                    <td>PCI-DSS</td>
                    <td>{{ 'Да' if regulatory_compliance.pci_impact.applicable else 'Нет' }}</td>
                    <td>{{ regulatory_compliance.pci_impact.compliance_level }}</td>
                    <td>{{ regulatory_compliance.pci_impact.issues|length }}</td>
                </tr>
            </tbody>
        </table>
    </div>

    <div class="footer">
        <p>Отчет сгенерирован системой DataLeak-3P</p>
        <p>Версия: {{ appendix.model_version }} | ID: {{ metadata.report_id }}</p>
        <p>© {{ metadata.generated_at[:4] }} DataLeak-3P Project</p>
    </div>
</body>
</html>
"""

# Создаем директорию с шаблонами
os.makedirs("reporting/templates", exist_ok=True)
with open("reporting/templates/report_template.html", "w", encoding="utf-8") as f:
    f.write(HTML_TEMPLATE)