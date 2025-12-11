"""
Загрузчик данных CVSS из различных источников
"""

import json
import csv
import requests
from typing import Dict, List, Optional
from datetime import datetime, timedelta
import sqlite3
from pathlib import Path


class CVSSLoader:
    """Загрузчик данных Common Vulnerability Scoring System"""

    def __init__(self, cache_dir: str = "data/cvss"):
        self.cache_dir = Path(cache_dir)
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.cache_file = self.cache_dir / "cvss_cache.db"
        self._init_database()

    def _init_database(self):
        """Инициализация SQLite базы данных для кеширования"""
        conn = sqlite3.connect(str(self.cache_file))
        cursor = conn.cursor()

        # Таблица уязвимостей
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS vulnerabilities (
                cve_id TEXT PRIMARY KEY,
                cvss_score REAL,
                cvss_vector TEXT,
                description TEXT,
                published_date TEXT,
                last_modified_date TEXT,
                severity TEXT,
                exploitability_score REAL,
                impact_score REAL,
                source TEXT,
                loaded_at TEXT
            )
        ''')

        # Таблица метрик
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS cvss_metrics (
                metric_name TEXT,
                metric_value TEXT,
                numeric_value REAL,
                description TEXT,
                source TEXT,
                PRIMARY KEY (metric_name, metric_value)
            )
        ''')

        conn.commit()
        conn.close()

    def load_from_nvd_api(self, cve_id: str = None,
                          start_index: int = 0,
                          results_per_page: int = 20) -> List[Dict]:
        """
        Загрузка данных из NVD (National Vulnerability Database) API
        Note: В реальной системе требуется API ключ
        """
        vulnerabilities = []

        try:
            if cve_id:
                # Загрузка конкретной CVE
                url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve_id}"
            else:
                # Загрузка последних уязвимостей
                url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?startIndex={start_index}&resultsPerPage={results_per_page}"

            headers = {
                "User-Agent": "DataLeak-3P/1.0 (security research tool)"
            }

            response = requests.get(url, headers=headers, timeout=30)

            if response.status_code == 200:
                data = response.json()

                for item in data.get("vulnerabilities", []):
                    cve = item.get("cve", {})
                    cve_id = cve.get("id", "")

                    # Извлечение CVSS данных
                    metrics = cve.get("metrics", {})
                    cvss_data = self._extract_cvss_data(metrics)

                    vulnerability = {
                        "cve_id": cve_id,
                        "description": self._extract_description(cve),
                        "published_date": cve.get("published", ""),
                        "last_modified_date": cve.get("lastModified", ""),
                        "cvss_score": cvss_data.get("baseScore", 0.0),
                        "cvss_vector": cvss_data.get("vectorString", ""),
                        "severity": cvss_data.get("baseSeverity", "MEDIUM"),
                        "exploitability_score": cvss_data.get("exploitabilityScore", 0.0),
                        "impact_score": cvss_data.get("impactScore", 0.0),
                        "source": "nvd_api"
                    }

                    vulnerabilities.append(vulnerability)
                    self._save_to_cache(vulnerability)

                print(f"✅ Загружено {len(vulnerabilities)} уязвимостей из NVD API")
            else:
                print(f"⚠️ Ошибка NVD API: {response.status_code}")

        except requests.exceptions.RequestException as e:
            print(f"⚠️ Ошибка подключения к NVD API: {e}")
            # Используем локальные данные
            vulnerabilities = self.load_from_cache()

        return vulnerabilities

    def _extract_cvss_data(self, metrics: Dict) -> Dict:
        """Извлечение CVSS данных из структуры NVD"""
        cvss_data = {
            "baseScore": 0.0,
            "vectorString": "",
            "baseSeverity": "MEDIUM",
            "exploitabilityScore": 0.0,
            "impactScore": 0.0
        }

        # Поиск CVSS v3.1 данных
        if "cvssMetricV31" in metrics:
            cvss_list = metrics["cvssMetricV31"]
            if cvss_list:
                cvss = cvss_list[0].get("cvssData", {})
                cvss_data.update({
                    "baseScore": cvss.get("baseScore", 0.0),
                    "vectorString": cvss.get("vectorString", ""),
                    "baseSeverity": cvss.get("baseSeverity", "MEDIUM")
                })

        # Поиск CVSS v3.0 данных
        elif "cvssMetricV30" in metrics:
            cvss_list = metrics["cvssMetricV30"]
            if cvss_list:
                cvss = cvss_list[0].get("cvssData", {})
                cvss_data.update({
                    "baseScore": cvss.get("baseScore", 0.0),
                    "vectorString": cvss.get("vectorString", ""),
                    "baseSeverity": cvss.get("baseSeverity", "MEDIUM")
                })

        # Поиск CVSS v2.0 данных
        elif "cvssMetricV2" in metrics:
            cvss_list = metrics["cvssMetricV2"]
            if cvss_list:
                cvss = cvss_list[0].get("cvssData", {})
                cvss_data.update({
                    "baseScore": cvss.get("baseScore", 0.0),
                    "vectorString": cvss.get("vectorString", ""),
                    "baseSeverity": self._cvss2_severity(cvss.get("baseScore", 0.0))
                })

        return cvss_data

    def _cvss2_severity(self, score: float) -> str:
        """Конвертация CVSS v2 оценки в уровень серьезности"""
        if score >= 7.0:
            return "HIGH"
        elif score >= 4.0:
            return "MEDIUM"
        else:
            return "LOW"

    def _extract_description(self, cve: Dict) -> str:
        """Извлечение описания из CVE"""
        descriptions = cve.get("descriptions", [])
        for desc in descriptions:
            if desc.get("lang", "") == "en":
                return desc.get("value", "No description available")
        return "No description available"

    def load_from_file(self, filepath: str) -> List[Dict]:
        """Загрузка данных из локального файла"""
        path = Path(filepath)

        if not path.exists():
            print(f"⚠️ Файл не найден: {filepath}")
            return []

        vulnerabilities = []

        try:
            if path.suffix == '.json':
                with open(path, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                    vulnerabilities = data.get("vulnerabilities", [])

            elif path.suffix == '.csv':
                with open(path, 'r', encoding='utf-8') as f:
                    reader = csv.DictReader(f)
                    for row in reader:
                        vulnerabilities.append(row)

            print(f"✅ Загружено {len(vulnerabilities)} уязвимостей из {filepath}")

            # Сохранение в кеш
            for vuln in vulnerabilities:
                self._save_to_cache(vuln)

        except Exception as e:
            print(f"❌ Ошибка загрузки из файла {filepath}: {e}")

        return vulnerabilities

    def load_from_cache(self, max_age_days: int = 30) -> List[Dict]:
        """Загрузка данных из кеша"""
        conn = sqlite3.connect(str(self.cache_file))
        cursor = conn.cursor()

        cutoff_date = (datetime.now() - timedelta(days=max_age_days)).isoformat()

        cursor.execute('''
            SELECT * FROM vulnerabilities 
            WHERE loaded_at > ? 
            ORDER BY cvss_score DESC
            LIMIT 100
        ''', (cutoff_date,))

        rows = cursor.fetchall()
        columns = [description[0] for description in cursor.description]

        vulnerabilities = []
        for row in rows:
            vuln = dict(zip(columns, row))
            vulnerabilities.append(vuln)

        conn.close()

        print(f"✅ Загружено {len(vulnerabilities)} уязвимостей из кеша")
        return vulnerabilities

    def _save_to_cache(self, vulnerability: Dict):
        """Сохранение уязвимости в кеш"""
        conn = sqlite3.connect(str(self.cache_file))
        cursor = conn.cursor()

        cursor.execute('''
            INSERT OR REPLACE INTO vulnerabilities 
            (cve_id, cvss_score, cvss_vector, description, published_date, 
             last_modified_date, severity, exploitability_score, impact_score, source, loaded_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (
            vulnerability.get("cve_id"),
            vulnerability.get("cvss_score", 0.0),
            vulnerability.get("cvss_vector", ""),
            vulnerability.get("description", ""),
            vulnerability.get("published_date", ""),
            vulnerability.get("last_modified_date", ""),
            vulnerability.get("severity", "MEDIUM"),
            vulnerability.get("exploitability_score", 0.0),
            vulnerability.get("impact_score", 0.0),
            vulnerability.get("source", "unknown"),
            datetime.now().isoformat()
        ))

        conn.commit()
        conn.close()

    def get_vulnerability_stats(self) -> Dict:
        """Получение статистики по уязвимостям"""
        conn = sqlite3.connect(str(self.cache_file))
        cursor = conn.cursor()

        stats = {}

        # Общее количество
        cursor.execute("SELECT COUNT(*) FROM vulnerabilities")
        stats["total_vulnerabilities"] = cursor.fetchone()[0]

        # По серьезности
        cursor.execute("""
            SELECT severity, COUNT(*) as count 
            FROM vulnerabilities 
            GROUP BY severity 
            ORDER BY count DESC
        """)
        stats["by_severity"] = dict(cursor.fetchall())

        # Средний CVSS
        cursor.execute("SELECT AVG(cvss_score) FROM vulnerabilities")
        stats["average_cvss"] = cursor.fetchone()[0]

        # Распределение по времени
        cursor.execute("""
            SELECT DATE(published_date) as date, COUNT(*) as count
            FROM vulnerabilities
            WHERE published_date > DATE('now', '-30 days')
            GROUP BY DATE(published_date)
            ORDER BY date DESC
        """)
        stats["recent_by_date"] = dict(cursor.fetchall())

        conn.close()

        return stats

    def search_vulnerabilities(self, query: str, min_score: float = 0.0,
                               max_score: float = 10.0) -> List[Dict]:
        """Поиск уязвимостей"""
        conn = sqlite3.connect(str(self.cache_file))
        cursor = conn.cursor()

        cursor.execute('''
            SELECT * FROM vulnerabilities 
            WHERE (cve_id LIKE ? OR description LIKE ?)
            AND cvss_score BETWEEN ? AND ?
            ORDER BY cvss_score DESC
            LIMIT 50
        ''', (f"%{query}%", f"%{query}%", min_score, max_score))

        rows = cursor.fetchall()
        columns = [description[0] for description in cursor.description]

        vulnerabilities = []
        for row in rows:
            vuln = dict(zip(columns, row))
            vulnerabilities.append(vuln)

        conn.close()

        return vulnerabilities

    def load_base_metrics(self) -> Dict:
        """Загрузка базовых метрик CVSS"""
        metrics_file = self.cache_dir / "cvss_base_scores.json"

        if metrics_file.exists():
            with open(metrics_file, 'r', encoding='utf-8') as f:
                return json.load(f)
        else:
            # Возвращаем стандартные метрики
            return {
                "metrics": {
                    "attack_vector": {
                        "network": 0.85,
                        "adjacent": 0.62,
                        "local": 0.55,
                        "physical": 0.2
                    },
                    "attack_complexity": {
                        "low": 0.77,
                        "high": 0.44
                    },
                    "privileges_required": {
                        "none": 0.85,
                        "low": 0.62,
                        "high": 0.27
                    },
                    "user_interaction": {
                        "none": 0.85,
                        "required": 0.62
                    }
                }
            }

    def calculate_custom_cvss(self, parameters: Dict) -> float:
        """
        Расчет кастомного CVSS score на основе параметров

        Parameters:
            attack_vector: "network", "adjacent", "local", "physical"
            attack_complexity: "low", "high"
            privileges_required: "none", "low", "high"
            user_interaction: "none", "required"
            scope: "unchanged", "changed"
            confidentiality: "none", "low", "high"
            integrity: "none", "low", "high"
            availability: "none", "low", "high"
        """
        metrics = self.load_base_metrics()["metrics"]

        # Базовая формула CVSS v3.1 (упрощенная)
        try:
            av = metrics["attack_vector"].get(parameters.get("attack_vector", "network"), 0.85)
            ac = metrics["attack_complexity"].get(parameters.get("attack_complexity", "low"), 0.77)
            pr = metrics["privileges_required"].get(parameters.get("privileges_required", "none"), 0.85)
            ui = metrics["user_interaction"].get(parameters.get("user_interaction", "none"), 0.85)

            # Влияние (CIA)
            c = {"none": 0, "low": 0.22, "high": 0.56}.get(parameters.get("confidentiality", "none"), 0)
            i = {"none": 0, "low": 0.22, "high": 0.56}.get(parameters.get("integrity", "none"), 0)
            a = {"none": 0, "low": 0.22, "high": 0.56}.get(parameters.get("availability", "none"), 0)

            # Scope
            scope = parameters.get("scope", "unchanged")
            scope_multiplier = 1.0 if scope == "unchanged" else 1.08

            # Расчет ISS (Impact Sub-Score)
            iss = 1 - ((1 - c) * (1 - i) * (1 - a))

            # Расчет Impact
            impact = 6.42 * iss

            if scope == "changed":
                impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15

            # Расчет Exploitability
            exploitability = 8.22 * av * ac * pr * ui

            # Базовый score
            if impact <= 0:
                base_score = 0.0
            else:
                if scope == "unchanged":
                    base_score = min(10.0, impact + exploitability)
                else:
                    base_score = min(10.0, 1.08 * (impact + exploitability))

            return round(base_score, 1)

        except Exception as e:
            print(f"❌ Ошибка расчета CVSS: {e}")
            return 5.0  # Средний score по умолчанию