"""
Расчет R-score по расширенной формуле
"""

import numpy as np
from typing import Dict, List, Tuple
from dataclasses import dataclass


@dataclass
class RiskParameters:
    """Параметры для расчета риска"""
    vulnerability_score: float  # V (0-1)
    cost_factor: float  # C (стоимость в USD)
    probability: float  # P (0-1)
    regulatory_weight: float  # w (регуляторный вес)
    human_factor: float  # H (человеческий фактор, 0-1)
    interaction_coefficient: float = 0.3  # α (коэффициент взаимодействия)


class RiskCalculator:
    """Калькулятор риска с расширенной моделью"""

    def __init__(self):
        self.k = 0.12  # Калибровочный коэффициент
        self.cache = {}

    def calculate_r_score(self, params: RiskParameters) -> float:
        """
        Расчет R-score по расширенной формуле:
        R = w * [V*C*P + α*(V*P) + β*(V*C)]
        где α - коэффициент взаимодействия V и P
        """

        # Базовый линейный компонент
        linear_component = params.vulnerability_score * params.cost_factor * params.probability

        # Компонент взаимодействия уязвимости и вероятности
        interaction_vp = params.interaction_coefficient * (params.vulnerability_score * params.probability)

        # Учет человеческого фактора в вероятности
        probability_with_hf = params.probability * (1 + params.human_factor)

        # Финальный расчет с регуляторным весом
        r_score = params.regulatory_weight * (
                linear_component +
                interaction_vp
        ) * probability_with_hf

        return r_score

    def calculate_with_monte_carlo(self, params: RiskParameters,
                                   iterations: int = 10000) -> Dict:
        """
        Расчет риска с использованием метода Монте-Карло
        для учета неопределенности параметров
        """
        # Генерация случайных параметров с нормальным распределением
        np.random.seed(42)  # Для воспроизводимости

        # Средние значения и стандартные отклонения
        means = {
            'V': params.vulnerability_score,
            'C': params.cost_factor,
            'P': params.probability,
            'w': params.regulatory_weight,
            'H': params.human_factor
        }

        # Стандартные отклонения (10% от среднего)
        stds = {k: v * 0.1 for k, v in means.items()}

        # Массивы для результатов
        r_scores = np.zeros(iterations)
        financial_impacts = np.zeros(iterations)

        for i in range(iterations):
            # Генерация случайных параметров
            v = max(0, min(1, np.random.normal(means['V'], stds['V'])))
            c = max(0, np.random.normal(means['C'], stds['C']))
            p = max(0, min(1, np.random.normal(means['P'], stds['P'])))
            w = max(0.5, np.random.normal(means['w'], stds['w']))
            h = max(0, min(1, np.random.normal(means['H'], stds['H'])))

            # Расчет R-score
            temp_params = RiskParameters(
                vulnerability_score=v,
                cost_factor=c,
                probability=p,
                regulatory_weight=w,
                human_factor=h,
                interaction_coefficient=params.interaction_coefficient
            )

            r_score = self.calculate_r_score(temp_params)
            r_scores[i] = r_score
            financial_impacts[i] = r_score * self.k

        # Статистика
        return {
            'mean_r_score': float(np.mean(r_scores)),
            'median_r_score': float(np.median(r_scores)),
            'std_r_score': float(np.std(r_scores)),
            'p95_r_score': float(np.percentile(r_scores, 95)),
            'p5_r_score': float(np.percentile(r_scores, 5)),
            'mean_financial_impact': float(np.mean(financial_impacts)),
            'median_financial_impact': float(np.median(financial_impacts)),
            'confidence_interval': (
                float(np.percentile(financial_impacts, 2.5)),
                float(np.percentile(financial_impacts, 97.5))
            ),
            'risk_percentiles': {
                'low': float(np.percentile(r_scores, 25)),
                'medium': float(np.percentile(r_scores, 50)),
                'high': float(np.percentile(r_scores, 75)),
                'critical': float(np.percentile(r_scores, 90))
            }
        }

    def calculate_sensitivity(self, params: RiskParameters,
                              variations: float = 0.1) -> Dict:
        """
        Анализ чувствительности R-score к изменениям параметров
        """
        base_r = self.calculate_r_score(params)
        sensitivity = {}

        # Вариация каждого параметра
        parameters = {
            'V': params.vulnerability_score,
            'C': params.cost_factor,
            'P': params.probability,
            'w': params.regulatory_weight,
            'H': params.human_factor,
            'α': params.interaction_coefficient
        }

        for param_name, param_value in parameters.items():
            # Увеличение на variations%
            increased_value = param_value * (1 + variations)

            # Создание модифицированных параметров
            mod_params = RiskParameters(
                vulnerability_score=increased_value if param_name == 'V' else params.vulnerability_score,
                cost_factor=increased_value if param_name == 'C' else params.cost_factor,
                probability=increased_value if param_name == 'P' else params.probability,
                regulatory_weight=increased_value if param_name == 'w' else params.regulatory_weight,
                human_factor=increased_value if param_name == 'H' else params.human_factor,
                interaction_coefficient=increased_value if param_name == 'α' else params.interaction_coefficient
            )

            mod_r = self.calculate_r_score(mod_params)
            delta = mod_r - base_r
            delta_percent = (delta / base_r) * 100 if base_r > 0 else 0

            sensitivity[param_name] = {
                'base_value': param_value,
                'modified_value': increased_value,
                'base_r': base_r,
                'modified_r': mod_r,
                'delta': delta,
                'delta_percent': delta_percent,
                'elasticity': delta_percent / (variations * 100)  # Эластичность
            }

        # Сортировка по влиянию
        sorted_sensitivity = dict(sorted(
            sensitivity.items(),
            key=lambda x: abs(x[1]['delta_percent']),
            reverse=True
        ))

        return sorted_sensitivity

    def calculate_what_if(self, base_params: RiskParameters,
                          changes: Dict[str, float]) -> Dict:
        """
        What-If анализ: расчет изменений R-score при модификации параметров
        """
        # Применение изменений
        mod_params = RiskParameters(
            vulnerability_score=changes.get('V', base_params.vulnerability_score),
            cost_factor=changes.get('C', base_params.cost_factor),
            probability=changes.get('P', base_params.probability),
            regulatory_weight=changes.get('w', base_params.regulatory_weight),
            human_factor=changes.get('H', base_params.human_factor),
            interaction_coefficient=changes.get('α', base_params.interaction_coefficient)
        )

        # Расчет R-score
        base_r = self.calculate_r_score(base_params)
        mod_r = self.calculate_r_score(mod_params)

        # Разница
        delta_r = mod_r - base_r
        delta_percent = (delta_r / base_r) * 100 if base_r > 0 else 0

        # Финансовый ущерб
        base_impact = base_r * self.k
        mod_impact = mod_r * self.k
        delta_impact = mod_impact - base_impact

        return {
            'base_scenario': {
                'r_score': base_r,
                'financial_impact': base_impact,
                'parameters': {
                    'V': base_params.vulnerability_score,
                    'C': base_params.cost_factor,
                    'P': base_params.probability,
                    'w': base_params.regulatory_weight,
                    'H': base_params.human_factor,
                    'α': base_params.interaction_coefficient
                }
            },
            'modified_scenario': {
                'r_score': mod_r,
                'financial_impact': mod_impact,
                'parameters': {
                    'V': mod_params.vulnerability_score,
                    'C': mod_params.cost_factor,
                    'P': mod_params.probability,
                    'w': mod_params.regulatory_weight,
                    'H': mod_params.human_factor,
                    'α': mod_params.interaction_coefficient
                }
            },
            'differences': {
                'delta_r': delta_r,
                'delta_percent': delta_percent,
                'delta_financial': delta_impact,
                'improvement': delta_r < 0  # True если риск уменьшился
            },
            'effectiveness': {
                'risk_reduction_percent': -delta_percent if delta_r < 0 else 0,
                'cost_benefit_ratio': -delta_impact / max(0.01, abs(sum(changes.values()))),
                'most_effective_change': self._identify_most_effective_change(base_params, changes)
            }
        }

    def _identify_most_effective_change(self, base_params: RiskParameters,
                                        changes: Dict[str, float]) -> str:
        """Определение наиболее эффективного изменения"""
        if not changes:
            return "no_changes"

        sensitivities = self.calculate_sensitivity(base_params)

        # Находим изменение с наибольшим влиянием на риск
        max_impact = 0
        most_effective = ""

        for param_name, change_value in changes.items():
            if param_name in sensitivities:
                impact = abs(sensitivities[param_name]['delta_percent'])
                if impact > max_impact:
                    max_impact = impact
                    most_effective = param_name

        return most_effective

    def calibrate_coefficient_k(self, historical_data: List[Tuple[float, float]]) -> float:
        """
        Калибровка коэффициента k на основе исторических данных
        historical_data: список кортежей (predicted_r, actual_loss)
        """
        if not historical_data:
            return self.k

        predicted_sum = sum(p[0] for p in historical_data)
        actual_sum = sum(p[1] for p in historical_data)

        # Новый коэффициент k
        new_k = actual_sum / predicted_sum if predicted_sum > 0 else self.k

        # Вычисление доверительного интервала
        ratios = [actual / predicted for predicted, actual in historical_data if predicted > 0]
        if ratios:
            mean_k = np.mean(ratios)
            std_k = np.std(ratios)
            confidence_interval = (
                mean_k - 1.96 * std_k / np.sqrt(len(ratios)),
                mean_k + 1.96 * std_k / np.sqrt(len(ratios))
            )

            print(f"📊 Калибровка коэффициента k:")
            print(f"   Старый k: {self.k:.4f}")
            print(f"   Новый k: {new_k:.4f}")
            print(f"   95% доверительный интервал: ({confidence_interval[0]:.4f}, {confidence_interval[1]:.4f})")

        self.k = new_k
        return self.k