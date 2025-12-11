"""
CLI интерфейс для DataLeak-3P
"""

import asyncio
import sys
from typing import Optional
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn

from core.engine import CoreEngine
from core.models import Scenario
from core.scenarios import SCENARIO_TEMPLATES

console = Console()


class CLIInterface:
    def __init__(self):
        self.engine = CoreEngine()

    def run(self):
        """Запуск CLI интерфейса"""
        console.print(Panel.fit(
            "[bold blue]DataLeak-3P Prototype[/bold blue]\n"
            "Симулятор утечек данных через третьих лиц",
            subtitle="v1.0"
        ))

        while True:
            console.print("\n[bold]Меню:[/bold]")
            console.print("1. 📋 Список сценариев")
            console.print("2. 🚀 Запуск сценария")
            console.print("3. 🔍 What-If анализ")
            console.print("4. 📊 Показать результаты")
            console.print("5. 🚪 Выход")

            choice = input("\nВыберите действие (1-5): ").strip()

            if choice == "1":
                self.list_scenarios()
            elif choice == "2":
                asyncio.run(self.run_scenario())
            elif choice == "3":
                asyncio.run(self.what_if_analysis())
            elif choice == "4":
                self.show_results()
            elif choice == "5":
                console.print("[green]Выход из программы[/green]")
                sys.exit(0)
            else:
                console.print("[red]Неверный выбор[/red]")

    def list_scenarios(self):
        """Показать список сценариев"""
        table = Table(title="📋 Доступные сценарии")
        table.add_column("ID", style="cyan")
        table.add_column("Название", style="green")
        table.add_column("Описание", style="white")
        table.add_column("Участники", style="yellow")

        for scenario in SCENARIO_TEMPLATES:
            participants = ", ".join([p.name for p in scenario.participants[:2]])
            if len(scenario.participants) > 2:
                participants += "..."

            table.add_row(
                scenario.id,
                scenario.name,
                scenario.description[:50] + "...",
                participants
            )

        console.print(table)

    async def run_scenario(self):
        """Запуск сценария"""
        console.print("\n[bold]Запуск сценария:[/bold]")

        # Выбор сценария
        for i, scenario in enumerate(SCENARIO_TEMPLATES, 1):
            console.print(f"{i}. {scenario.name}")

        try:
            choice = int(input("\nВыберите сценарий (номер): ")) - 1
            if 0 <= choice < len(SCENARIO_TEMPLATES):
                scenario = SCENARIO_TEMPLATES[choice]

                with Progress(
                        SpinnerColumn(),
                        TextColumn("[progress.description]{task.description}"),
                        console=console
                ) as progress:
                    task = progress.add_task("Запуск сценария...", total=None)

                    # Запуск сценария
                    risk_result = await self.engine.run_scenario(scenario)

                    progress.update(task, completed=100)

                # Показать результаты
                self._display_risk_result(risk_result)

            else:
                console.print("[red]Неверный выбор[/red]")
        except ValueError:
            console.print("[red]Введите номер[/red]")

    async def what_if_analysis(self):
        """What-If анализ"""
        console.print("\n[bold]What-If анализ:[/bold]")

        # Выбор сценария
        for i, scenario in enumerate(SCENARIO_TEMPLATES, 1):
            console.print(f"{i}. {scenario.name}")

        try:
            choice = int(input("\nВыберите сценарий (номер): ")) - 1
            if 0 <= choice < len(SCENARIO_TEMPLATES):
                scenario = SCENARIO_TEMPLATES[choice]

                console.print("\n[bold]Изменение параметров:[/bold]")
                console.print("1. Включить MFA")
                console.print("2. Усилить шифрование")
                console.print("3. Обновить TLS")
                console.print("4. Уменьшить человеческий фактор")

                param_choice = input("\nВыберите изменение (1-4): ").strip()

                changes = {}
                if param_choice == "1":
                    changes["mfa"] = "enabled"
                elif param_choice == "2":
                    changes["encryption"] = "both"
                elif param_choice == "3":
                    changes["tls_version"] = "1.3"
                elif param_choice == "4":
                    changes["human_factor_score"] = 0.1

                if changes:
                    console.print(f"\n📊 Применение изменений: {changes}")

                    with console.status("[bold green]Выполнение What-If анализа..."):
                        result = await self.engine.run_what_if(scenario, changes)

                    self._display_risk_result(result)

                    # Сравнение с исходным
                    original_result = await self.engine.risk_analyzer.quick_calculate(scenario)
                    delta = result.r_score - original_result.r_score
                    delta_percent = (delta / original_result.r_score) * 100

                    console.print(f"\n[bold]Сравнение:[/bold]")
                    console.print(f"ΔR-score: {delta:+.2f} ({delta_percent:+.1f}%)")
                    console.print(
                        f"ΔФинансовый ущерб: ${(result.financial_impact - original_result.financial_impact):+.2f}")

            else:
                console.print("[red]Неверный выбор[/red]")
        except ValueError:
            console.print("[red]Введите номер[/red]")

    def _display_risk_result(self, result):
        """Отображение результатов риска"""
        console.print("\n" + "=" * 50)
        console.print("[bold green]📊 РЕЗУЛЬТАТЫ ОЦЕНКИ РИСКА[/bold green]")
        console.print("=" * 50)

        table = Table(show_header=False)
        table.add_column("Параметр", style="cyan")
        table.add_column("Значение", style="white")

        table.add_row("R-score", f"{result.r_score:.2f}")
        table.add_row("Финансовый ущерб", f"${result.financial_impact:,.2f}")
        table.add_row("Вероятность", f"{result.probability:.1%}")
        table.add_row("Уязвимость (V)", f"{result.vulnerability_score:.3f}")
        table.add_row("Стоимость (C)", f"{result.cost_factor:.2f}")
        table.add_row("Регуляторный вес (w)", f"{result.regulatory_weight:.2f}")
        table.add_row("Человеческий фактор (H)", f"{result.human_factor:.3f}")

        console.print(table)

        # Интерпретация риска
        if result.r_score > 1000000:
            risk_level = "[bold red]КРИТИЧЕСКИЙ[/bold red]"
            recommendation = "Требуется немедленное вмешательство"
        elif result.r_score > 500000:
            risk_level = "[red]ВЫСОКИЙ[/red]"
            recommendation = "Требуется усиление контроля"
        elif result.r_score > 100000:
            risk_level = "[yellow]СРЕДНИЙ[/yellow]"
            recommendation = "Рекомендуется пересмотр политик"
        else:
            risk_level = "[green]НИЗКИЙ[/green]"
            recommendation = "Приемлемый уровень риска"

        console.print(f"\n[bold]Уровень риска:[/bold] {risk_level}")
        console.print(f"[bold]Рекомендация:[/bold] {recommendation}")

    def show_results(self):
        """Показать сохраненные результаты"""
        import glob
        import json

        results_files = glob.glob("results/*.json")

        if not results_files:
            console.print("[yellow]Нет сохраненных результатов[/yellow]")
            return

        console.print(f"\n[bold]Найдено результатов: {len(results_files)}[/bold]")

        for file in results_files[-5:]:  # Последние 5 результатов
            with open(file, 'r') as f:
                data = json.load(f)

            console.print(f"\n📁 {file}")
            console.print(f"  R-score: {data['risk_result']['r_score']}")
            console.print(f"  Ущерб: ${data['risk_result']['financial_impact']:,.2f}")
            console.print(f"  Время: {data['risk_result']['timestamp']}")