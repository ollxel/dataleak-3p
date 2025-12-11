"""
Streamlit веб-демо для DataLeak-3P
"""

import streamlit as st
import asyncio
import pandas as pd
import plotly.graph_objects as go
from datetime import datetime

from core.engine import CoreEngine
from core.scenarios import SCENARIO_TEMPLATES

st.set_page_config(
    page_title="DataLeak-3P Demo",
    page_icon="🔐",
    layout="wide"
)


@st.cache_resource
def get_engine():
    return CoreEngine()


def main():
    st.title("🔐 DataLeak-3P Demo")
    st.markdown("Симулятор утечек данных через третьих лиц")

    # Боковая панель
    with st.sidebar:
        st.header("Настройки")

        mode = st.selectbox(
            "Режим",
            ["📋 Обзор сценариев", "🚀 Запуск сценария", "🔍 What-If анализ", "📊 История"]
        )

        st.divider()

        # Быстрые действия
        if st.button("🔄 Обновить кеш"):
            st.cache_resource.clear()
            st.rerun()

    # Основное содержимое
    if mode == "📋 Обзор сценариев":
        show_scenarios_overview()
    elif mode == "🚀 Запуск сценария":
        run_scenario()
    elif mode == "🔍 What-If анализ":
        what_if_analysis()
    elif mode == "📊 История":
        show_history()


def show_scenarios_overview():
    st.header("📋 Доступные сценарии")

    for i, scenario in enumerate(SCENARIO_TEMPLATES):
        with st.expander(f"**{scenario.name}** (ID: {scenario.id})", expanded=i == 0):
            col1, col2 = st.columns([2, 1])

            with col1:
                st.markdown(f"**Описание:** {scenario.description}")

                st.markdown("**Участники:**")
                for participant in scenario.participants:
                    st.markdown(f"- {participant.name} ({participant.role})")

                if scenario.vulnerabilities:
                    st.markdown("**Уязвимости:**")
                    for vuln in scenario.vulnerabilities:
                        st.markdown(f"- {vuln.cve_id}: {vuln.description} (CVSS: {vuln.cvss_score})")

            with col2:
                st.metric("Объем данных", f"{scenario.data_volume:,} записей")
                st.metric("Человеческий фактор", f"{scenario.human_factor_score:.2f}")

                # Быстрый расчет риска
                if st.button(f"Быстрая оценка", key=f"quick_{scenario.id}"):
                    with st.spinner("Расчет..."):
                        engine = get_engine()
                        result = asyncio.run(
                            engine.risk_analyzer.quick_calculate(scenario)
                        )

                    col1, col2 = st.columns(2)
                    col1.metric("R-score", f"{result.r_score:,.0f}")
                    col2.metric("Ущерб", f"${result.financial_impact:,.0f}")


def run_scenario():
    st.header("🚀 Запуск сценария")

    # Выбор сценария
    scenario_names = [s.name for s in SCENARIO_TEMPLATES]
    selected_name = st.selectbox("Выберите сценарий", scenario_names)

    selected_scenario = next(s for s in SCENARIO_TEMPLATES if s.name == selected_name)

    # Детали сценария
    st.subheader("Детали сценария")

    col1, col2, col3 = st.columns(3)
    with col1:
        st.info(f"**ID:** {selected_scenario.id}")
        st.info(f"**Записей:** {selected_scenario.data_volume:,}")

    with col2:
        participants = ", ".join([p.name for p in selected_scenario.participants])
        st.info(f"**Участники:** {participants}")

    with col3:
        st.info(f"**Уязвимости:** {len(selected_scenario.vulnerabilities)}")

    # Кнопка запуска
    if st.button("🚀 Запустить симуляцию", type="primary"):
        with st.spinner("Выполнение симуляции..."):
            engine = get_engine()

            # Прогресс бар
            progress_bar = st.progress(0)

            for i in range(100):
                progress_bar.progress(i + 1)
                # Имитация работы

            # Запуск сценария
            result = asyncio.run(engine.run_scenario(selected_scenario))

        # Отображение результатов
        show_results(result)


def what_if_analysis():
    st.header("🔍 What-If анализ")

    # Выбор сценария
    scenario_names = [s.name for s in SCENARIO_TEMPLATES]
    selected_name = st.selectbox("Выберите сценарий", scenario_names, key="whatif_select")

    selected_scenario = next(s for s in SCENARIO_TEMPLATES if s.name == selected_name)

    # Параметры для изменения
    st.subheader("Изменение параметров")

    col1, col2 = st.columns(2)

    with col1:
        encryption = st.selectbox(
            "Шифрование",
            ["none", "at_rest", "in_transit", "both"],
            index=["none", "at_rest", "in_transit", "both"].index(
                selected_scenario.participants[0].encryption.value
            )
        )

        mfa = st.selectbox(
            "MFA",
            ["enabled", "disabled"],
            index=0 if selected_scenario.participants[0].mfa == "enabled" else 1
        )

    with col2:
        tls_version = st.selectbox(
            "TLS версия",
            ["1.0", "1.1", "1.2", "1.3"],
            index=["1.0", "1.1", "1.2", "1.3"].index(
                selected_scenario.participants[0].tls_version
            )
        )

        human_factor = st.slider(
            "Человеческий фактор",
            0.0, 1.0,
            value=selected_scenario.human_factor_score
        )

    # Кнопка анализа
    if st.button("🔍 Выполнить What-If анализ", type="primary"):
        changes = {
            "encryption": encryption,
            "mfa": mfa,
            "tls_version": tls_version,
            "human_factor_score": human_factor
        }

        with st.spinner("Выполнение анализа..."):
            engine = get_engine()

            # Расчет исходного и модифицированного
            original_task = engine.risk_analyzer.quick_calculate(selected_scenario)
            modified_scenario = selected_scenario.copy()

            # Применение изменений
            for participant in modified_scenario.participants:
                participant.encryption = encryption
                participant.mfa = mfa
                participant.tls_version = tls_version

            modified_scenario.human_factor_score = human_factor

            modified_task = engine.risk_analyzer.quick_calculate(modified_scenario)

            original_result = asyncio.run(original_task)
            modified_result = asyncio.run(modified_task)

        # Визуализация сравнения
        show_comparison(original_result, modified_result)


def show_results(result):
    """Отображение результатов"""
    st.subheader("📊 Результаты оценки риска")

    # Метрики
    col1, col2, col3, col4 = st.columns(4)

    col1.metric("R-score", f"{result.r_score:,.0f}")
    col2.metric("Финансовый ущерб", f"${result.financial_impact:,.0f}")
    col3.metric("Вероятность", f"{result.probability:.1%}")
    col4.metric("Уязвимость", f"{result.vulnerability_score:.3f}")

    # Визуализация
    fig = go.Figure(data=[
        go.Bar(
            name='Факторы риска',
            x=['V', 'C', 'P', 'w', 'H'],
            y=[
                result.vulnerability_score * 10,
                result.cost_factor / 1000,
                result.probability * 100,
                result.regulatory_weight * 10,
                result.human_factor * 100
            ]
        )
    ])

    fig.update_layout(
        title="Распределение факторов риска",
        yaxis_title="Нормализованное значение"
    )

    st.plotly_chart(fig, use_container_width=True)

    # Интерпретация
    if result.r_score > 1000000:
        st.error("⚠️ **КРИТИЧЕСКИЙ РИСК** - Требуется немедленное вмешательство")
    elif result.r_score > 500000:
        st.warning("⚠️ **ВЫСОКИЙ РИСК** - Требуется усиление контроля")
    elif result.r_score > 100000:
        st.info("ℹ️ **СРЕДНИЙ РИСК** - Рекомендуется пересмотр политик")
    else:
        st.success("✅ **НИЗКИЙ РИСК** - Приемлемый уровень")


def show_comparison(original, modified):
    """Сравнение результатов"""
    st.subheader("📈 Сравнение результатов")

    # Метрики сравнения
    delta_r = modified.r_score - original.r_score
    delta_percent = (delta_r / original.r_score) * 100

    delta_impact = modified.financial_impact - original.financial_impact
    delta_impact_percent = (delta_impact / original.financial_impact) * 100

    col1, col2, col3 = st.columns(3)

    col1.metric(
        "R-score",
        f"{modified.r_score:,.0f}",
        f"{delta_r:+.0f} ({delta_percent:+.1f}%)"
    )

    col2.metric(
        "Финансовый ущерб",
        f"${modified.financial_impact:,.0f}",
        f"{delta_impact:+.0f} ({delta_impact_percent:+.1f}%)"
    )

    col3.metric(
        "Вероятность",
        f"{modified.probability:.1%}",
        f"{(modified.probability - original.probability):+.2%}"
    )

    # График сравнения
    fig = go.Figure(data=[
        go.Bar(name='Оригинал', x=['R-score', 'Ущерб'], y=[original.r_score, original.financial_impact]),
        go.Bar(name='Модифицировано', x=['R-score', 'Ущерб'], y=[modified.r_score, modified.financial_impact])
    ])

    fig.update_layout(
        title="Сравнение оригинального и модифицированного сценария",
        barmode='group'
    )

    st.plotly_chart(fig, use_container_width=True)

    # Рекомендации
    if delta_r < 0:
        st.success(f"✅ Изменения снизили риск на {abs(delta_percent):.1f}%")
    else:
        st.warning(f"⚠️ Изменения увеличили риск на {delta_percent:.1f}%")


def show_history():
    st.header("📊 История запусков")

    # Имитация истории
    import random
    from datetime import datetime, timedelta

    history_data = []
    for i in range(10):
        date = datetime.now() - timedelta(days=random.randint(0, 30))
        scenario = random.choice(SCENARIO_TEMPLATES)
        risk = random.uniform(10000, 1500000)

        history_data.append({
            "Дата": date.strftime("%Y-%m-%d %H:%M"),
            "Сценарий": scenario.name,
            "R-score": int(risk),
            "Ущерб": f"${risk * 0.12:,.0f}",
            "Статус": random.choice(["✅ Успешно", "⚠️ Предупреждение", "❌ Ошибка"])
        })

    df = pd.DataFrame(history_data)
    st.dataframe(df, use_container_width=True)

    # График тренда
    if not df.empty:
        df['R-score_num'] = df['R-score']
        fig = go.Figure(data=[
            go.Scatter(
                x=df['Дата'],
                y=df['R-score_num'],
                mode='lines+markers',
                name='R-score'
            )
        ])

        fig.update_layout(
            title="Тренд R-score за время",
            xaxis_title="Дата",
            yaxis_title="R-score"
        )

        st.plotly_chart(fig, use_container_width=True)


if __name__ == "__main__":
    main()