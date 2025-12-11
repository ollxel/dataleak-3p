#!/usr/bin/env python3
"""
Главный скрипт для запуска прототипа DataLeak-3P
"""

import argparse
from core.engine import CoreEngine
from ui.cli import CLIInterface
from ui.web_demo import run_web_demo


def main():
    parser = argparse.ArgumentParser(description='DataLeak-3P Prototype')
    parser.add_argument('--mode', choices=['cli', 'web'], default='cli',
                        help='Режим интерфейса: cli или web')
    parser.add_argument('--scenario', help='ID сценария для запуска')
    parser.add_argument('--list', action='store_true', help='Показать доступные сценарии')

    args = parser.parse_args()

    if args.mode == 'web':
        run_web_demo()
    else:
        cli = CLIInterface()
        cli.run()


if __name__ == "__main__":
    main()