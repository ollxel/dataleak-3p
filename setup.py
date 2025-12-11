from setuptools import setup, find_packages

with open("README.md", "r", encoding="utf-8") as fh:
    long_description = fh.read()

with open("requirements.txt", "r", encoding="utf-8") as fh:
    requirements = [line.strip() for line in fh if line.strip() and not line.startswith("#")]

setup(
    name="dataleak3p",
    version="1.0.0",
    author="DataLeak-3P Team",
    author_email="team@dataleak3p.com",
    description="Simulation framework for third-party data leak risk assessment",
    long_description=long_description,
    long_description_content_type="text/markdown",
    url="https://github.com/your-org/dataleak3p",
    packages=find_packages(),
    classifiers=[
        "Development Status :: 4 - Beta",
        "Intended Audience :: Information Technology",
        "Topic :: Security",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3.11",
        "Operating System :: OS Independent",
    ],
    python_requires=">=3.11",
    install_requires=requirements,
    extras_require={
        "dev": [
            "pytest>=7.4.0",
            "black>=23.0.0",
            "flake8>=6.0.0",
            "mypy>=1.7.0",
            "pre-commit>=3.6.0",
        ],
        "web": [
            "streamlit>=1.28.0",
            "plotly>=5.17.0",
        ],
        "ml": [
            "scikit-learn>=1.3.0",
            "transformers>=4.35.0",
            "torch>=2.1.0",
        ],
    },
    entry_points={
        "console_scripts": [
            "dataleak3p=main:main",
            "dataleak3p-cli=ui.cli:main",
            "dataleak3p-web=ui.web_demo:main",
        ],
    },
    include_package_data=True,
    package_data={
        "dataleak3p": [
            "data/policies/*.json",
            "data/scenarios/*.json",
            "data/cvss/*.json",
            "reporting/templates/*.html",
        ],
    },
    keywords="security, risk-assessment, data-leak, simulation, third-party",
    project_urls={
        "Bug Reports": "https://github.com/your-org/dataleak3p/issues",
        "Source": "https://github.com/your-org/dataleak3p",
        "Documentation": "https://dataleak3p.readthedocs.io",
    },
)