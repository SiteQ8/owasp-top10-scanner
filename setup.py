#!/usr/bin/env python3
"""
Setup script for the OWASP Top 10 Scanner
"""

from setuptools import setup, find_packages

with open("README.md", "r", encoding="utf-8") as fh:
    long_description = fh.read()

with open("requirements.txt", "r", encoding="utf-8") as fh:
    requirements = [line.strip() for line in fh if line.strip() and not line.startswith("#")]

setup(
    name="owasp-top10-scanner",
    version="1.0.0",
    author="Ali AlEnezi",
    author_email="site@hotmail.com",
    description="Scans one web server with nmap and tests it against six of the OWASP Top 10",
    long_description=long_description,
    long_description_content_type="text/markdown",
    url="https://github.com/SiteQ8/owasp-top10-scanner",
    packages=find_packages(),
    classifiers=[
        "Development Status :: 4 - Beta",
        "Intended Audience :: Information Technology",
        "Topic :: Security",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.8",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Operating System :: OS Independent",
        "Environment :: Console",
    ],
    python_requires=">=3.8",
    install_requires=requirements,
    entry_points={
        "console_scripts": [
            "owasp-scanner=owasp_scanner:main",
        ],
    },
    project_urls={
        "Bug Reports": "https://github.com/SiteQ8/owasp-top10-scanner/issues",
        "Source": "https://github.com/SiteQ8/owasp-top10-scanner",
    },
)
