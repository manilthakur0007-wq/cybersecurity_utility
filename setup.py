"""
Setup script for cybersecurity utility installation.
"""

from setuptools import setup, find_packages

with open("README.md", "r", encoding="utf-8") as fh:
    long_description = fh.read()

setup(
    name="cybersecurity-utility",
    version="1.0.0",
    author="Security Team",
    description="Production-grade cybersecurity utility for encryption, password management, and network scanning",
    long_description=long_description,
    long_description_content_type="text/markdown",
    url="https://github.com/yourusername/cybersecurity-utility",
    package_dir={"": "src"},
    packages=find_packages(where="src"),
    classifiers=[
        "Development Status :: 5 - Production/Stable",
        "Environment :: Console",
        "Intended Audience :: System Administrators",
        "Intended Audience :: Developers",
        "License :: OSI Approved :: MIT License",
        "Natural Language :: English",
        "Operating System :: OS Independent",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
        "Topic :: Security :: Cryptography",
        "Topic :: System :: Networking",
    ],
    python_requires=">=3.11",
    install_requires=[
        "cryptography>=41.0.0",
        "PyCryptodome>=3.19.0",
        "pyyaml>=6.0.1",
        "argon2-cffi>=23.1.0",
        "aiofiles>=23.2.1",
        "python-dotenv>=1.0.0",
        "tabulate>=0.9.0",
        "click>=8.0.0",
    ],
    extras_require={
        "dev": [
            "pytest>=7.4.0",
            "pytest-asyncio>=0.21.0",
            "pytest-cov>=4.1.0",
            "black>=23.0.0",
            "flake8>=6.0.0",
            "mypy>=1.0.0",
        ],
    },
    entry_points={
        "console_scripts": [
            "cybersec=cybersec.cli:cli",
        ],
    },
    include_package_data=True,
    zip_safe=False,
)
