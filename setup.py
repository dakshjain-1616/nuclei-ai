import os
import sys
from setuptools import setup, find_packages

# Single source of truth for version
here = os.path.abspath(os.path.dirname(__file__))
version = {}
with open(os.path.join(here, "src", "__version__.py")) as f:
    exec(f.read(), version)

setup(
    name="nuclei-ai",
    version=version["__version__"],
    description="Automated vulnerability scanning with LLM-powered explanations",
    long_description=open(os.path.join(here, "README.md")).read() if os.path.exists(os.path.join(here, "README.md")) else "",
    long_description_content_type="text/markdown",
    url="https://github.com/your-org/nuclei-ai",
    license="MIT",
    packages=find_packages(where="src"),
    package_dir={"": "src"},
    py_modules=["__version__", "installer", "scanner", "llm_reporter", "cli"],
    install_requires=[
        "click>=8.0.0",
        "rich>=13.0.0",
        "jinja2>=3.1.0",
        "requests>=2.28.0",
        "python-dotenv>=1.0.0",
    ],
    entry_points={
        "console_scripts": [
            "nuclei-ai=cli:cli",
        ],
    },
    python_requires=">=3.8",
    classifiers=[
        "Development Status :: 4 - Beta",
        "Intended Audience :: Developers",
        "Intended Audience :: System Administrators",
        "Topic :: Security",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.8",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
        "Operating System :: OS Independent",
    ],
)
