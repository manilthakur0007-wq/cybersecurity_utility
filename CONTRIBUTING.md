# Contributing to Cybersecurity Utility

Thank you for your interest in contributing! Here's how to get started:

## Development Setup

```bash
# Clone the repository
git clone https://github.com/yourusername/cybersecurity_utility.git
cd cybersecurity_utility

# Create virtual environment
python -m venv .venv
.venv\Scripts\activate  # Windows
source .venv/bin/activate  # macOS/Linux

# Install dependencies
pip install -r requirements.txt
pip install pytest pytest-asyncio pytest-cov

# Run tests
pytest tests/ -v
```

## Code Standards

- **Style**: Follow PEP 8
- **Type Hints**: Use type annotations for all functions
- **Tests**: All new code must have tests (aim for >85% coverage)
- **Documentation**: Add docstrings to all classes and functions
- **Security**: Never hardcode secrets or credentials
- **Logging**: Use the logger module for all logging

## Git Workflow

1. Fork the repository
2. Create a feature branch: `git checkout -b feature/my-feature`
3. Make your changes and add tests
4. Run `pytest tests/ -v` to ensure all tests pass
5. Commit with clear messages: `git commit -m "Add feature: description"`
6. Push to your branch: `git push origin feature/my-feature`
7. Open a Pull Request with description of changes

## Reporting Issues

Please include:
- Python version
- Operating system
- Error message and traceback
- Steps to reproduce
- Expected vs actual behavior

## License

By contributing, you agree your code will be licensed under the MIT License.
