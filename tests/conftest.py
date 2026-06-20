"""
Mock anthropic before any app code is imported so tests run without
an API key or network access.
"""
import sys
from unittest.mock import MagicMock

_mock_anthropic = MagicMock()
sys.modules.setdefault("anthropic", _mock_anthropic)
