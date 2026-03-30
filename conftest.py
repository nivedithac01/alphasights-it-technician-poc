"""
conftest.py — pytest configuration and shared fixtures.
Sets up sys.path so all packages are importable from the tests/ directory.
"""

import sys
import os

# Ensure the project root is on the Python path
sys.path.insert(0, os.path.dirname(__file__))
