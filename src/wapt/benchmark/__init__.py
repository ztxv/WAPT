"""Measures how many planted mistakes WAPT finds in a few sample apps, and how often it cries wolf.

apps/<name>/ holds a clean app the way a developer would write it, plus:
  expected.toml   one entry per planted flaw: the edit that makes the mistake, and the right answer
  recordings/     what the real, running app sent (made by tools/record_benchmark.py). Apps without
                  this folder are only measured on their source code
"""
