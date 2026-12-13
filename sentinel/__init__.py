"""File purpose: Package identity for Blacksmith Sentinel terminal application.
Version/date: v0.8.0-beta.1 / 2026-12-13
Company: Black < Smith Labs
Owner: Habip.D

How to use this script:
  From the repository root, run `python3 -m sentinel --help`.
"""

from sentinel.scanners import REGISTRY, SCANNERS, SINGLE_CHECKS, label

__version__ = "0.8.0-beta.1"  # Internal beta; publication deferred.
PROFILES = ("quick", "full", "ai")
NAMES = {key: f"{label(key)} — {REGISTRY[key].purpose}" for key in SCANNERS}
NAMES.update({key: label(key) for key in SINGLE_CHECKS if key not in REGISTRY})
NAMES.update(quick="Quick security assessment", full="Full static assessment", ai="Offline AI checks")
