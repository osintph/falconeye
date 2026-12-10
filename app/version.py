"""The running FalconEye version, for code that needs it at runtime.

app/main.py keeps its own literal `version="x.y.z"` because scripts/lib/common.sh
reads the release version from that line. tests/unit/test_version_constant.py
fails if the two ever differ. No em dashes in this module.
"""
VERSION = "3.42.0"
