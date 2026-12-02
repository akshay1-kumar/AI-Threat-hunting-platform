"""Test package setup: keep test-run outputs out of the project's real folders.

Detection runs save configurations, and the threat-intelligence page opens a
cache database and audit log. Point all of them at a temporary directory so
running the suite never writes into models/ or results/.
"""

import os
import tempfile

_TEST_OUTPUT = tempfile.mkdtemp(prefix="ai-threat-hunting-tests-")
os.environ.setdefault("MODEL_RUNS_DIR", os.path.join(_TEST_OUTPUT, "runs"))
os.environ.setdefault("THREAT_INTEL_DB_PATH", os.path.join(_TEST_OUTPUT, "cti.sqlite3"))
os.environ.setdefault("AUDIT_LOG_PATH", os.path.join(_TEST_OUTPUT, "audit_log.jsonl"))
os.environ.setdefault("INCIDENT_DB_PATH", os.path.join(_TEST_OUTPUT, "incidents.sqlite3"))
