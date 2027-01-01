"""
Hunt memory system — persistent journal, pattern database, and schema validation.

Runtime data stored at ~/.claude/projects/{project}/hunt-memory/
This package contains the code (read/write/validate), not the data.
"""

from memory.audit_log import AuditLog, CircuitBreaker, RateLimiter
from memory.pattern_db import PatternDB
from memory.rotation import (
    DEFAULT_KEEP,
    DEFAULT_MAX_BYTES,
    list_backups,
    purge_backups,
    rotate,
    rotate_if_needed,
    total_bytes,
)
from memory.schemas import (
    validate_audit_entry,
    validate_journal_entry,
    validate_pattern_entry,
    validate_target_profile,
)

__all__ = [
    "DEFAULT_KEEP",
    "DEFAULT_MAX_BYTES",
    "AuditLog",
    "CircuitBreaker",
    "PatternDB",
    "RateLimiter",
    "list_backups",
    "purge_backups",
    "rotate",
    "rotate_if_needed",
    "total_bytes",
    "validate_audit_entry",
    "validate_journal_entry",
    "validate_pattern_entry",
    "validate_target_profile",
]
