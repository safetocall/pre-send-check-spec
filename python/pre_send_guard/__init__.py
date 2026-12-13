# SPDX-License-Identifier: MIT
"""pre-send-guard: an open pre-send check hook for agent wallets (spec psch/0.1).

Not an audit. A contract check does not cover plain transfers, stolen keys or phishing sites.
"""

from .args import request_from_args
from .calldata import CalldataError, decode
from .core import (
    DECISIONS,
    SPEC_VERSION,
    Check,
    Decision,
    Guard,
    Policy,
    classify,
    normalize_request,
    targets_of,
)
from .providers import (
    SAFETOCALL_MCP,
    AllowlistProvider,
    Provider,
    ProviderError,
    SafeToCallProvider,
)

__version__ = "0.1.0"

__all__ = [
    "DECISIONS",
    "SAFETOCALL_MCP",
    "SPEC_VERSION",
    "AllowlistProvider",
    "CalldataError",
    "Check",
    "Decision",
    "Guard",
    "Policy",
    "Provider",
    "ProviderError",
    "SafeToCallProvider",
    "classify",
    "decode",
    "normalize_request",
    "request_from_args",
    "targets_of",
]
