# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Roberto Locatelli
import os
import sys

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if os.path.join(ROOT, "src") not in sys.path:
    sys.path.insert(0, os.path.join(ROOT, "src"))

try:
    import slhdsa  # noqa: F401
    HAVE_SLH = True
except ImportError:
    HAVE_SLH = False

# In CI the job "with optional parts" sets OSS_REQUIRE_SLH=1: a missing optional backend is then a failure, not a skip.
REQUIRE_SLH = os.environ.get("OSS_REQUIRE_SLH") == "1"

try:
    import pq_scitt  # noqa: F401
    HAVE_TIME = True
except ImportError:
    HAVE_TIME = False
REQUIRE_TIME = os.environ.get("OSS_REQUIRE_TIME") == "1"
