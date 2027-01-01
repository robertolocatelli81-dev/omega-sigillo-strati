# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Roberto Locatelli
"""omega-sigillo-strati: a layered bound seal over data (SPEC.md v0.2.0).

    keys = generate("base")
    seal = sign(data, keys)
    result = verify(data, seal, keys.public)      # result.ok, result.profile, result.layers, result.code, result.reason
"""
from .containers import sign_cose, sign_jws, verify_cose, verify_jws
from .core import (PROFILE_ID, SPEC_VERSION, Keys, PublicKeys, Result, SealError, generate, load_keys,
                   load_public_keys, sign, verify)
from .stamp import attach_stamp, time_request, verify_stamped

__version__ = "0.2.1"
__all__ = ["generate", "sign", "verify", "sign_jws", "verify_jws", "sign_cose", "verify_cose", "load_keys",
           "load_public_keys", "Keys", "PublicKeys", "Result", "SealError", "SPEC_VERSION", "PROFILE_ID",
           "time_request", "attach_stamp", "verify_stamped", "__version__"]
