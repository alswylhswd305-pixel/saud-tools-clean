# Copyright (C) 2026 Saud Hamad Alsuwaileh (see NOTICE)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Pass 9: indexed tables (P9_IDX), zero-extended argument obligations (P9_ARGZX) and unreached OPD references (P9_OPDREF). Rules: engine/cfg_p9.py."""
from .base import RulePass


class Pass(RulePass):
    number = 9
    rules = ['P9_IDX', 'P9_ARGZX', 'P9_OPDREF']
