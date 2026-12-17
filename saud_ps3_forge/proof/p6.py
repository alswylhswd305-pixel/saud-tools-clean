# Copyright (C) 2026 Saud Hamad Alsuwaileh (see NOTICE)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Pass 6: syscall number flow (P6_SCFLOW) and symbolic jump-table bases (P6_JTSYM). Rules: engine/cfg_p6.py."""
from .base import RulePass


class Pass(RulePass):
    number = 6
    rules = ['P6_SCFLOW', 'P6_JTSYM']
