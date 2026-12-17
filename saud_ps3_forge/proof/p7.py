# Copyright (C) 2026 Saud Hamad Alsuwaileh (see NOTICE)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Pass 7: EH-dead what-if tier (P7_EHDEAD, off by default) and alloca stack frames (P7_ALLOCA, off by default). Rules: engine/cfg_p7.py."""
from .base import RulePass


class Pass(RulePass):
    number = 7
    rules = ['P7_EHDEAD', 'P7_ALLOCA']
