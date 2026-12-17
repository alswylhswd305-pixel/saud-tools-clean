# Copyright (C) 2026 Saud Hamad Alsuwaileh (see NOTICE)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Pass 4: bounded jump tables entered only through their own guard (P4_JTLAND) and computed jump tables (P4_CJT). Rules: engine/cfg_p4.py."""
from .base import RulePass


class Pass(RulePass):
    number = 4
    rules = ['P4_JTLAND', 'P4_CJT']
