# Copyright (C) 2026 Saud Hamad Alsuwaileh (see NOTICE)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Pass 8: jump tables through non-volatile registers (P8_JTNV) and multi-entry tables (P8_JTMULTI). Rules: engine/cfg_p8.py."""
from .base import RulePass


class Pass(RulePass):
    number = 8
    rules = ['P8_JTNV', 'P8_JTMULTI']
