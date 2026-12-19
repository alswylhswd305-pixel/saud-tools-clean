# Copyright (C) 2026 Saud Hamad Alsuwaileh (see LICENSE and NOTICE in the repository root)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""PS3-accurate funcmap bootstrapper (clean room, standard library only). CLI: python -m forge bootstrap-funcmap --elf FILE"""
from .bootstrap import bootstrap, run  # noqa: F401

__version__ = "1.0.0"
