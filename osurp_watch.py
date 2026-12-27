"""Compatibility import for :mod:`runtime_patcher.watcher`."""
import sys
from runtime_patcher import watcher as _watcher

sys.modules[__name__] = _watcher
