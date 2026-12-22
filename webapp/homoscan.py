import importlib.util
import os
import sys

_root_file = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'homoscan.py'))
_spec = importlib.util.spec_from_file_location('homoscan', _root_file)
_mod = importlib.util.module_from_spec(_spec)
sys.modules['homoscan'] = _mod
_spec.loader.exec_module(_mod)
globals().update(vars(_mod))
