import sys
from pathlib import Path

project = str(Path.home() / 'PythonAnywhere-Bot')
if project not in sys.path:
    sys.path.insert(0, project)
from app import app as application
