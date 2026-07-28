"""
Central configuration for the Ransomware Honeypot project.
Honeypot path defaults to a folder named 'honeypot' inside the project directory.
"""
import os

# Project root (directory containing this config file)
PROJECT_ROOT = os.path.dirname(os.path.abspath(__file__))

# Honeypot folder: default is project_folder/honeypot (works for any user)
# Override with env var HONEYPOT_FOLDER to use e.g. Desktop:
#   Windows: set HONEYPOT_FOLDER=C:\Users\YourName\Desktop\honeypot
#   Linux/Mac: export HONEYPOT_FOLDER=/home/username/Desktop/honeypot
HONEYPOT_FOLDER = os.environ.get("HONEYPOT_FOLDER") or os.path.join(PROJECT_ROOT, "honeypot")
