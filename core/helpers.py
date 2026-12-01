import base64
import shlex
import subprocess
import uuid
import os
from config import WEB_UPLOADDIR
from jwt import decode
from core.models import ServerMode

def run_cmd(cmd):
  try:
    args = shlex.split(cmd) if isinstance(cmd, str) else list(cmd)
    result = subprocess.run(args, shell=False, capture_output=True, text=True)
  except (ValueError, OSError) as e:
    return f'Error: {e}'
  return result.stdout

def initialize():
  return run_cmd('python3 setup.py')

def generate_uuid():
  return str(uuid.uuid4())[0:6]

def decode_base64(text):
  return base64.b64decode(text).decode('utf-8')

def get_identity(token):
  return decode(token, options={"verify_signature":False, "verify_exp":False}).get('identity')

def save_file(filename, text):
  try:
    safe_filename = os.path.basename(filename)
    full_path = os.path.join(WEB_UPLOADDIR, safe_filename)
    if not os.path.abspath(full_path).startswith(os.path.abspath(WEB_UPLOADDIR) + os.sep):
      raise ValueError('Invalid filename')
    f = open(full_path, 'w')
    f.write(text)
    f.close()
  except Exception as e:
    text = str(e)
  return text

def is_level_easy():
  mode = ServerMode.query.one()
  return mode.hardened == False

def is_level_hard():
  mode = ServerMode.query.one()
  return mode.hardened == True

def set_mode(mode):
  mode = ServerMode.set_mode(mode)
