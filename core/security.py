import config
import random
import ipaddress
import re
import socket
import time

from core import helpers

_HOSTNAME_CHARSET_RE = re.compile(r'^[A-Za-z0-9.\-:]+$')

def simulate_load():
  loads = [200, 300, 400, 500]
  count = 0
  limit = random.choice(loads)
  while True:
    time.sleep(0.1)
    count += 1
    if count > limit:
      return

def get_network(addr, style='cidr'):
  try:
    if style == 'cidr':
      return str(ipaddress.ip_network(addr))
    else:
      return str(ipaddress.ip_network(addr).netmask)
  except:
    return 'Could not identify network'

def is_port(port):
  if isinstance(port, int):
    if port >= 0 and port <= 65535:
      return True
  return False

def _validated_ip(addr):
  # Strip IPv6 zone/scope id (e.g. fe80::1%eth0) before parsing.
  addr = addr.split('%', 1)[0]
  try:
    ip = ipaddress.ip_address(addr)
  except ValueError:
    return None

  # Unwrap IPv4-mapped IPv6 addresses (::ffff:a.b.c.d) so the embedded
  # IPv4 address is actually checked against the private/reserved ranges.
  if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
    ip = ip.ipv4_mapped

  if (
    ip.is_private
    or ip.is_loopback
    or ip.is_link_local
    or ip.is_multicast
    or ip.is_reserved
    or ip.is_unspecified
    or not ip.is_global
  ):
    return None

  return str(ip)

def resolve_public_host(host, port):
  if not host or not isinstance(host, str):
    return None

  # Allow IPv6 literals wrapped in brackets, e.g. "[::1]".
  candidate = host[1:-1] if host.startswith('[') and host.endswith(']') else host

  if not _HOSTNAME_CHARSET_RE.match(candidate):
    return None

  try:
    addrinfo = socket.getaddrinfo(candidate, port, proto=socket.IPPROTO_TCP)
  except (OSError, ValueError):
    return None

  if not addrinfo:
    return None

  for entry in addrinfo:
    if _validated_ip(entry[4][0]) is None:
      return None

  # All resolved addresses were validated above; return the first one.
  first_addr = addrinfo[0][4][0]
  return _validated_ip(first_addr)

def url_host(host):
  # Return the host in the form used inside URLs and curl --resolve entries:
  # IPv6 literals are wrapped in brackets, everything else is unchanged.
  candidate = host[1:-1] if host.startswith('[') and host.endswith(']') else host
  try:
    if isinstance(ipaddress.ip_address(candidate), ipaddress.IPv6Address):
      return f'[{candidate}]'
  except ValueError:
    pass
  return candidate

def allowed_cmds(cmd):
  if helpers.is_level_easy():
    return True
  elif helpers.is_level_hard():
    if cmd.startswith(('echo', 'ps' 'whoami', 'tail')):
      return True
  return False

def strip_dangerous_characters(cmd):
  if helpers.is_level_easy():
    return cmd
  elif helpers.is_level_hard():
    return cmd.replace(';','').replace('&', '')
  return cmd

def check_creds(username, password, real_password):
  if username != 'admin':
    return (False, 'Username is invalid')

  if password == real_password:
    return (True, 'Password Accepted.')

  return (False, 'Password Incorrect')

def on_denylist(query):
  normalized_query = ''.join(query.split())
  queries = [
    'query{systemHealth}',
    '{systemHealth}'
  ]

  if normalized_query in queries:
    return True
  return False

def operation_name_allowed(operation_name):
  opnames_allowed = ['CreatePaste', 'CreateUser', 'EditPaste', 'getPastes', 'UploadPaste', 'ImportPaste']
  if operation_name in opnames_allowed:
    return True
  return False

def depth_exceeded(depth):
  depth_allowed = config.MAX_DEPTH
  if depth > depth_allowed:
    return True
  return False

def cost_exceeded(qry_fields):
  total_cost_allowed = config.MAX_COST
  total_query_cost   = 0

  field_cost = {
    'systemUpdate':10,
  }

  for field in qry_fields:
    if field in field_cost:
      total_query_cost += field_cost[field]

  if total_query_cost > total_cost_allowed:
    return True

  return False