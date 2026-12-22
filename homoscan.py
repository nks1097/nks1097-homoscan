#!/usr/bin/env python3
# -*- coding: utf-8 -*-

r'''
 _   _ _  ______  _  ___   ___ _____      _   _                       ____
| \ | | |/ / ___|/ |/ _ \ / _ \___  |    | | | | ___  _ __ ___   ___ / ___|  ___ __ _ _ __
|  \| | ' /\___ \| | | | | (_) | / /_____| |_| |/ _ \| '_ ` _ \ / _ \___ \ / __/ _` | '_ \
| |\  | . \ ___) | | |_| |\__, |/ /|_____|  _  | (_) | | | | | | (_) |__) | (_| (_| | | | |
|_| \_|_|\_\____/|_|\___/   /_//_/       |_| |_|\___/|_| |_| |_|\___/____/ \___\__,_|_| |_|

NKS1097 - HomoScan
Motor avançado de detecção de ataques homográficos IDN, typosquatting,
falsificação de marca e cálculo de correlação visual de homografia (0% a 100%).

Baseado no motor dnstwist (Apache License 2.0), aprimorado e mantido por:
Natanael Krindges (@nks1097)

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
'''

__app__ = 'NKS1097 - HomoScan'
__author__ = 'Natanael Krindges (@nks1097)'
__version__ = '2.0.0'
__email__ = 'natanael1097@gmail.com'

import re
import sys
import socket
socket.setdefaulttimeout(12.0)
import signal
import time
import argparse
import threading
import os
import json
import queue
import unicodedata
import urllib.request
import urllib.parse
import gzip
from difflib import SequenceMatcher
from io import BytesIO
from datetime import datetime


def _debug(msg):
	if 'DEBUG' in os.environ:
		if isinstance(msg, Exception):
			print('{}:{} {}'.format(__file__, msg.__traceback__.tb_lineno, str(msg)), file=sys.stderr, flush=True)
		else:
			print(str(msg), file=sys.stderr, flush=True)


def _habilitar_ansi_windows():
	if sys.platform != 'win32':
		return sys.stdout.isatty()
	try:
		import ctypes
		kernel32 = ctypes.windll.kernel32
		handle = kernel32.GetStdHandle(-11)
		modo = ctypes.c_uint32()
		if kernel32.GetConsoleMode(handle, ctypes.byref(modo)):
			kernel32.SetConsoleMode(handle, modo.value | 0x0004)
			return sys.stdout.isatty()
	except Exception:
		pass
	return False


try:
	from PIL import Image
	MODULE_PIL = True
except ImportError as e:
	_debug(e)
	MODULE_PIL = False

try:
	from selenium import webdriver
	MODULE_SELENIUM = True
except ImportError as e:
	_debug(e)
	MODULE_SELENIUM = False

try:
	from dns.resolver import Resolver, NXDOMAIN, NoNameservers
	import dns.rdatatype
	from dns.exception import DNSException
	MODULE_DNSPYTHON = True
except ImportError as e:
	_debug(e)
	MODULE_DNSPYTHON = False

GEOLITE2_MMDB = os.environ.get('GEOLITE2_MMDB', os.path.join(os.path.dirname(__file__), 'GeoLite2-Country.mmdb'))
try:
	import geoip2.database
	_ = geoip2.database.Reader(GEOLITE2_MMDB)
except Exception as e:
	_debug(e)
	try:
		import GeoIP
		_ = GeoIP.new(-1)
	except Exception as e:
		_debug(e)
		MODULE_GEOIP = False
	else:
		MODULE_GEOIP = True

		class geoip:
			def __init__(self):
				self.reader = GeoIP.new(GeoIP.GEOIP_MEMORY_CACHE)

			def country_by_addr(self, ipaddr):
				return self.reader.country_name_by_addr(ipaddr)
else:
	MODULE_GEOIP = True

	class geoip:
		def __init__(self):
			self.reader = geoip2.database.Reader(GEOLITE2_MMDB)

		def country_by_addr(self, ipaddr):
			return self.reader.country(ipaddr).country.name

try:
	import ssdeep
	MODULE_SSDEEP = True
except ImportError as e:
	_debug(e)
	try:
		import ppdeep as ssdeep
		MODULE_SSDEEP = True
	except ImportError as e:
		_debug(e)
		MODULE_SSDEEP = False

try:
	import tlsh
	MODULE_TLSH = True
except ImportError as e:
	_debug(e)
	MODULE_TLSH = False

try:
	import idna
except ImportError as e:
	_debug(e)

	class idna:
		@staticmethod
		def decode(domain):
			return domain.encode().decode('idna')

		@staticmethod
		def encode(domain):
			return domain.encode('idna')


VALID_FQDN_REGEX = re.compile(r'(?=^.{4,253}$)(^((?!-)[a-z0-9-]{1,63}(?<!-)\.)+[a-z0-9-]{2,63}$)', re.IGNORECASE)

USER_AGENT_STRING = 'Mozilla/5.0 ({} {}-bit) NKS1097-HomoScan/{}'.format(sys.platform, sys.maxsize.bit_length() + 1, __version__)
THREAD_COUNT_DEFAULT = min(32, (os.cpu_count() or 4) + 4)

for env, typ, val in [
	('REQUEST_TIMEOUT_DNS', float, 2.5),
	('REQUEST_RETRIES_DNS', int, 2),
	('REQUEST_TIMEOUT_HTTP', float, 5),
	('REQUEST_TIMEOUT_SMTP', float, 5),
	('WEBDRIVER_PAGELOAD_TIMEOUT', float, 12.0)
]:
	try:
		globals()[env] = typ(os.environ.get(env, val))
	except ValueError:
		globals()[env] = val

if _habilitar_ansi_windows():
	FG_RND = '\x1b[3{}m'.format(int(time.time()) % 6 + 1)
	FG_RED = '\x1b[91m'
	FG_GRN = '\x1b[92m'
	FG_YEL = '\x1b[33m'
	FG_CYA = '\x1b[36m'
	FG_BLU = '\x1b[34m'
	FG_RST = '\x1b[39m'
	ST_BRI = '\x1b[1m'
	ST_CLR = '\x1b[1K'
	ST_RST = '\x1b[0m'
else:
	FG_RND = FG_RED = FG_GRN = FG_YEL = FG_CYA = FG_BLU = FG_RST = ST_BRI = ST_CLR = ST_RST = ''

devnull = os.devnull


def _split_graphemes(text):
	"""Divide uma string em grafemas preservando combining marks (ex.: e̛, t̛, y̨, y̧)."""
	clusters = []
	for ch in text:
		if unicodedata.combining(ch) and clusters:
			clusters[-1] += ch
		else:
			clusters.append(ch)
	return clusters


def domain_tld(domain):
	try:
		from tld import parse_tld
	except ImportError:
		ctld = ['org', 'com', 'net', 'gov', 'edu', 'co', 'mil', 'nom', 'ac', 'info', 'biz']
		d = domain.rsplit('.', 3)
		if len(d) == 2:
			return '', d[0], d[1]
		if len(d) > 2:
			if d[-2] in ctld:
				return '.'.join(d[:-3]), d[-3], '.'.join(d[-2:])
			else:
				return '.'.join(d[:-2]), d[-2], d[-1]
	else:
		d = parse_tld(domain, fix_protocol=True)[::-1]
		if d[1:] == d[:-1] and None in d:
			d = tuple(domain.rsplit('.', 2))
			d = ('',) * (3 - len(d)) + d
		return d


class Whois():
	WHOIS_IANA = 'whois.iana.org'
	TIMEOUT = 2.0
	WHOIS_TLD = {
		'br': 'whois.registro.br',
		'com': 'whois.verisign-grs.com',
		'net': 'whois.verisign-grs.com',
		'org': 'whois.pir.org',
		'info': 'whois.afilias.net',
		'pl': 'whois.dns.pl',
		'de': 'whois.denic.de',
		'jp': 'whois.jprs.jp',
		'uk': 'whois.nic.uk',
		'co': 'whois.nic.co',
	}

	def __init__(self):
		self.whois_tld = self.WHOIS_TLD

	def _brute_datetime(self, s):
		formats = ('%Y-%m-%dT%H:%M:%SZ', '%Y-%m-%dT%H:%M:%S%z', '%Y-%m-%d %H:%M:%S', '%Y.%m.%d %H:%M:%S',
			'%Y.%m.%d', '%Y-%m-%d', '%d.%m.%Y', '%d-%b-%Y', '%d-%B-%Y', '%Y%m%d')
		s = re.sub(r'\s*\(.*\)$', '', s)
		s = re.sub(r'\.\d+Z$', 'Z', s)
		for fmt in formats:
			try:
				return datetime.strptime(s, fmt)
			except ValueError:
				pass
		return None

	def _extract(self, response):
		fields = {
			'registrar': (r'registrar:\s*(.+)', r'registrar name:\s*(.+)'),
			'creation_date': (r'creation date:\s*(.+)', r'created:\s*(.+)', r'created on:\s*(.+)',
				r'registered:\s*(.+)', r'registration time:\s*(.+)'),
		}
		result = {'text': response}
		for field, regexes in fields.items():
			for line in response.splitlines():
				line = line.strip()
				for regex in regexes:
					match = re.match(regex, line, re.IGNORECASE)
					if match:
						val = match.group(1).strip()
						if field.endswith('_date'):
							dt = self._brute_datetime(val)
							if dt:
								result[field] = dt
								break
						else:
							result[field] = val
							break
				if field in result:
					break
		return result

	def query(self, domain, server=None):
		tld = domain_tld(domain)[2].split('.')[-1]
		server = server or self.whois_tld.get(tld)
		if not server:
			resp = self._raw_query(domain, self.WHOIS_IANA)
			m = re.search(r'refer:\s*(.+)', resp, re.IGNORECASE)
			if m:
				server = m.group(1).strip()
				self.whois_tld[tld] = server
		if not server:
			return ''
		response = self._raw_query(domain, server)
		m = re.search(r'whois server:\s*(.+)', response, re.IGNORECASE)
		if m:
			refer = m.group(1).strip()
			if refer and refer != server:
				response += '\n' + self._raw_query(domain, refer)
		return response

	def _raw_query(self, domain, server):
		sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
		sock.settimeout(self.TIMEOUT)
		try:
			sock.connect((server, 43))
			sock.sendall((domain + '\r\n').encode())
			chunks = []
			while True:
				data = sock.recv(4096)
				if not data:
					break
				chunks.append(data)
			return b''.join(chunks).decode('utf-8', errors='ignore')
		finally:
			sock.close()

	def whois(self, domain, server=None):
		return self._extract(self.query(domain, server))


class UrlOpener():
	def __init__(self, url, timeout=REQUEST_TIMEOUT_HTTP, headers={}, verify=False):
		http_headers = {'accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
			'accept-encoding': 'gzip,identity',
			'accept-language': 'pt-BR,pt;q=0.9,en-US;q=0.8,en;q=0.7'}
		for k, v in headers.items():
			if isinstance(v, str):
				http_headers[k.lower()] = v
		if verify:
			ctx = urllib.request.ssl.create_default_context()
		else:
			ctx = urllib.request.ssl._create_unverified_context()
		request = urllib.request.Request(url, headers=http_headers)
		opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx))
		response = opener.open(request, timeout=timeout)
		self.headers = response.info()
		self.code = response.getcode()
		self.reason = response.reason
		self.url = response.geturl()
		self.content = response.read()
		if self.headers.get('content-encoding') == 'gzip':
			self.content = gzip.decompress(self.content)
		self.normalized_content = self._normalize()

	def _normalize(self):
		content = b' '.join(self.content.split())
		mapping = dict({
			b'(action|src|href)=["\']?[^"\']+["\']?': lambda m: m.group(0).split(b'=')[0] + b'=""',
			rb'url\([^)]+\)': b'url()',
		})
		for pattern, repl in mapping.items():
			content = re.sub(pattern, repl, content)
		return content


class UrlParser():
	def __init__(self, url):
		if '://' not in url:
			self.url = urllib.parse.urlparse('http://' + url)
		else:
			self.url = urllib.parse.urlparse(url)
		self.scheme = self.url.scheme.lower()
		if self.scheme not in ('http', 'https'):
			raise ValueError('esquema inválido') from None
		self.domain = self.url.hostname
		if not self._validate_domain(self.domain):
			raise ValueError('nome de domínio inválido') from None
		self.username = self.url.username
		self.password = self.url.password
		self.port = self.url.port
		self.path = self.url.path
		self.query = self.url.query
		self.fragment = self.url.fragment

	def _validate_domain(self, domain):
		try:
			return bool(VALID_FQDN_REGEX.match(idna.encode(domain).decode()))
		except Exception:
			return False

	def full_uri(self, domain=None):
		uri = '{}://'.format(self.scheme)
		if self.username:
			uri += self.username
			if self.password:
				uri += ':{}'.format(self.password)
			uri += '@'
		uri += self.domain if not domain else domain
		if self.port:
			uri += ':{}'.format(self.port)
		if self.path:
			uri += self.path
		if self.query:
			uri += '?{}'.format(self.query)
		if self.fragment:
			uri += '#{}'.format(self.fragment)
		return uri


class Permutation(dict):
	def __getattr__(self, item):
		if item in self:
			return self[item]
		raise AttributeError("objeto não possui o atributo '{}'".format(item)) from None

	__setattr__ = dict.__setitem__

	def __init__(self, **kwargs):
		super(dict, self).__init__()
		self['fuzzer'] = kwargs.pop('fuzzer', '')
		self['domain'] = kwargs.pop('domain', '')
		for k, v in kwargs.items():
			self[k] = v

	def __hash__(self):
		return hash(self['domain'])

	def __eq__(self, other):
		return self['domain'] == other['domain']

	def __lt__(self, other):
		if self['fuzzer'] == other['fuzzer']:
			if len(self) > 2 and len(other) > 2:
				return self.get('dns_a', [''])[0] + self['domain'] < other.get('dns_a', [''])[0] + other['domain']
			else:
				return self['domain'] < other['domain']
		return self['fuzzer'] < other['fuzzer']

	def is_registered(self):
		return bool(self.keys() - {'fuzzer', 'domain', 'homografia_correlacao'})

	def copy(self):
		return Permutation(**self)


class pHash():
	def __init__(self, image, hsize=8):
		img = Image.open(image).convert('L').resize((hsize, hsize), Image.LANCZOS)
		pixels = list(img.getdata())
		avg = sum(pixels) / len(pixels)
		self.hash = ''.join('1' if px > avg else '0' for px in pixels)

	def __sub__(self, other):
		bc = len(self.hash)
		hamming = sum(x != y for x, y in zip(self.hash, other.hash))
		e = 2.718281828459045
		sub = int((1 + e**((bc - hamming) / bc) - e) * 100)
		return sub if sub > 0 else 0

	def __repr__(self):
		return '{:x}'.format(int(self.hash, base=2))

	def __int__(self):
		return int(self.hash, base=2)


class HeadlessBrowser():
	WEBDRIVER_TIMEOUT = WEBDRIVER_PAGELOAD_TIMEOUT

	def __init__(self, useragent=None):
		chrome_options = webdriver.ChromeOptions()
		chrome_options.add_argument('--disable-dev-shm-usage')
		chrome_options.add_argument('--ignore-certificate-errors')
		chrome_options.add_argument('--headless')
		chrome_options.add_argument('--no-sandbox')
		chrome_options.add_argument('--disable-gpu')
		chrome_options.add_argument('--disable-extensions')
		chrome_options.add_argument('--disk-cache-size=0')
		chrome_options.add_argument('--aggressive-cache-discard')
		chrome_options.add_argument('--disable-notifications')
		chrome_options.add_argument('--disable-remote-fonts')
		chrome_options.add_argument('--window-size=1366,768')
		if useragent:
			chrome_options.add_argument('--user-agent={}'.format(useragent))
		self.driver = webdriver.Chrome(options=chrome_options)
		self.driver.set_page_load_timeout(self.WEBDRIVER_TIMEOUT)
		self.get = self.driver.get
		self.screenshot = self.driver.get_screenshot_as_png

	def stop(self):
		try:
			self.driver.close()
			self.driver.quit()
		except Exception:
			pass
		try:
			pid = True
			while pid:
				pid, status = os.waitpid(-1, os.WNOHANG)
		except ChildProcessError:
			pass

	def __del__(self):
		self.stop()


# Mapeamento visual de glifos confusáveis para cálculo de correlação de homografia (0% a 100%)
# Formato: glifo_normalizado: (base_ascii, peso_visual_0_a_1)
CONFUSABLE_MAP = {
	# Tops+ (altíssima confusão visual)
	'ı': ('i', 0.96),
	'ɩ': ('i', 0.95),
	'ɗ': ('d', 0.92),
	'ƴ': ('y', 0.92),
	'ƒ': ('f', 0.91),
	'0': ('o', 0.93),
	'1': ('l', 0.93),
	# Tops solicitados (normalizados em NFC quando aplicável + combining marks)
	'ċ': ('c', 0.90),
	'ẹ': ('e', 0.90),
	'ė': ('e', 0.90),
	'ġ': ('g', 0.90),
	'ï': ('i', 0.89),
	'í': ('i', 0.91),
	'ì': ('i', 0.91),
	'į': ('i', 0.90),
	'ĵ': ('j', 0.90),
	'ņ': ('n', 0.89),
	'ơ': ('o', 0.89),
	'ọ': ('o', 0.90),
	'ţ': ('t', 0.89),
	'ư': ('u', 0.89),
	'ų': ('u', 0.90),
	'ż': ('z', 0.90),
	'ȧ': ('a', 0.90),  # ȧ em NFC
	'ạ': ('a', 0.90),  # ạ em NFC
	'ị': ('i', 0.91),  # ị em NFC
	'ȯ': ('o', 0.90),  # ȯ em NFC
	'ş': ('s', 0.89),
	'ł': ('l', 0.90),
	'đ': ('d', 0.90),
	'ß': ('s', 0.84),
	'ą': ('a', 0.90),
	'ę': ('e', 0.90),
	'ľ': ('l', 0.90),
	'ỵ': ('y', 0.90),
	'y̨': ('y', 0.89),
	'y̧': ('y', 0.89),
	'e̛': ('e', 0.89),
	't̛': ('t', 0.89),
	'i̛': ('i', 0.90),
	'f̛': ('f', 0.89),
	'g̛': ('g', 0.89),
	'y̛': ('y', 0.89),
	's̛': ('s', 0.89),
	'ɓ': ('b', 0.91),
	'ƙ': ('k', 0.91),
	'ʋ': ('v', 0.92),
	'Ɩ': ('i', 0.93),
	# Cirílicos e Gregos altamente confusáveis
	'а': ('a', 0.98), 'α': ('a', 0.94), 'ɑ': ('a', 0.94), 'ə': ('a', 0.82),
	'ь': ('b', 0.88), 'ƅ': ('b', 0.90), 'β': ('b', 0.85),
	'с': ('c', 0.98), 'ϲ': ('c', 0.97), 'ƈ': ('c', 0.90),
	'ԁ': ('d', 0.97), 'ժ': ('d', 0.90),
	'е': ('e', 0.98), 'є': ('e', 0.86), 'ɛ': ('e', 0.85), 'ɇ': ('e', 0.89),
	'ԍ': ('g', 0.93), 'ɡ': ('g', 0.97), 'ց': ('g', 0.92),
	'һ': ('h', 0.97), 'ħ': ('h', 0.89),
	'і': ('i', 0.98), 'ι': ('i', 0.94), 'ɨ': ('i', 0.90), 'ɪ': ('i', 0.91),
	'ј': ('j', 0.97), 'ʝ': ('j', 0.91), 'ɉ': ('j', 0.89),
	'к': ('k', 0.95), 'κ': ('k', 0.94), 'ĸ': ('k', 0.92),
	'ӏ': ('l', 0.97), 'ǀ': ('l', 0.95),
	'м': ('m', 0.94), 'ᴍ': ('m', 0.91),
	'п': ('n', 0.89), 'ո': ('n', 0.91), 'η': ('n', 0.88), 'ŋ': ('n', 0.87),
	'о': ('o', 0.98), 'ο': ('o', 0.98), 'ɵ': ('o', 0.92), 'ø': ('o', 0.88),
	'р': ('p', 0.98), 'ρ': ('p', 0.95), 'ƿ': ('p', 0.88), 'ƥ': ('p', 0.90),
	'ԛ': ('q', 0.96), 'ʠ': ('q', 0.90), 'զ': ('q', 0.91),
	'г': ('r', 0.87), 'ɾ': ('r', 0.88), 'ɍ': ('r', 0.88),
	'ѕ': ('s', 0.98), 'ꜱ': ('s', 0.92), 'ʂ': ('s', 0.88),
	'т': ('t', 0.93), 'τ': ('t', 0.91), 'ŧ': ('t', 0.89),
	'υ': ('u', 0.93), 'μ': ('u', 0.88), 'ս': ('u', 0.94), 'ʉ': ('u', 0.89),
	'ѵ': ('v', 0.95), 'ν': ('v', 0.95), 'ᴠ': ('v', 0.91),
	'ԝ': ('w', 0.95), 'ᴡ': ('w', 0.91),
	'х': ('x', 0.98), 'χ': ('x', 0.95),
	'у': ('y', 0.96), 'ʏ': ('y', 0.91),
	'ƶ': ('z', 0.89), 'ᴢ': ('z', 0.91),
	'æ': ('ae', 0.86), 'œ': ('oe', 0.86), 'ĳ': ('ij', 0.90),
}

# Pares de dígrafos visuais equivalentes
DIGRAPH_CONFUSABLES = {
	('rn', 'm'): 0.89, ('m', 'rn'): 0.89,
	('vv', 'w'): 0.90, ('w', 'vv'): 0.90,
	('uu', 'w'): 0.87, ('w', 'uu'): 0.87,
	('cl', 'd'): 0.88, ('d', 'cl'): 0.88,
	('dl', 'd'): 0.84, ('d', 'dl'): 0.84,
	('ol', 'd'): 0.83, ('d', 'ol'): 0.83,
	('lo', 'b'): 0.82, ('b', 'lo'): 0.82,
	('lb', 'b'): 0.83, ('b', 'lb'): 0.83,
	('lh', 'h'): 0.82, ('h', 'lh'): 0.82,
	('lc', 'k'): 0.82, ('k', 'lc'): 0.82,
	('nn', 'm'): 0.87, ('m', 'nn'): 0.87,
	('ii', 'u'): 0.86, ('u', 'ii'): 0.86,
	('ri', 'n'): 0.86, ('n', 'ri'): 0.86,
	('ss', 'ß'): 0.85, ('ß', 'ss'): 0.85,
	('ae', 'æ'): 0.87, ('æ', 'ae'): 0.87,
	('oe', 'œ'): 0.87, ('œ', 'oe'): 0.87,
	('ij', 'ĳ'): 0.90, ('ĳ', 'ij'): 0.90,
}

# Equivalências visuais recíprocas entre ASCII comuns
ASCII_CONFUSABLES = {
	('0', 'o'): 0.93, ('o', '0'): 0.93,
	('1', 'l'): 0.94, ('l', '1'): 0.94,
	('1', 'i'): 0.92, ('i', '1'): 0.92,
	('l', 'i'): 0.93, ('i', 'l'): 0.93,
	('u', 'v'): 0.86, ('v', 'u'): 0.86,
	('c', 'e'): 0.80, ('e', 'c'): 0.80,
	('g', 'q'): 0.84, ('q', 'g'): 0.84,
	('n', 'm'): 0.82, ('m', 'n'): 0.82,
	('n', 'r'): 0.80, ('r', 'n'): 0.80,
	('3', '8'): 0.82, ('8', '3'): 0.82,
	('6', '9'): 0.80, ('9', '6'): 0.80,
	('b', 'd'): 0.82, ('d', 'b'): 0.82,
}


def _char_similarity(g1, g2):
	"""Retorna similaridade visual entre dois grafemas individuais (0.0 a 1.0)."""
	if g1 == g2:
		return 1.0
	n1 = unicodedata.normalize('NFC', g1)
	n2 = unicodedata.normalize('NFC', g2)
	if n1 == n2:
		return 1.0
	if (n1, n2) in ASCII_CONFUSABLES:
		return ASCII_CONFUSABLES[(n1, n2)]

	# Verifica se ambos mapeiam para a mesma base canônica
	b1, w1 = CONFUSABLE_MAP.get(n1, (None, 0.0))
	b2, w2 = CONFUSABLE_MAP.get(n2, (None, 0.0))

	if b1 == n2:
		return w1
	if b2 == n1:
		return w2
	if b1 and b2 and b1 == b2:
		return min(w1, w2) * 0.97

	# Verifica equivalência entre base + acento genérico via NFKD
	base1 = unicodedata.normalize('NFKD', n1)[0] if n1 else ''
	base2 = unicodedata.normalize('NFKD', n2)[0] if n2 else ''
	if base1 == n2 or base2 == n1 or (base1 and base1 == base2 and base1.isalnum()):
		return 0.85

	# Caso especial I / l / i / ı / ɩ
	il_group = {'i', 'l', '1', 'ı', 'ɩ', 'і', 'ӏ', 'ι', 'ị', 'ï', 'í', 'ì', 'į', 'i̛'}
	if n1 in il_group and n2 in il_group:
		return 0.91

	return 0.15


def calcular_correlacao_homografia(dominio_original, dominio_candidato):
	"""Calcula o grau de correlação de homografia (0% a 100%) entre o domínio original e o candidato."""
	try:
		orig_u = unicodedata.normalize('NFC', idna.decode(dominio_original)).lower()
	except Exception:
		orig_u = unicodedata.normalize('NFC', dominio_original).lower()
	try:
		cand_u = unicodedata.normalize('NFC', idna.decode(dominio_candidato)).lower()
	except Exception:
		cand_u = unicodedata.normalize('NFC', dominio_candidato).lower()

	if orig_u == cand_u:
		return 100.0

	sub_o, dom_o, tld_o = domain_tld(orig_u)
	sub_c, dom_c, tld_c = domain_tld(cand_u)

	g1 = _split_graphemes(dom_o)
	g2 = _split_graphemes(dom_c)
	n, m = len(g1), len(g2)

	if n == 0 and m == 0:
		score_dom = 1.0
	elif n == 0 or m == 0:
		score_dom = 0.0
	else:
		# DP ponderada com suporte a dígrafos homográficos (2-para-1 e 1-para-2)
		dp = [[float('inf')] * (m + 1) for _ in range(n + 1)]
		dp[0][0] = 0.0
		for i in range(1, n + 1):
			dp[i][0] = float(i)
		for j in range(1, m + 1):
			dp[0][j] = float(j)

		for i in range(1, n + 1):
			for j in range(1, m + 1):
				sim = _char_similarity(g1[i - 1], g2[j - 1])
				sub_cost = 1.0 - sim
				dp[i][j] = min(
					dp[i - 1][j] + 1.0,       # remoção
					dp[i][j - 1] + 1.0,       # inserção
					dp[i - 1][j - 1] + sub_cost  # substituição
				)
				# Dígrafo 2 -> 1 (ex.: rn -> m)
				if i >= 2:
					pair = ''.join(g1[i - 2:i])
					w = DIGRAPH_CONFUSABLES.get((pair, g2[j - 1]))
					if w is not None:
						dp[i][j] = min(dp[i][j], dp[i - 2][j - 1] + (1.0 - w))
				# Dígrafo 1 -> 2 (ex.: m -> rn)
				if j >= 2:
					pair = ''.join(g2[j - 2:j])
					w = DIGRAPH_CONFUSABLES.get((g1[i - 1], pair))
					if w is not None:
						dp[i][j] = min(dp[i][j], dp[i - 1][j - 2] + (1.0 - w))
				# Transposição adjacente (Damerau)
				if i >= 2 and j >= 2 and g1[i - 1] == g2[j - 2] and g1[i - 2] == g2[j - 1]:
					dp[i][j] = min(dp[i][j], dp[i - 2][j - 2] + 0.35)

		max_len = max(n, m)
		score_dom = max(0.0, 1.0 - (dp[n][m] / max_len))

	# Ajuste para TLD e subdomínio
	tld_sim = 1.0 if tld_o == tld_c else SequenceMatcher(None, tld_o, tld_c).ratio() * 0.65
	sub_sim = 1.0 if sub_o == sub_c else 0.70
	score_total = (score_dom * 0.85) + (tld_sim * 0.10) + (sub_sim * 0.05)

	# Domínio diferente do original nunca deve retornar 100.0%
	pct = round(max(0.0, min(99.9, score_total * 100.0)), 1)
	return pct


class Fuzzer():
	AVAILABLE_FUZZERS = (
		'*original', 'addition', 'bitsquatting', 'cyrillic', 'dictionary',
		'homoglyph', 'tops', 'tops+', 'hyphenation', 'insertion', 'omission',
		'plural', 'repetition', 'replacement', 'subdomain', 'tld-swap',
		'transposition', 'various', 'vowel-swap',
	)
	glyphs_idn_by_tld = {
		**dict.fromkeys(['ad', 'cz', 'sk', 'uk', 'co.uk', 'nl', 'edu', 'us'], {}),
		**dict.fromkeys(['jp', 'co.jp', 'ad.jp', 'ne.jp'], {}),
		**dict.fromkeys(['cn', 'com.cn', 'tw', 'com.tw', 'net.tw'], {}),
		**dict.fromkeys(['info'], {
			'a': ('á', 'ä', 'å', 'ą'),
			'c': ('ć', 'č'),
			'e': ('é', 'ė', 'ę'),
			'i': ('í', 'į'),
			'l': ('ł',),
			'n': ('ñ', 'ń'),
			'o': ('ó', 'ö', 'ø', 'ő'),
			's': ('ś', 'š'),
			'u': ('ú', 'ü', 'ū', 'ű', 'ų'),
			'z': ('ź', 'ż', 'ž'),
			'ae': ('æ',),
		}),
		**dict.fromkeys(['br', 'com.br'], {
			'a': ('à', 'á', 'â', 'ã'),
			'c': ('ç',),
			'e': ('é', 'ê'),
			'i': ('í',),
			'o': ('ó', 'ô', 'õ'),
			'u': ('ú', 'ü'),
			'y': ('ý', 'ÿ'),
		}),
		**dict.fromkeys(['dk'], {
			'a': ('ä', 'å'), 'e': ('é',), 'o': ('ö', 'ø'), 'u': ('ü',), 'ae': ('æ',),
		}),
		**dict.fromkeys(['eu', 'de', 'pl'], {
			'a': ('á', 'à', 'ă', 'â', 'å', 'ä', 'ã', 'ą', 'ā'),
			'c': ('ć', 'ĉ', 'č', 'ċ', 'ç'),
			'd': ('ď', 'đ'),
			'e': ('é', 'è', 'ĕ', 'ê', 'ě', 'ë', 'ė', 'ę', 'ē'),
			'g': ('ğ', 'ĝ', 'ġ', 'ģ'),
			'h': ('ĥ', 'ħ'),
			'i': ('í', 'ì', 'ĭ', 'î', 'ï', 'ĩ', 'į', 'ī'),
			'j': ('ĵ',),
			'k': ('ķ', 'ĸ'),
			'l': ('ĺ', 'ľ', 'ļ', 'ł'),
			'n': ('ń', 'ň', 'ñ', 'ņ'),
			'o': ('ó', 'ò', 'ŏ', 'ô', 'ö', 'ő', 'õ', 'ø', 'ō'),
			'r': ('ŕ', 'ř', 'ŗ'),
			's': ('ś', 'ŝ', 'š', 'ş'),
			't': ('ť', 'ţ', 'ŧ'),
			'u': ('ú', 'ù', 'ŭ', 'û', 'ů', 'ü', 'ű', 'ũ', 'ų', 'ū'),
			'w': ('ŵ',),
			'y': ('ý', 'ŷ', 'ÿ'),
			'z': ('ź', 'ž', 'ż'),
			'ae': ('æ',),
			'oe': ('œ',),
		}),
		**dict.fromkeys(['fi'], {
			'3': ('ʒ',), 'a': ('á', 'ä', 'å', 'â'), 'c': ('č',), 'd': ('đ',), 'g': ('ǧ', 'ǥ'),
			'k': ('ǩ',), 'n': ('ŋ',), 'o': ('õ', 'ö'), 's': ('š',), 't': ('ŧ',), 'z': ('ž',),
		}),
		**dict.fromkeys(['no'], {
			'a': ('á', 'à', 'ä', 'å'), 'c': ('č', 'ç'), 'e': ('é', 'è', 'ê'), 'i': ('ï',),
			'n': ('ŋ', 'ń', 'ñ'), 'o': ('ó', 'ò', 'ô', 'ö', 'ø'), 's': ('š',), 't': ('ŧ',),
			'u': ('ü',), 'z': ('ž',), 'ae': ('æ',),
		}),
		**dict.fromkeys(['be', 'fr', 're', 'yt', 'pm', 'wf', 'tf', 'ch', 'li'], {
			'a': ('à', 'á', 'â', 'ã', 'ä', 'å'), 'c': ('ç',), 'e': ('è', 'é', 'ê', 'ë'),
			'i': ('ì', 'í', 'î', 'ï'), 'n': ('ñ',), 'o': ('ò', 'ó', 'ô', 'õ', 'ö'),
			'u': ('ù', 'ú', 'û', 'ü'), 'y': ('ý', 'ÿ'), 'ae': ('æ',), 'oe': ('œ',),
		}),
		**dict.fromkeys(['ca'], {
			'a': ('à', 'â'), 'c': ('ç',), 'e': ('è', 'é', 'ê', 'ë'), 'i': ('î', 'ï'),
			'o': ('ô',), 'u': ('ù', 'û', 'ü'), 'y': ('ÿ',), 'ae': ('æ',), 'oe': ('œ',),
		}),
	}

	# Tops Homografias solicitadas (normalizadas em NFC para compatibilidade IDNA2008 + clusters combining)
	glyphs_tops = {
		'a': ('ȧ', 'ạ', 'ą'),
		'b': ('ɓ',),
		'c': ('ċ',),
		'd': ('đ',),
		'e': ('ẹ', 'ė', 'ę', 'e̛'),
		'f': ('f̛',),
		'g': ('ġ', 'g̛'),
		'i': ('ı', 'ï', 'í', 'ì', 'į', 'ị', 'i̛', 'ɩ'),
		'j': ('ĵ',),
		'k': ('ƙ',),
		'l': ('ł', 'ľ', 'ı', 'ɩ'),
		'n': ('ņ',),
		'o': ('ơ', 'ọ', 'ȯ'),
		's': ('ş', 'ß', 's̛'),
		't': ('ţ', 't̛'),
		'u': ('ư', 'ų', 'ʋ'),
		'v': ('ʋ',),
		'y': ('ỵ', 'y̨', 'y̧', 'y̛'),
		'z': ('ż',),
		'ss': ('ß',),
	}

	# Tops+ Homografias solicitadas
	glyphs_tops_plus = {
		'i': ('ı', 'ɩ'),
		'l': ('ı', 'ɩ', '1'),
		'd': ('ɗ',),
		'y': ('ƴ',),
		'f': ('ƒ',),
		'o': ('0',),
		'0': ('o',),
	}

	# Homografias Unicode estendidas (incluindo tops, tops+, cirílicos e gregos confusáveis)
	glyphs_unicode = {
		'0': ('o', 'о', 'ο'),
		'1': ('l', 'i', 'ı', 'ɩ', 'ӏ'),
		'2': ('ƻ',),
		'3': ('ʒ', 'з'),
		'5': ('ƽ',),
		'a': ('ạ', 'ă', 'ȧ', 'ɑ', 'å', 'ą', 'â', 'ǎ', 'á', 'ə', 'ä', 'ã', 'ā', 'à', 'а', 'α', 'ẚ'),
		'b': ('ḃ', 'ḅ', 'ƅ', 'ʙ', 'ḇ', 'ɓ', 'ь', 'β'),
		'c': ('č', 'ᴄ', 'ċ', 'ç', 'ć', 'ĉ', 'ƈ', 'с', 'ϲ'),
		'd': ('ď', 'ḍ', 'ḋ', 'ɖ', 'ḏ', 'ɗ', 'ḓ', 'ḑ', 'đ', 'ԁ', 'ժ'),
		'e': ('ê', 'ẹ', 'ę', 'è', 'ḛ', 'ě', 'ɇ', 'ė', 'ĕ', 'é', 'ë', 'ē', 'ȩ', 'e̛', 'е', 'є', 'ɛ'),
		'f': ('ḟ', 'ƒ', 'f̛'),
		'g': ('ǧ', 'ġ', 'ǵ', 'ğ', 'ɡ', 'ǥ', 'ĝ', 'ģ', 'ɢ', 'g̛', 'ԍ', 'ց'),
		'h': ('ȟ', 'ḫ', 'ḩ', 'ḣ', 'ɦ', 'ḥ', 'ḧ', 'ħ', 'ẖ', 'ⱨ', 'ĥ', 'һ'),
		'i': ('ɩ', 'ǐ', 'í', 'ɪ', 'ỉ', 'ȋ', 'ɨ', 'ï', 'ī', 'ĩ', 'ị', 'î', 'ı', 'ĭ', 'į', 'ì', 'i̛', 'і', 'ι'),
		'j': ('ǰ', 'ĵ', 'ʝ', 'ɉ', 'ј'),
		'k': ('ĸ', 'ǩ', 'ⱪ', 'ḵ', 'ķ', 'ᴋ', 'ḳ', 'ƙ', 'к', 'κ'),
		'l': ('ĺ', 'ł', 'ɫ', 'ļ', 'ľ', 'ı', 'ɩ', 'ӏ'),
		'm': ('ᴍ', 'ṁ', 'ḿ', 'ṃ', 'ɱ', 'м'),
		'n': ('ņ', 'ǹ', 'ń', 'ň', 'ṅ', 'ṉ', 'ṇ', 'ꞑ', 'ñ', 'ŋ', 'п', 'ո', 'η'),
		'o': ('ö', 'ó', 'ȯ', 'ỏ', 'ô', 'ᴏ', 'ō', 'ò', 'ŏ', 'ơ', 'ő', 'õ', 'ọ', 'ø', 'о', 'ο', 'ɵ', '0'),
		'p': ('ṗ', 'ƿ', 'ƥ', 'ṕ', 'р', 'ρ'),
		'q': ('ʠ', 'ԛ', 'զ'),
		'r': ('ʀ', 'ȓ', 'ɍ', 'ɾ', 'ř', 'ṛ', 'ɽ', 'ȑ', 'ṙ', 'ŗ', 'ŕ', 'ɼ', 'ṟ', 'г'),
		's': ('ṡ', 'ș', 'ŝ', 'ꜱ', 'ʂ', 'š', 'ś', 'ṣ', 'ş', 'ß', 's̛', 'ѕ'),
		't': ('ť', 'ƫ', 'ţ', 'ṭ', 'ṫ', 'ț', 'ŧ', 't̛', 'т', 'τ'),
		'u': ('ᴜ', 'ų', 'ŭ', 'ū', 'ű', 'ǔ', 'ȕ', 'ư', 'ù', 'ů', 'ʉ', 'ú', 'ȗ', 'ü', 'û', 'ũ', 'ụ', 'ʋ', 'υ', 'μ', 'ս'),
		'v': ('ᶌ', 'ṿ', 'ᴠ', 'ⱴ', 'ⱱ', 'ṽ', 'ʋ', 'ѵ', 'ν'),
		'w': ('ᴡ', 'ẇ', 'ẅ', 'ẃ', 'ẘ', 'ẉ', 'ⱳ', 'ŵ', 'ẁ', 'ԝ'),
		'x': ('ẋ', 'ẍ', 'х', 'χ'),
		'y': ('ŷ', 'ÿ', 'ʏ', 'ẏ', 'ɏ', 'ƴ', 'ȳ', 'ý', 'ỿ', 'ỵ', 'y̨', 'y̧', 'y̛', 'у'),
		'z': ('ž', 'ƶ', 'ẓ', 'ẕ', 'ⱬ', 'ᴢ', 'ż', 'ź', 'ʐ'),
		'ae': ('æ', 'ǽ'),
		'oe': ('œ',),
		'ij': ('ĳ',),
		'ss': ('ß',),
	}

	glyphs_ascii = {
		'0': ('o',),
		'1': ('l', 'i'),
		'3': ('8',),
		'6': ('9',),
		'8': ('3',),
		'9': ('6',),
		'b': ('d', 'lb', 'lo'),
		'c': ('e',),
		'd': ('b', 'cl', 'dl', 'ol'),
		'e': ('c',),
		'g': ('q', 'cj'),
		'h': ('lh',),
		'i': ('1', 'l'),
		'k': ('lc',),
		'l': ('1', 'i'),
		'm': ('n', 'nn', 'rn', 'rr'),
		'n': ('m', 'r', 'ri'),
		'o': ('0',),
		'q': ('g',),
		'u': ('v', 'ii'),
		'v': ('u',),
		'w': ('vv', 'uu'),
		'rn': ('m',),
		'cl': ('d',),
		'vv': ('w',),
		'ii': ('u',),
		'nn': ('m',),
	}

	latin_to_cyrillic = {
		'a': 'а', 'b': 'ь', 'c': 'с', 'd': 'ԁ', 'e': 'е', 'g': 'ԍ', 'h': 'һ',
		'i': 'і', 'j': 'ј', 'k': 'к', 'l': 'ӏ', 'm': 'м', 'o': 'о', 'p': 'р',
		'q': 'ԛ', 's': 'ѕ', 't': 'т', 'v': 'ѵ', 'w': 'ԝ', 'x': 'х', 'y': 'у',
	}

	qwerty = {
		'1': '2q', '2': '3wq1', '3': '4ew2', '4': '5re3', '5': '6tr4', '6': '7yt5', '7': '8uy6', '8': '9iu7', '9': '0oi8', '0': 'po9',
		'q': '12wa', 'w': '3esaq2', 'e': '4rdsw3', 'r': '5tfde4', 't': '6ygfr5', 'y': '7uhgt6', 'u': '8ijhy7', 'i': '9okju8', 'o': '0plki9', 'p': 'lo0',
		'a': 'qwsz', 's': 'edxzaw', 'd': 'rfcxse', 'f': 'tgvcdr', 'g': 'yhbvft', 'h': 'ujnbgy', 'j': 'ikmnhu', 'k': 'olmji', 'l': 'kop',
		'z': 'asx', 'x': 'zsdc', 'c': 'xdfv', 'v': 'cfgb', 'b': 'vghn', 'n': 'bhjm', 'm': 'njk'
	}
	qwertz = {
		'1': '2q', '2': '3wq1', '3': '4ew2', '4': '5re3', '5': '6tr4', '6': '7zt5', '7': '8uz6', '8': '9iu7', '9': '0oi8', '0': 'po9',
		'q': '12wa', 'w': '3esaq2', 'e': '4rdsw3', 'r': '5tfde4', 't': '6zgfr5', 'z': '7uhgt6', 'u': '8ijhz7', 'i': '9okju8', 'o': '0plki9', 'p': 'lo0',
		'a': 'qwsy', 's': 'edxyaw', 'd': 'rfcxse', 'f': 'tgvcdr', 'g': 'zhbvft', 'h': 'ujnbgz', 'j': 'ikmnhu', 'k': 'olmji', 'l': 'kop',
		'y': 'asx', 'x': 'ysdc', 'c': 'xdfv', 'v': 'cfgb', 'b': 'vghn', 'n': 'bhjm', 'm': 'njk'
	}
	azerty = {
		'1': '2a', '2': '3za1', '3': '4ez2', '4': '5re3', '5': '6tr4', '6': '7yt5', '7': '8uy6', '8': '9iu7', '9': '0oi8', '0': 'po9',
		'a': '2zq1', 'z': '3esqa2', 'e': '4rdsz3', 'r': '5tfde4', 't': '6ygfr5', 'y': '7uhgt6', 'u': '8ijhy7', 'i': '9okju8', 'o': '0plki9', 'p': 'lo0m',
		'q': 'zswa', 's': 'edxwqz', 'd': 'rfcxse', 'f': 'tgvcdr', 'g': 'yhbvft', 'h': 'ujnbgy', 'j': 'iknhu', 'k': 'olji', 'l': 'kopm', 'm': 'lp',
		'w': 'sxq', 'x': 'wsdc', 'c': 'xdfv', 'v': 'cfgb', 'b': 'vghn', 'n': 'bhj'
	}
	keyboards = [qwerty, qwertz, azerty]

	def __init__(self, domain, dictionary=[], tld_dictionary=[]):
		self.original_fqdn = domain
		self.subdomain, self.domain, self.tld = domain_tld(domain)
		self.domain = idna.decode(self.domain)
		self.dictionary = list(dictionary)
		self.tld_dictionary = list(tld_dictionary)
		self.domains = set()

	def __enter__(self):
		return self

	def __exit__(self, exc_type, exc_val, exc_tb):
		return

	def _mix_glyphs(self, glyph_map, multi_char=True):
		"""Gera substituições de glifos respeitando grafemas compostos (1 caractere se multi_char=False)."""
		def mix(dom_str):
			clusters = _split_graphemes(dom_str)
			for i, cl in enumerate(clusters):
				for g in glyph_map.get(cl, []):
					yield ''.join(clusters[:i]) + g + ''.join(clusters[i+1:])
			for i in range(len(clusters) - 1):
				pair = clusters[i] + clusters[i + 1]
				for g in glyph_map.get(pair, []):
					yield ''.join(clusters[:i]) + g + ''.join(clusters[i+2:])

		result1 = set(mix(self.domain))
		if not multi_char:
			return result1
		result2 = set()
		for r in result1:
			result2.update(set(mix(r)))
		return result1 | result2

	def _bitsquatting(self):
		masks = [1, 2, 4, 8, 16, 32, 64, 128]
		chars = set('abcdefghijklmnopqrstuvwxyz0123456789-')
		for i, c in enumerate(self.domain):
			for mask in masks:
				b = chr(ord(c) ^ mask)
				if b in chars:
					yield self.domain[:i] + b + self.domain[i+1:]

	def _cyrillic(self):
		cdomain = self.domain
		for l, c in self.latin_to_cyrillic.items():
			cdomain = cdomain.replace(l, c)
		for c, l in zip(cdomain, self.domain):
			if c == l:
				return []
		return [cdomain]

	def _homoglyph(self):
		md = lambda a, b: {k: set(a.get(k, [])) | set(b.get(k, [])) for k in set(a.keys()) | set(b.keys())}
		glyphs = md(self.glyphs_ascii, self.glyphs_unicode)
		return self._mix_glyphs(glyphs, multi_char=True)

	def _tops(self):
		return self._mix_glyphs(self.glyphs_tops, multi_char=False)

	def _tops_plus(self):
		return self._mix_glyphs(self.glyphs_tops_plus, multi_char=False)

	def _hyphenation(self):
		return {self.domain[:i] + '-' + self.domain[i:] for i in range(1, len(self.domain))}

	def _insertion(self):
		result = set()
		for i in range(0, len(self.domain) - 1):
			prefix, orig_c, suffix = self.domain[:i], self.domain[i], self.domain[i+1:]
			for c in (c for keys in self.keyboards for c in keys.get(orig_c, [])):
				result.update({
					prefix + c + orig_c + suffix,
					prefix + orig_c + c + suffix
				})
		return result

	def _omission(self):
		return {self.domain[:i] + self.domain[i+1:] for i in range(len(self.domain))}

	def _repetition(self):
		return {self.domain[:i] + c + self.domain[i:] for i, c in enumerate(self.domain)}

	def _replacement(self):
		for i, c in enumerate(self.domain):
			pre = self.domain[:i]
			suf = self.domain[i+1:]
			for layout in self.keyboards:
				for r in layout.get(c, ''):
					yield pre + r + suf

	def _subdomain(self):
		for i in range(1, len(self.domain) - 1):
			if self.domain[i] not in ['-', '.'] and self.domain[i-1] not in ['-', '.']:
				yield self.domain[:i] + '.' + self.domain[i:]

	def _transposition(self):
		return {self.domain[:i] + self.domain[i+1] + self.domain[i] + self.domain[i+2:] for i in range(len(self.domain) - 1)}

	def _vowel_swap(self):
		vowels = 'aeiou'
		for i in range(0, len(self.domain)):
			for vowel in vowels:
				if self.domain[i] in vowels:
					yield self.domain[:i] + vowel + self.domain[i+1:]

	def _plural(self):
		for i in range(2, len(self.domain) - 2):
			yield self.domain[:i+1] + ('es' if self.domain[i] in ('s', 'x', 'z') else 's') + self.domain[i+1:]

	def _addition(self):
		result = set()
		if '-' in self.domain:
			parts = self.domain.split('-')
			result = {'-'.join(parts[:p]) + chr(i) + '-' + '-'.join(parts[p:]) for i in (*range(48, 58), *range(97, 123)) for p in range(1, len(parts))}
		result.update({self.domain + chr(i) for i in (*range(48, 58), *range(97, 123))})
		return result

	def _dictionary(self):
		result = set()
		for word in self.dictionary:
			if not (self.domain.startswith(word) and self.domain.endswith(word)):
				result.update({
					self.domain + '-' + word,
					self.domain + word,
					word + '-' + self.domain,
					word + self.domain
				})
		if '-' in self.domain:
			parts = self.domain.split('-')
			for word in self.dictionary:
				result.update({
					'-'.join(parts[:-1]) + '-' + word,
					word + '-' + '-'.join(parts[1:])
				})
		return result

	def _tld(self):
		if self.tld in self.tld_dictionary:
			self.tld_dictionary.remove(self.tld)
		return set(self.tld_dictionary)

	def generate(self, fuzzers=[]):
		self.domains = set()
		orig_full = '.'.join(filter(None, [self.subdomain, self.domain, self.tld]))
		if not fuzzers or '*original' in fuzzers:
			self.domains.add(Permutation(
				fuzzer='*original',
				domain=orig_full,
				homografia_correlacao=100.0,
			))

		default_fuzzers = [
			'addition', 'bitsquatting', 'cyrillic', 'tops', 'tops+', 'homoglyph',
			'hyphenation', 'insertion', 'omission', 'plural', 'repetition',
			'replacement', 'subdomain', 'transposition', 'vowel-swap', 'dictionary',
		]

		for f_name in fuzzers or default_fuzzers:
			method_name = '_' + f_name.replace('+', '_plus').replace('-', '_')
			try:
				f = getattr(self, method_name)
			except AttributeError:
				pass
			else:
				for domain in f():
					cand_full = '.'.join(filter(None, [self.subdomain, domain, self.tld]))
					if cand_full == orig_full:
						continue
					self.domains.add(Permutation(
						fuzzer=f_name,
						domain=cand_full,
						homografia_correlacao=calcular_correlacao_homografia(orig_full, cand_full),
					))

		if not fuzzers or 'tld-swap' in fuzzers:
			for tld in self._tld():
				cand_full = '.'.join(filter(None, [self.subdomain, self.domain, tld]))
				self.domains.add(Permutation(
					fuzzer='tld-swap',
					domain=cand_full,
					homografia_correlacao=calcular_correlacao_homografia(orig_full, cand_full),
				))

		if not fuzzers or 'various' in fuzzers:
			various_list = []
			if '.' in self.tld:
				various_list.append('.'.join(filter(None, [self.subdomain, self.domain, self.tld.split('.')[-1]])))
				various_list.append('.'.join(filter(None, [self.subdomain, self.domain + self.tld])))
			if '.' not in self.tld:
				various_list.append('.'.join(filter(None, [self.subdomain, self.domain + self.tld, self.tld])))
			if self.tld != 'com' and '.' not in self.tld:
				various_list.append('.'.join(filter(None, [self.subdomain, self.domain + '-' + self.tld, 'com'])))
				various_list.append('.'.join(filter(None, [self.subdomain, self.domain + self.tld, 'com'])))
			if self.subdomain:
				various_list.append('.'.join([self.subdomain + self.domain, self.tld]))
				various_list.append('.'.join([self.subdomain.replace('.', '') + self.domain, self.tld]))
				various_list.append('.'.join([self.subdomain + '-' + self.domain, self.tld]))
				various_list.append('.'.join([self.subdomain.replace('.', '-') + '-' + self.domain, self.tld]))
			for cand_full in various_list:
				self.domains.add(Permutation(
					fuzzer='various',
					domain=cand_full,
					homografia_correlacao=calcular_correlacao_homografia(orig_full, cand_full),
				))

		def _punycode(domain):
			try:
				norm = unicodedata.normalize('NFC', domain['domain'])
				domain['domain'] = idna.encode(norm).decode()
			except Exception:
				domain['domain'] = ''
			return domain

		self.domains = set(map(_punycode, self.domains))
		for domain in self.domains.copy():
			if not VALID_FQDN_REGEX.match(domain.get('domain')):
				self.domains.discard(domain)

	def permutations(self, registered=False, unregistered=False, dns_all=False, unicode=True, min_correlacao=0.0):
		if registered and not unregistered:
			domains = [x.copy() for x in self.domains if x.is_registered()]
		elif unregistered and not registered:
			domains = [x.copy() for x in self.domains if not x.is_registered()]
		else:
			domains = [x.copy() for x in self.domains]

		if min_correlacao > 0.0:
			domains = [x for x in domains if float(x.get('homografia_correlacao', 0.0)) >= min_correlacao]

		if not dns_all:
			def _cutdns(x):
				if x.is_registered():
					for k in ('dns_ns', 'dns_a', 'dns_aaaa', 'dns_mx'):
						if k in x:
							x[k] = x[k][:1]
				return x
			domains = list(map(_cutdns, domains))

		if unicode:
			def _punydecode(x):
				try:
					raw_puny = x['domain']
					decoded = idna.decode(raw_puny)
					if decoded != raw_puny:
						x['punycode'] = raw_puny
						x['domain'] = decoded
				except Exception:
					pass
				return x
			domains = list(map(_punydecode, domains))

		return sorted(domains)


class Scanner(threading.Thread):
	def __init__(self, queue):
		threading.Thread.__init__(self)
		self._stop_event = threading.Event()
		self.daemon = True
		self.id = 0
		self.jobs = queue
		self.lsh_init = ''
		self.lsh_effective_url = ''
		self.phash_init = None
		self.screenshot_dir = None
		self.url = None
		self.nameservers = []
		self.useragent = ''
		self.option_extdns = False
		self.option_geoip = False
		self.option_lsh = None
		self.option_phash = False
		self.option_banners = False
		self.option_mxcheck = False

	@staticmethod
	def _send_recv_dns(pkt, nameserver, timeout=REQUEST_TIMEOUT_DNS):
		if nameserver.startswith('https://'):
			from dns.query import https as dns_https
			return dns_https(pkt, nameserver, timeout=timeout)
		else:
			from dns.query import udp as dns_udp
			return dns_udp(pkt, nameserver, timeout=timeout)

	def _resolve_dns(self, domain):
		if self.option_extdns:
			resolver = Resolver(configure=True)
			resolver.lifetime = REQUEST_TIMEOUT_DNS
			resolver.timeout = REQUEST_TIMEOUT_DNS
			if self.nameservers:
				resolver.nameservers = self.nameservers
			nxdomain = False
			for rtype in ('A', 'AAAA', 'NS', 'MX'):
				try:
					ans = resolver.resolve(domain['domain'], rtype)
				except NXDOMAIN:
					nxdomain = True
					break
				except NoNameservers:
					continue
				except DNSException:
					continue
				else:
					if rtype == 'A':
						domain['dns_a'] = [str(r) for r in ans]
					elif rtype == 'AAAA':
						domain['dns_aaaa'] = [str(r) for r in ans]
					elif rtype == 'NS':
						domain['dns_ns'] = [str(r).rstrip('.') for r in ans]
					elif rtype == 'MX':
						domain['dns_mx'] = [str(r.exchange).rstrip('.') for r in ans]
				if nxdomain:
					break
		else:
			try:
				ip = socket.gethostbyname(domain['domain'])
			except socket.gaierror:
				pass
			else:
				domain['dns_a'] = [ip]

	def _get_banner_http(self, ip, vhost):
		try:
			sock = socket.socket()
			sock.settimeout(REQUEST_TIMEOUT_HTTP)
			sock.connect((ip, 80))
			sock.sendall('HEAD / HTTP/1.1\r\nHost: {}\r\nUser-Agent: {}\r\n\r\n'.format(vhost, self.useragent).encode())
			resp = sock.recv(1024).decode('utf-8', errors='ignore')
			sock.close()
			for line in resp.splitlines():
				if line.lower().startswith('server:'):
					return line.split(':', 1)[1].strip()
		except Exception:
			pass
		return ''

	def _get_banner_smtp(self, mx):
		try:
			sock = socket.socket()
			sock.settimeout(REQUEST_TIMEOUT_SMTP)
			sock.connect((mx, 25))
			resp = sock.recv(1024).decode('utf-8', errors='ignore')
			sock.close()
			if resp.startswith('220'):
				return resp.split(' ', 1)[1].strip()
		except Exception:
			pass
		return ''

	def _mxcheck(self, mx, from_domain, to_domain):
		try:
			sock = socket.socket()
			sock.settimeout(REQUEST_TIMEOUT_SMTP)
			sock.connect((mx, 25))
			_ = sock.recv(1024)
			sock.sendall('EHLO {}\r\n'.format(from_domain).encode())
			_ = sock.recv(1024)
			sock.sendall('MAIL FROM:<mailtest@{}>\r\n'.format(from_domain).encode())
			resp = sock.recv(1024).decode('utf-8', errors='ignore')
			if resp.startswith('250'):
				sock.sendall('RCPT TO:<mailtest@{}>\r\n'.format(to_domain).encode())
				resp = sock.recv(1024).decode('utf-8', errors='ignore')
				sock.sendall(b'QUIT\r\n')
				sock.close()
				return resp.startswith('250')
			sock.close()
		except Exception:
			pass
		return False

	def stop(self):
		self._stop_event.set()

	def run(self):
		if self.option_geoip:
			geo = geoip()
		if self.option_phash:
			browser = HeadlessBrowser(useragent=self.useragent)

		while not self._stop_event.is_set():
			try:
				domain = self.jobs.get(block=False)
			except queue.Empty:
				break

			self._resolve_dns(domain)

			if self.option_geoip and 'dns_a' in domain:
				try:
					country = geo.country_by_addr(domain['dns_a'][0])
					if country:
						domain['geoip'] = country
				except Exception as e:
					_debug(e)

			if self.option_banners:
				if 'dns_a' in domain:
					banner = self._get_banner_http(domain['dns_a'][0], domain['domain'])
					if banner:
						domain['banner_http'] = banner
				if 'dns_mx' in domain:
					banner = self._get_banner_smtp(domain['dns_mx'][0])
					if banner:
						domain['banner_smtp'] = banner

			if self.option_mxcheck and 'dns_mx' in domain and self.url:
				if self._mxcheck(domain['dns_mx'][0], self.url.domain, domain['domain']):
					domain['mx_spy'] = True

			if self.option_lsh and ('dns_a' in domain or 'dns_aaaa' in domain) and self.url:
				try:
					r = UrlOpener(self.url.full_uri(domain['domain']),
						timeout=REQUEST_TIMEOUT_HTTP,
						headers={'User-Agent': self.useragent},
						verify=False)
					if r.url.split('?')[0] != self.lsh_effective_url:
						if self.option_lsh == 'ssdeep':
							domain['ssdeep'] = ssdeep.compare(self.lsh_init, ssdeep.hash(r.normalized_content))
						elif self.option_lsh == 'tlsh':
							diff = tlsh.diff(self.lsh_init, tlsh.hash(r.normalized_content))
							domain['tlsh'] = max(0, 100 - int(diff / 3))
				except Exception as e:
					_debug(e)

			if self.option_phash and ('dns_a' in domain or 'dns_aaaa' in domain) and self.url:
				try:
					browser.get(self.url.full_uri(domain['domain']))
					screenshot = browser.screenshot()
					ph = pHash(BytesIO(screenshot))
					domain['phash'] = self.phash_init - ph
					if self.screenshot_dir:
						fn = os.path.join(self.screenshot_dir, '{:08x}_{}.png'.format(self.id, domain['domain']))
						with open(fn, 'wb') as f:
							f.write(screenshot)
				except Exception as e:
					_debug(e)

			self.jobs.task_done()


class Format():
	def __init__(self, domains=[]):
		self.domains = domains

	def json(self, indent=4, sort_keys=True):
		return json.dumps(self.domains, indent=indent, sort_keys=sort_keys, ensure_ascii=False)

	def csv(self):
		cols = ['fuzzer', 'domain', 'homografia_correlacao']
		for domain in self.domains:
			for k in domain.keys() - set(cols):
				cols.append(k)
		cols = cols[:3] + sorted(cols[3:])
		csv_lines = [','.join(cols)]
		for domain in self.domains:
			row = []
			for val in [domain.get(c, '') for c in cols]:
				if isinstance(val, str):
					if ',' in val:
						row.append('"{}"'.format(val))
					else:
						row.append(val)
				elif isinstance(val, list):
					row.append(';'.join(val))
				elif isinstance(val, (int, float)):
					row.append(str(val))
			csv_lines.append(','.join(row))
		return '\n'.join(csv_lines)

	def list(self):
		return '\n'.join([x.get('domain') for x in sorted(self.domains)])

	def cli(self, show_unicode=True):
		cli_lines = []
		domains = list(self.domains)
		if not domains:
			return ''
		if show_unicode:
			for domain in domains:
				try:
					domain.update(domain=idna.decode(domain.get('domain')))
				except Exception:
					pass
		wfuz = max([len(x.get('fuzzer', '')) for x in domains]) + 1
		wdom = max([len(x.get('domain', '')) for x in domains]) + 1
		kv = lambda k, v: FG_YEL + k + FG_CYA + v + FG_RST if k else FG_CYA + v + FG_RST
		for domain in domains:
			inf = []
			corr = domain.get('homografia_correlacao')
			if corr is not None:
				corr_str = '{}%'.format(int(corr) if float(corr).is_integer() else corr)
				if float(corr) >= 90.0:
					inf.append(FG_RED + 'CORRELACAO:' + corr_str + FG_RST)
				elif float(corr) >= 75.0:
					inf.append(FG_YEL + 'CORRELACAO:' + FG_CYA + corr_str + FG_RST)
				else:
					inf.append(kv('CORRELACAO:', corr_str))
			if 'dns_a' in domain:
				inf.append(';'.join(domain['dns_a']) + (kv('/', domain['geoip'].replace(' ', '')) if 'geoip' in domain else ''))
			if 'dns_aaaa' in domain:
				inf.append(';'.join(domain['dns_aaaa']))
			if 'dns_ns' in domain:
				inf.append(kv('NS:', ';'.join(domain['dns_ns'])))
			if 'dns_mx' in domain:
				inf.append(kv('MX-ESPIAO:' if domain.get('mx_spy') else 'MX:', ';'.join(domain['dns_mx'])))
			if 'banner_http' in domain:
				inf.append(kv('HTTP:', domain['banner_http']))
			if 'banner_smtp' in domain:
				inf.append(kv('SMTP:', domain['banner_smtp']))
			if 'whois_registrar' in domain:
				inf.append(kv('REGISTRADOR:', domain['whois_registrar']))
			if 'whois_created' in domain:
				inf.append(kv('CRIADO:', domain['whois_created']))
			if domain.get('ssdeep', 0) > 0:
				inf.append(kv('SSDEEP:', '{}%'.format(domain['ssdeep'])))
			if domain.get('tlsh', 0) > 0:
				inf.append(kv('TLSH:', '{}%'.format(domain['tlsh'])))
			if domain.get('phash', 0) > 0:
				inf.append(kv('PHASH:', '{}%'.format(domain['phash'])))
			cli_lines.append('{}{[fuzzer]:<{}}{} {[domain]:<{}} {}'.format(FG_BLU, domain, wfuz, FG_RST, domain, wdom, ' '.join(inf or ['-'])))
		return '\n'.join(cli_lines)


def cleaner(func):
	def wrapper(*args, **kwargs):
		result = func(*args, **kwargs)
		if threading.current_thread() is threading.main_thread():
			for sig in (signal.SIGINT, signal.SIGTERM):
				signal.signal(sig, signal.default_int_handler)
		sys.argv = sys.argv[0:1]
		return result
	return wrapper


@cleaner
def run(**kwargs):
	parser = argparse.ArgumentParser(
		prog='NKS1097 - HomoScan',
		usage='%(prog)s [OPÇÕES]... DOMÍNIO',
		add_help=False,
		description=(
			'NKS1097 - HomoScan: Motor de permutação e detecção de ataques homográficos IDN, '
			'typosquatting, falsificação de marca e grau de correlação visual (0% a 100%).'
		),
		formatter_class=lambda prog: argparse.HelpFormatter(prog, max_help_position=32)
	)
	parser._positionals.title = 'argumentos posicionais'
	parser._optionals.title = 'opções'

	parser.add_argument('domain', metavar='DOMÍNIO', help='Nome de domínio ou URL alvo para varredura')
	parser.add_argument('-h', '--help', action='store_true', help='Exibe esta mensagem de ajuda e sai')
	parser.add_argument('-a', '--all', action='store_true', help='Exibe todos os registros DNS em vez de apenas o primeiro')
	parser.add_argument('-b', '--banners', action='store_true', help='Coleta banners de serviço HTTP e SMTP')
	parser.add_argument('-d', '--dictionary', type=str, metavar='ARQUIVO', help='Gera variações adicionais usando ARQUIVO de dicionário')
	parser.add_argument('-f', '--format', type=str, metavar='FORMATO', default='cli', help='Formato de saída: cli, csv, json, list (padrão: cli)')
	parser.add_argument('--fuzzers', type=str, metavar='LISTA', help='Usa apenas os algoritmos selecionados (separados por vírgula; inclui tops e tops+)')
	parser.add_argument('--tops', action='store_true', help='Ativa exclusivamente/inclui o conjunto Tops Homografias')
	parser.add_argument('--tops-plus', '--tops+', dest='tops_plus', action='store_true', help='Ativa exclusivamente/inclui o conjunto Tops+ Homografias')
	parser.add_argument('--min-correlacao', type=float, metavar='PCT', default=0.0, help='Filtra domínios com correlação de homografia mínima (0 a 100)')
	parser.add_argument('--unicode', action='store_true', help='Exibe domínios homográficos em Unicode legível (ativo por padrão)')
	parser.add_argument('--punycode', action='store_true', help='Exibe domínios IDN em formato Punycode (xn--...) em vez de Unicode')
	parser.add_argument('-g', '--geoip', action='store_true', help='Consulta a localização geográfica (GeoIP) dos IPs')
	parser.add_argument('--lsh', metavar='LSH', nargs='?', const='ssdeep', choices=['ssdeep', 'tlsh'],
		help='Avalia similaridade de página web via algoritmo LSH: ssdeep ou tlsh (padrão: ssdeep)')
	parser.add_argument('--lsh-url', metavar='URL', help='Sobrescreve a URL original para comparação LSH')
	parser.add_argument('-m', '--mxcheck', action='store_true', help='Verifica se o servidor MX permite interceptação de e-mails')
	parser.add_argument('-o', '--output', type=str, metavar='ARQUIVO', help='Salva a saída no ARQUIVO especificado')
	parser.add_argument('-r', '--registered', action='store_true', help='Exibe apenas domínios registrados (ativos no DNS)')
	parser.add_argument('-u', '--unregistered', action='store_true', help='Exibe apenas domínios não registrados')
	parser.add_argument('-p', '--phash', action='store_true', help='Renderiza páginas web e avalia similaridade visual (pHash)')
	parser.add_argument('--phash-url', metavar='URL', help='Sobrescreve a URL original para renderização pHash')
	parser.add_argument('--screenshots', metavar='DIR', help='Salva capturas de tela das páginas em DIR')
	parser.add_argument('-s', '--ssdeep', action='store_true', help=argparse.SUPPRESS)
	parser.add_argument('--ssdeep-url', help=argparse.SUPPRESS)
	parser.add_argument('-t', '--threads', type=int, metavar='NUM', default=THREAD_COUNT_DEFAULT,
		help='Define o número de threads simultâneas (padrão: %s)' % THREAD_COUNT_DEFAULT)
	parser.add_argument('-w', '--whois', action='store_true', help='Consulta WHOIS para data de criação e registrador')
	parser.add_argument('--tld', type=str, metavar='ARQUIVO', help='Substitui o TLD usando uma lista em ARQUIVO')
	parser.add_argument('--nameservers', type=str, metavar='LISTA', help='Servidores DNS ou DoH personalizados (separados por vírgula)')
	parser.add_argument('--useragent', type=str, metavar='TEXTO', default=USER_AGENT_STRING,
		help='Define o cabeçalho User-Agent (padrão: %s)' % USER_AGENT_STRING)
	parser.add_argument('--version', action='version', version='{} {}'.format(__app__, __version__), help='Exibe a versão e sai')

	if kwargs:
		sys.argv = ['']
		for k, v in kwargs.items():
			if k in ('domain',):
				sys.argv.append(v)
			else:
				if v is not False:
					sys.argv.append('--' + k.replace('_', '-'))
				if not isinstance(v, bool):
					sys.argv.append(str(v))

		def _parser_error(msg):
			raise Exception(msg) from None
		parser.error = _parser_error

	if not sys.argv[1:] or '-h' in sys.argv or '--help' in sys.argv:
		print('{}{} v{} por {}{}\n'.format(ST_BRI, __app__, __version__, __author__, ST_RST))
		parser.print_help()
		return

	args = parser.parse_args()
	show_unicode = not args.punycode

	if not args.output:
		for stream in (sys.stdout, sys.stderr):
			if hasattr(stream, 'reconfigure'):
				try:
					stream.reconfigure(encoding='utf-8', errors='replace')
				except Exception:
					pass

	threads = []
	jobs = queue.Queue()

	def p_cli(text):
		if args.format == 'cli' and sys.stdout.isatty():
			print(text, end='', flush=True)

	def p_err(text):
		print(str(text), file=sys.stderr, flush=True)

	def signal_handler(sig, frame):
		if threads:
			print('\ninterrompendo threads... ', file=sys.stderr, flush=True)
			jobs.queue.clear()
			for worker in threads:
				worker.stop()
			threads.clear()
		sys.tracebacklimit = 0
		raise KeyboardInterrupt

	if args.registered and args.unregistered:
		parser.error('os argumentos --registered e --unregistered são mutuamente exclusivos')

	if args.min_correlacao < 0.0 or args.min_correlacao > 100.0:
		parser.error('--min-correlacao deve estar entre 0 e 100')

	if args.ssdeep:
		p_err('AVISO: o argumento --ssdeep está obsoleto, use --lsh ssdeep')
		args.lsh = 'ssdeep'
	if args.ssdeep_url:
		p_err('AVISO: o argumento --ssdeep-url está obsoleto, use --lsh-url')
		args.lsh_url = args.ssdeep_url

	if not args.lsh and args.lsh_url:
		parser.error('o argumento --lsh-url exige --lsh')

	if not args.phash:
		if args.phash_url:
			parser.error('o argumento --phash-url exige --phash')
		if args.screenshots:
			parser.error('o argumento --screenshots exige --phash')

	if not kwargs and args.format not in ('cli', 'csv', 'json', 'list'):
		parser.error('formato de saída inválido (escolha entre: cli, csv, json, list)')

	if args.threads < 1:
		parser.error('o número de threads deve ser maior que zero')

	fuzzers = []
	if args.fuzzers:
		fuzzers = [x.strip().lower() for x in set(args.fuzzers.split(',')) if x.strip()]
	if args.tops and 'tops' not in fuzzers:
		fuzzers.append('tops')
	if args.tops_plus and 'tops+' not in fuzzers:
		fuzzers.append('tops+')

	if fuzzers:
		if args.dictionary and 'dictionary' not in fuzzers:
			parser.error('o argumento --dictionary requer o algoritmo dictionary habilitado em --fuzzers')
		if args.tld and 'tld-swap' not in fuzzers:
			parser.error('o argumento --tld requer o algoritmo tld-swap habilitado em --fuzzers')
		all_fuzzers = sorted(Fuzzer.AVAILABLE_FUZZERS)
		if not set(fuzzers).issubset(all_fuzzers):
			parser.error('o argumento --fuzzers aceita valores separados por vírgula dentre: {}'.format(' '.join(all_fuzzers)))

	nameservers = []
	if args.nameservers:
		if not MODULE_DNSPYTHON:
			parser.error('biblioteca DNSPython não instalada')
		nameservers = args.nameservers.split(',')
		for addr in nameservers:
			if re.match(r'^https://[a-z0-9.-]{4,253}/dns-query$', addr):
				try:
					from dns.query import https
				except ImportError:
					parser.error('DNS-over-HTTPS exige DNSPython 2.x ou superior')
				else:
					del https
				continue
			if re.match(r'^((25[0-5]|(2[0-4]|1\d|[1-9]|)\d)(\.(?!$)|$)){4}$', addr):
				continue
			parser.error('servidor DNS inválido: {}'.format(addr))

	dictionary = []
	if args.dictionary:
		re_subd = re.compile(r'^(?:(?:xn--)[a-z0-9-]{3,59}|[a-z0-9-]{1,63})$')
		try:
			with open(args.dictionary, encoding='utf-8') as f:
				dictionary = [x for x in set(f.read().lower().splitlines()) if re_subd.match(x)]
		except UnicodeDecodeError:
			parser.error('erro de decodificação UTF-8 ao ler: {}'.format(args.dictionary))
		except OSError as err:
			parser.error('não foi possível abrir {} ({})'.format(args.dictionary, err.strerror.lower()))

	tld = []
	if args.tld:
		re_tld = re.compile(r'^[a-z0-9-]{2,63}(?:\.[a-z0-9-]{2,63})?$')
		try:
			with open(args.tld, encoding='utf-8') as f:
				tld = [x for x in set(f.read().lower().splitlines()) if re_tld.match(x)]
		except UnicodeDecodeError:
			parser.error('erro de decodificação UTF-8 ao ler: {}'.format(args.tld))
		except OSError as err:
			parser.error('não foi possível abrir {} ({})'.format(args.tld, err.strerror.lower()))

	if args.output:
		sys._stdout = sys.stdout
		try:
			sys.stdout = open(args.output, 'w' if args.output == os.devnull else 'x', encoding='utf-8')
		except OSError as err:
			parser.error('não foi possível criar o arquivo {} ({})'.format(args.output, err.strerror.lower()))

	lsh_url = None
	if args.lsh:
		if args.lsh == 'ssdeep' and not MODULE_SSDEEP:
			parser.error('biblioteca ssdeep/ppdeep não encontrada')
		if args.lsh == 'tlsh' and not MODULE_TLSH:
			parser.error('biblioteca py-tlsh não encontrada')
		if args.lsh_url:
			try:
				lsh_url = UrlParser(args.lsh_url)
			except ValueError:
				parser.error('nome de domínio inválido: ' + args.lsh_url)

	phash_url = None
	if args.phash or args.screenshots:
		if not MODULE_PIL:
			parser.error('biblioteca Pillow (PIL) não encontrada')
		if not MODULE_SELENIUM:
			parser.error('biblioteca Selenium WebDriver não encontrada')
		try:
			_ = HeadlessBrowser()
		except Exception as e:
			parser.error(str(e))
		if args.screenshots:
			if not os.access(args.screenshots, os.W_OK | os.X_OK):
				parser.error('permissões insuficientes no diretório: %s' % args.screenshots)
		if args.phash_url:
			try:
				phash_url = UrlParser(args.phash_url)
			except ValueError:
				parser.error('nome de domínio inválido: ' + args.phash_url)

	if args.geoip:
		if not MODULE_GEOIP:
			parser.error('biblioteca geoip2 ou arquivo GeoLite2-Country.mmdb não encontrado (verifique $GEOLITE2_MMDB)')

	try:
		url = UrlParser(args.domain)
	except Exception:
		parser.error('nome de domínio inválido: ' + args.domain)

	if threading.current_thread() is threading.main_thread():
		for sig in (signal.SIGINT, signal.SIGTERM):
			signal.signal(sig, signal_handler)

	fuzz = Fuzzer(url.domain, dictionary=dictionary, tld_dictionary=tld)
	fuzz.generate(fuzzers=fuzzers)
	domains = fuzz.domains

	if not domains:
		parser.error('os algoritmos selecionados não geraram permutações para o domínio informado')

	if args.format == 'list':
		filtered = fuzz.permutations(unicode=show_unicode, min_correlacao=args.min_correlacao)
		print(Format(filtered).list())
		if hasattr(sys, '_stdout'):
			sys.stdout = sys._stdout
		return list(map(dict, filtered)) if kwargs else None

	if not MODULE_DNSPYTHON:
		p_err('AVISO: recursos de DNS limitados por falta da biblioteca dnspython')

	p_cli(FG_RND + ST_BRI +
r''' _   _ _  ______  _  ___   ___ _____      _   _                       ____
| \ | | |/ / ___|/ |/ _ \ / _ \___  |    | | | | ___  _ __ ___   ___ / ___|  ___ __ _ _ __
|  \| | ' /\___ \| | | | | (_) | / /_____| |_| |/ _ \| '_ ` _ \ / _ \___ \ / __/ _` | '_ \
| |\  | . \ ___) | | |_| |\__, |/ /|_____|  _  | (_) | | | | | | (_) |__) | (_| (_| | | | |
|_| \_|_|\_\____/|_|\___/   /_//_/       |_| |_|\___/|_| |_| |_|\___/____/ \___\__,_|_| |_|

  %s v%s | %s
''' % (__app__, __version__, __author__) + FG_RST + ST_RST)

	if args.lsh or args.phash:
		proxies = urllib.request.getproxies()
		if proxies:
			p_cli('usando proxy: {}\n'.format(' '.join(set(proxies.values()))))

	lsh_init = str()
	lsh_effective_url = str()
	if args.lsh:
		request_url = lsh_url.full_uri() if lsh_url else url.full_uri()
		p_cli('baixando conteúdo de: {} '.format(request_url))
		try:
			r = UrlOpener(request_url,
				timeout=REQUEST_TIMEOUT_HTTP,
				headers={'User-Agent': args.useragent},
				verify=True)
		except Exception as e:
			if kwargs:
				raise
			p_err(e)
			sys.exit(1)
		else:
			p_cli('> {} [{:.1f} KB]\n'.format(r.url.split('?')[0], len(r.content) / 1024))
			if args.lsh == 'ssdeep':
				lsh_init = ssdeep.hash(r.normalized_content)
			elif args.lsh == 'tlsh':
				lsh_init = tlsh.hash(r.normalized_content)
			lsh_effective_url = r.url.split('?')[0]
			if lsh_init in (None, '', 'TNULL', '3::'):
				args.lsh = None

	if args.phash:
		request_url = phash_url.full_uri() if phash_url else url.full_uri()
		p_cli('renderizando página web: {}\n'.format(request_url))
		browser = HeadlessBrowser(useragent=args.useragent)
		try:
			browser.get(request_url)
			screenshot = browser.screenshot()
		except Exception as e:
			if kwargs:
				raise
			p_err(e)
			sys.exit(1)
		else:
			phash = pHash(BytesIO(screenshot))
			browser.stop()

	# Filtra por correlação mínima antes do scan DNS quando informado para acelerar a varredura
	if args.min_correlacao > 0.0:
		domains = {d for d in domains if float(d.get('homografia_correlacao', 0.0)) >= args.min_correlacao}
		fuzz.domains = domains
		if not domains:
			parser.error('nenhuma permutação atingiu a correlação mínima de {}%'.format(args.min_correlacao))

	for task in domains:
		jobs.put(task)

	sid = int.from_bytes(os.urandom(4), sys.byteorder)
	for _ in range(args.threads):
		worker = Scanner(jobs)
		worker.id = sid
		worker.url = url
		worker.option_extdns = MODULE_DNSPYTHON
		if args.geoip:
			worker.option_geoip = True
		if args.banners:
			worker.option_banners = True
		if args.lsh and lsh_init:
			worker.option_lsh = args.lsh
			worker.lsh_init = lsh_init
			worker.lsh_effective_url = lsh_effective_url
		if args.phash:
			worker.option_phash = True
			worker.phash_init = phash
			worker.screenshot_dir = args.screenshots
		if args.mxcheck:
			worker.option_mxcheck = True
		if args.nameservers:
			worker.nameservers = nameservers
		worker.useragent = args.useragent
		worker.start()
		threads.append(worker)

	p_cli('{} threads de varredura iniciadas\n'.format(args.threads))

	ttime = 0
	ival = 0.2
	while True:
		time.sleep(ival)
		ttime += ival
		dlen = len(domains)
		comp = dlen - jobs.qsize()
		if not comp:
			continue
		rate = int(comp / ttime) + 1
		eta = jobs.qsize() // rate
		found = sum([1 for x in domains if x.is_registered()])
		p_cli(ST_CLR + '\rpermutações: {:.2%} de {} | encontrados: {} | restante: {:d}m {:02d}s | velocidade: {:d} qps'.format(
			comp / dlen, dlen, found, eta // 60, eta % 60, rate))
		if jobs.empty():
			break
		if sum([1 for x in threads if x.is_alive()]) == 0:
			break
	p_cli('\n')

	for worker in threads:
		worker.stop()
	for worker in threads:
		worker.join()

	domains = fuzz.permutations(
		registered=args.registered,
		unregistered=args.unregistered,
		dns_all=args.all,
		unicode=show_unicode,
		min_correlacao=args.min_correlacao,
	)

	if args.whois:
		total = sum([1 for x in domains if x.is_registered()])
		whois = Whois()
		for i, domain in enumerate([x for x in domains if x.is_registered()]):
			p_cli(ST_CLR + '\rWHOIS: {} ({:.2%})'.format(domain['domain'], (i + 1) / total))
			try:
				wreply = whois.whois('.'.join(domain_tld(domain['domain'])[1:]))
			except Exception as e:
				_debug(e)
			else:
				if wreply.get('creation_date'):
					domain['whois_created'] = wreply.get('creation_date').strftime('%Y-%m-%d')
				if wreply.get('registrar'):
					domain['whois_registrar'] = wreply.get('registrar')
		p_cli('\n')

	p_cli('\n')

	if domains:
		if args.format == 'csv':
			print(Format(domains).csv())
		elif args.format == 'json':
			print(Format(domains).json())
		elif args.format == 'cli':
			print(Format(domains).cli(show_unicode=show_unicode))

	if hasattr(sys, '_stdout'):
		sys.stdout = sys._stdout

	if kwargs:
		return list(map(dict, domains))


if __name__ == '__main__':
	try:
		run()
	except BrokenPipeError:
		pass
