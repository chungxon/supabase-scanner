#!/usr/bin/env python3
"""
Supabase Security Scanner
Scans exposed Supabase JWTs, enumerates accessible tables,
and detects sensitive data exposure automatically.

Usage:
    python3 scan.py <supabase-url> <jwt-token>

Example:
    python3 scan.py https://xxxxx.supabase.co eyJhbGciOiJI...
"""

import argparse
import base64
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

# ─── Colors ──────────────────────────────────────────────────────────────────


class C:
    """Terminal color codes."""

    RST = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RED = "\033[91m"
    GRN = "\033[92m"
    YEL = "\033[93m"
    BLU = "\033[94m"
    MAG = "\033[95m"
    CYN = "\033[96m"
    WHT = "\033[97m"
    BG_RED = "\033[41m"
    BG_YEL = "\033[43m"
    BG_GRN = "\033[42m"


# ─── Sensitive Column Patterns ───────────────────────────────────────────────

SENSITIVE_PATTERNS = {
    "CRITICAL": [
        "password",
        "passwd",
        "pass_hash",
        "password_hash",
        "hashed_password",
        "secret",
        "secret_key",
        "api_key",
        "apikey",
        "api_secret",
        "access_token",
        "refresh_token",
        "auth_token",
        "token",
        "private_key",
        "priv_key",
        "credit_card",
        "card_number",
        "card_num",
        "cc_number",
        "cvv",
        "cvc",
        "ccv",
        "ssn",
        "social_security",
        "social_security_number",
        "encryption_key",
        "master_key",
    ],
    "HIGH": [
        "email",
        "email_address",
        "user_email",
        "phone",
        "phone_number",
        "mobile",
        "mobile_number",
        "telephone",
        "address",
        "street_address",
        "home_address",
        "mailing_address",
        "date_of_birth",
        "dob",
        "birth_date",
        "birthday",
        "salary",
        "income",
        "compensation",
        "wage",
        "bank_account",
        "account_number",
        "iban",
        "routing_number",
        "drivers_license",
        "driver_license",
        "passport_number",
        "tax_id",
        "ein",
        "tin",
    ],
    "MEDIUM": [
        "first_name",
        "last_name",
        "full_name",
        "display_name",
        "username",
        "user_name",
        "login",
        "ip_address",
        "ip_addr",
        "client_ip",
        "remote_addr",
        "location",
        "geo_location",
        "latitude",
        "longitude",
        "lat",
        "lng",
        "age",
        "gender",
        "race",
        "ethnicity",
        "religion",
        "medical",
        "diagnosis",
        "health",
    ],
}

# Fields that should NEVER be flagged, even if they contain a sensitive pattern substring
NON_SENSITIVE_FIELDS = [
    "id",
    "uuid",
    "uid",
    "created_at",
    "updated_at",
    "deleted_at",
    "modified_at",
    "created_by",
    "updated_by",
    "description",
    "title",
    "content",
    "body",
    "text",
    "note",
    "notes",
    "name",
    "label",
    "slug",
    "handle",
    "image",
    "image_url",
    "avatar",
    "avatar_url",
    "icon",
    "thumbnail",
    "photo",
    "picture",
    "logo",
    "banner",
    "cover",
    "url",
    "link",
    "href",
    "src",
    "source",
    "type",
    "kind",
    "category",
    "status",
    "state",
    "role",
    "count",
    "total",
    "amount",
    "quantity",
    "size",
    "color",
    "colour",
    "theme",
    "author",
    "creator",
    "owner",
    "search_vector",
    "vector",
    "embedding",
    "metadata",
    "meta",
    "config",
    "options",
    "settings",
    "is_active",
    "is_deleted",
    "is_public",
    "is_verified",
    "enabled",
    "disabled",
    "visible",
    "hidden",
    "sort_order",
    "position",
    "rank",
    "priority",
    "weight",
    "currency",
    "language",
    "locale",
    "timezone",
    "example_emails",  # Example/template data
]

# Regex patterns for detecting sensitive data in actual cell values
VALUE_PATTERNS = {
    "EMAIL": {
        "regex": re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}"),
        "severity": "HIGH",
        "description": "email address",
    },
    "CREDIT_CARD": {
        "regex": re.compile(r"\b(?:\d{4}[-\s]?){3}\d{4}\b"),
        "severity": "CRITICAL",
        "description": "credit card number",
    },
    "JWT": {
        "regex": re.compile(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"),
        "severity": "CRITICAL",
        "description": "JWT token",
    },
    "PHONE": {
        "regex": re.compile(
            r"(?:\+\d{1,3}[-.\s]?)?\(?\d{2,4}\)?[-.\s]?\d{3,4}[-.\s]?\d{3,4}"
        ),
        "severity": "HIGH",
        "description": "phone number",
        "min_digits": 10,  # Minimum digits to avoid false positives on short numbers
    },
    "SSN": {
        "regex": re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
        "severity": "CRITICAL",
        "description": "SSN",
    },
    "IP_ADDRESS": {
        "regex": re.compile(
            r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"
        ),
        "severity": "MEDIUM",
        "description": "IP address",
    },
}

# ─── Helpers ─────────────────────────────────────────────────────────────────


def banner():
    print(
        f"""
{C.RED}{C.BOLD}╔══════════════════════════════════════════════════════════╗
║             SUPABASE SECURITY SCANNER                    ║
╚══════════════════════════════════════════════════════════╝{C.RST}
{C.DIM}  Scan exposed JWTs · Enumerate tables · Detect PII leaks{C.RST}
"""
    )


def severity_color(severity: str) -> str:
    return {
        "CRITICAL": C.RED,
        "HIGH": C.MAG,
        "MEDIUM": C.YEL,
        "LOW": C.BLU,
        "INFO": C.CYN,
        "OK": C.GRN,
    }.get(severity, C.WHT)


def print_section(title: str):
    print(f"\n{C.BOLD}{C.CYN}{'─' * 60}")
    print(f"  {title}")
    print(f"{'─' * 60}{C.RST}\n")


def print_finding(severity: str, message: str):
    color = severity_color(severity)
    tag = f"[{severity}]"
    print(f"  {color}{C.BOLD}{tag:12}{C.RST} {message}")


def print_detail(message: str):
    print(f"  {C.DIM}{'':12} {message}{C.RST}")


def api_request(
    url: str,
    headers: dict,
    method: str = "GET",
    timeout: int = 15,
    return_headers: bool = False,
):
    """
    Make an HTTP request.

    Returns (status_code, response_body_dict_or_list, error_string) by default,
    or (status_code, body, error_string, response_headers) when return_headers=True.
    response_headers is an email.message.Message (case-insensitive dict) or None.
    """

    def _result(status, data, err, resp_headers):
        if return_headers:
            return status, data, err, resp_headers
        return status, data, err

    try:
        req = urllib.request.Request(url, headers=headers, method=method)
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8")
            try:
                data = json.loads(body)
            except json.JSONDecodeError:
                data = body
            return _result(resp.status, data, None, resp.headers)
    except urllib.error.HTTPError as e:
        body = ""
        try:
            body = e.read().decode("utf-8")
        except Exception:
            pass
        try:
            data = json.loads(body)
        except (json.JSONDecodeError, Exception):
            data = body
        return _result(e.code, data, str(e), e.headers)
    except urllib.error.URLError as e:
        return _result(None, None, str(e.reason), None)
    except Exception as e:
        return _result(None, None, str(e), None)


def decode_jwt(token: str) -> dict | None:
    """Decode JWT payload without verification."""
    try:
        parts = token.split(".")
        if len(parts) != 3:
            return None
        payload = parts[1]
        # Add padding
        padding = 4 - len(payload) % 4
        if padding != 4:
            payload += "=" * padding
        decoded = base64.urlsafe_b64decode(payload)
        result = json.loads(decoded)
        return result if isinstance(result, dict) else None
    except Exception:
        return None


def decode_jwt_header(token: str) -> dict | None:
    """Decode JWT header without verification."""
    try:
        parts = token.split(".")
        header = parts[0]
        padding = 4 - len(header) % 4
        if padding != 4:
            header += "=" * padding
        decoded = base64.urlsafe_b64decode(header)
        return json.loads(decoded)
    except Exception:
        return None


def normalize_url(url: str) -> str:
    """Ensure URL has https:// and no trailing slash."""
    url = url.strip().rstrip("/")
    if not url.startswith("http"):
        url = "https://" + url
    return url


def parse_content_range_count(resp_headers) -> int | None:
    """Parse the total row count from a PostgREST Content-Range header.

    PostgREST returns counts as 'start-end/total' (e.g. '0-0/1234') or
    '*/total' when the range is unsatisfiable. Returns the total as an int,
    or None when it is unknown ('*') or the header is missing/malformed.
    """
    if not resp_headers:
        return None
    value = resp_headers.get("Content-Range")
    if not value or "/" not in value:
        return None
    total = value.rsplit("/", 1)[-1].strip()
    if total == "*" or not total.isdigit():
        return None
    return int(total)


def classify_api_key(token: str) -> tuple:
    """Classify a Supabase API key.

    Supabase now issues non-JWT keys ('sb_publishable_...', 'sb_secret_...')
    alongside the legacy JWT anon/service_role keys. Returns (key_type, role)
    where key_type is 'jwt' or 'new', and role is the effective privilege
    ('service_role', 'anon', 'authenticated', or a decoded/unknown value).
    """
    t = token.strip()
    if t.startswith("sb_secret_"):
        # New secret key — full access, equivalent to legacy service_role.
        return "new", "service_role"
    if t.startswith("sb_publishable_"):
        # New publishable key — public, equivalent to legacy anon.
        return "new", "anon"
    payload = decode_jwt(t)
    if payload:
        return "jwt", payload.get("role", "unknown")
    return "unknown", "unknown"


def is_non_sensitive(column_name: str) -> bool:
    """Check if a column is in the non-sensitive exclusion list."""
    col_lower = column_name.lower()
    return col_lower in NON_SENSITIVE_FIELDS


def classify_column(column_name: str) -> tuple | None:
    """Check if a column name matches sensitive patterns.
    Uses underscore-delimited word splitting to avoid false positives
    (e.g., 'image' should NOT match 'age').
    Checks exclusion list first to skip known non-sensitive fields.
    Returns (severity, pattern) or None."""
    if is_non_sensitive(column_name):
        return None

    col_lower = column_name.lower()
    # Split by underscores to get word segments
    segments = col_lower.split("_")

    for severity in ["CRITICAL", "HIGH", "MEDIUM"]:
        for pattern in SENSITIVE_PATTERNS[severity]:
            pattern_parts = pattern.split("_")
            # Check if the pattern segments appear as a contiguous subsequence
            # of the column segments
            plen = len(pattern_parts)
            for i in range(len(segments) - plen + 1):
                if segments[i : i + plen] == pattern_parts:
                    return severity, pattern
    return None


def scan_value(value) -> list:
    """Scan a single cell value for sensitive data patterns.
    Returns list of (pattern_name, severity, description) matches."""
    if value is None:
        return []
    s = str(value)
    if len(s) < 5:  # Skip very short values
        return []

    matches = []
    for name, config in VALUE_PATTERNS.items():
        if config["regex"].search(s):
            # Extra validation for phone numbers to reduce false positives
            if name == "PHONE":
                digits = re.sub(r"\D", "", s)
                if len(digits) < config.get("min_digits", 10):
                    continue
            matches.append((name, config["severity"], config["description"]))
    return matches


def mask_value(value, severity: str) -> str:
    """Mask sensitive values for the report."""
    if value is None:
        return "NULL"
    s = str(value)
    if not s:
        return "(empty)"
    if severity == "CRITICAL":
        return s[:1] + "*" * min(len(s) - 1, 15)
    elif severity == "HIGH":
        if "@" in s:  # email-like
            parts = s.split("@")
            return parts[0][:2] + "***@" + parts[-1]
        return s[:2] + "*" * min(len(s) - 2, 10)
    else:
        return s[:3] + "***"


# ─── Scanner Class ───────────────────────────────────────────────────────────


class SupabaseScanner:
    def __init__(self, url: str, token: str):
        self.base_url = normalize_url(url)
        self.token = token.strip()
        self.headers = {
            "apikey": token,
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        self.findings = []  # list of (severity, category, message)
        self.tables_found = []
        self.sensitive_columns_found = []
        self.key_type, self.role = classify_api_key(token)

    def add_finding(self, severity: str, category: str, message: str):
        self.findings.append((severity, category, message))

    # ── JWT Analysis ─────────────────────────────────────────────────────

    def analyze_jwt(self):
        print_section("1. API KEY ANALYSIS")

        # New-style Supabase keys (sb_publishable_... / sb_secret_...) are not JWTs.
        if self.key_type == "new":
            if self.role == "service_role":
                print_finding(
                    "CRITICAL",
                    f"Key type: {C.BOLD}{C.RED}sb_secret_{C.RST} — full access, bypasses RLS!",
                )
                print_detail(
                    "This is a secret key. It should NEVER be exposed publicly."
                )
                self.add_finding(
                    "CRITICAL", "Key", "sb_secret_ key exposed — bypasses RLS"
                )
            else:
                print_finding(
                    "HIGH",
                    f"Key type: {C.BOLD}{C.YEL}sb_publishable_{C.RST} — public key",
                )
                print_detail("Security depends on properly configured RLS policies.")
                self.add_finding(
                    "HIGH", "Key", "sb_publishable_ key exposed — check RLS policies"
                )
            print_detail("New-style key has no embedded expiry/claims to analyze.")
            return

        header = decode_jwt_header(self.token)
        payload = decode_jwt(self.token)

        if not payload:
            print_finding(
                "CRITICAL", "Failed to decode key — not a valid JWT or Supabase key"
            )
            self.add_finding("CRITICAL", "Key", "Unrecognized / malformed API key")
            return

        # Header info
        if header:
            alg = header.get("alg", "unknown")
            typ = header.get("typ", "unknown")
            print_finding(
                "INFO",
                f"Algorithm: {C.BOLD}{alg}{C.RST}  |  Type: {C.BOLD}{typ}{C.RST}",
            )
            if alg == "none":
                print_finding(
                    "CRITICAL", "JWT uses 'none' algorithm — NO signature verification!"
                )
                self.add_finding("CRITICAL", "JWT", "Algorithm set to 'none'")

        # Role analysis
        role = payload.get("role", "unknown")
        if role == "service_role":
            print_finding(
                "CRITICAL",
                f"Role: {C.BOLD}{C.RED}service_role{C.RST} — BYPASSES Row Level Security!",
            )
            print_detail(
                "This key has full database access. It should NEVER be exposed publicly."
            )
            self.add_finding(
                "CRITICAL", "JWT", "service_role key exposed — bypasses RLS"
            )
        elif role == "anon":
            print_finding(
                "HIGH",
                f"Role: {C.BOLD}{C.YEL}anon{C.RST} — Public anonymous access key",
            )
            print_detail("Security depends on properly configured RLS policies.")
            self.add_finding("HIGH", "JWT", "anon key exposed — check RLS policies")
        elif role == "authenticated":
            print_finding(
                "HIGH",
                f"Role: {C.BOLD}{C.YEL}authenticated{C.RST} — Authenticated user token",
            )
            self.add_finding("HIGH", "JWT", "Authenticated user token exposed")
        else:
            print_finding("MEDIUM", f"Role: {C.BOLD}{role}{C.RST}")

        # Expiry analysis
        exp = payload.get("exp")
        iat = payload.get("iat")

        if iat:
            issued = datetime.fromtimestamp(iat, tz=timezone.utc)
            print_finding(
                "INFO", f"Issued at: {issued.strftime('%Y-%m-%d %H:%M:%S UTC')}"
            )

        if exp:
            expiry = datetime.fromtimestamp(exp, tz=timezone.utc)
            now = datetime.now(tz=timezone.utc)
            if expiry < now:
                print_finding(
                    "OK", f"Token expired: {expiry.strftime('%Y-%m-%d %H:%M:%S UTC')}"
                )
            else:
                remaining = expiry - now
                days = remaining.days
                print_finding(
                    "HIGH" if days > 365 else "MEDIUM",
                    f"Token expires: {expiry.strftime('%Y-%m-%d %H:%M:%S UTC')} ({days} days remaining)",
                )
                if days > 3650:
                    print_detail("Token has extremely long expiry (10+ years)!")
                    self.add_finding(
                        "HIGH", "JWT", f"Token expiry is {days} days — excessively long"
                    )
        else:
            print_finding("CRITICAL", "Token has NO expiry — never expires!")
            self.add_finding("CRITICAL", "JWT", "Token has no expiration")

        # Additional claims
        sub = payload.get("sub")
        if sub:
            print_finding("INFO", f"Subject: {sub}")

        iss = payload.get("iss")
        if iss:
            print_finding("INFO", f"Issuer: {iss}")

    # ── Table Enumeration ────────────────────────────────────────────────

    def enumerate_tables(self):
        print_section("2. TABLE ENUMERATION")

        # Method 1: OpenAPI spec from PostgREST
        rest_url = f"{self.base_url}/rest/v1/"
        status, data, err = api_request(rest_url, self.headers)

        if err and status is None:
            print_finding("INFO", f"Cannot reach REST API: {err}")
            self.add_finding("INFO", "Network", f"REST API unreachable: {err}")
            return

        if status == 401 or status == 403:
            print_finding("OK", "REST API properly rejects unauthorized access")
            return

        # Try to get table definitions from OpenAPI
        tables = []
        if isinstance(data, dict):
            definitions = data.get("definitions", {})
            paths = data.get("paths", {})

            if definitions:
                tables = list(definitions.keys())
            elif paths:
                for path in paths:
                    name = path.strip("/")
                    if name and name != "":
                        tables.append(name)

        # Method 2: Try querying pg_tables via RPC
        if not tables:
            tables = self._try_pg_introspection()

        if not tables:
            print_finding("INFO", "No tables discovered via REST API or introspection")
            print_detail(
                "The project may be empty, inactive, or access is properly restricted"
            )
            return

        self.tables_found = tables
        print_finding(
            "HIGH" if len(tables) > 0 else "OK",
            f"Discovered {C.BOLD}{len(tables)}{C.RST} accessible tables",
        )
        self.add_finding("HIGH", "Tables", f"{len(tables)} tables accessible")

        for table in tables:
            print_detail(f"  → {C.BOLD}{table}{C.RST}")

    def _try_pg_introspection(self) -> list:
        """Try to enumerate tables via direct PostgREST queries to common table names
        and via RPC introspection."""
        tables = []

        # Try RPC call to get table info
        rpc_url = f"{self.base_url}/rest/v1/rpc/get_tables"
        status, data, err = api_request(rpc_url, self.headers, method="POST")
        if status == 200 and isinstance(data, list):
            for row in data:
                if isinstance(row, dict):
                    name = (
                        row.get("table_name") or row.get("tablename") or row.get("name")
                    )
                    if name:
                        tables.append(name)

        # Try common table names
        common_tables = [
            "users",
            "profiles",
            "accounts",
            "customers",
            "orders",
            "payments",
            "transactions",
            "invoices",
            "products",
            "items",
            "categories",
            "posts",
            "comments",
            "messages",
            "notifications",
            "sessions",
            "logs",
            "events",
            "analytics",
            "settings",
            "configurations",
            "permissions",
            "roles",
            "files",
            "documents",
            "uploads",
            "media",
            "subscriptions",
            "plans",
            "billing",
            "contacts",
            "leads",
            "organizations",
            "teams",
        ]

        for table in common_tables:
            if table in tables:
                continue
            url = f"{self.base_url}/rest/v1/{table}?select=*&limit=1"
            head = {**self.headers, "Prefer": "count=exact", "Range": "0-0"}
            status, data, err = api_request(url, head, timeout=5)
            if status == 200:
                tables.append(table)

        return tables

    # ── Data Sampling & Sensitive Data Detection ──────────────────────────

    def scan_sensitive_data(self):
        if not self.tables_found:
            return

        print_section("3. SENSITIVE DATA EXPOSURE")

        total_sensitive = 0
        total_value_hits = 0

        for table in self.tables_found:
            url = f"{self.base_url}/rest/v1/{table}?select=*&limit=10"
            status, data, err = api_request(url, self.headers, timeout=10)

            if status != 200 or not isinstance(data, list) or len(data) == 0:
                continue

            # Get columns from first row
            columns = list(data[0].keys())
            table_sensitives = []
            value_findings = []  # Findings from scanning actual values
            cols_already_flagged = set()

            # ── Phase 1: Column name matching ──
            for col in columns:
                match = classify_column(col)
                if match:
                    severity, pattern = match
                    sample_values = [
                        row.get(col) for row in data if row.get(col) is not None
                    ]
                    has_data = len(sample_values) > 0
                    table_sensitives.append(
                        (
                            col,
                            severity,
                            f"column name: {pattern}",
                            has_data,
                            sample_values[:3],
                        )
                    )
                    cols_already_flagged.add(col)
                    total_sensitive += 1

            # ── Phase 2: Data value scanning ──
            for col in columns:
                if is_non_sensitive(col):
                    continue
                sample_values = [
                    row.get(col) for row in data if row.get(col) is not None
                ]
                if not sample_values:
                    continue

                # Track unique value pattern matches for this column
                col_value_matches = {}  # pattern_name -> (severity, description)
                for val in sample_values[:10]:
                    for pname, severity, desc in scan_value(val):
                        if pname not in col_value_matches:
                            col_value_matches[pname] = (severity, desc)

                if col_value_matches:
                    for pname, (severity, desc) in col_value_matches.items():
                        # If column was already flagged by name, just add a note
                        if col in cols_already_flagged:
                            continue
                        value_findings.append(
                            (
                                col,
                                severity,
                                f"value contains {desc}",
                                True,
                                sample_values[:3],
                            )
                        )
                        cols_already_flagged.add(col)
                        total_value_hits += 1
                        total_sensitive += 1

            all_findings = table_sensitives + value_findings

            if all_findings:
                print(f"  {C.BOLD}{C.WHT}Table: {table}{C.RST}")
                for col, severity, reason, has_data, samples in all_findings:
                    status_str = "contains data" if has_data else "empty"
                    print_finding(
                        severity,
                        f"Column '{C.BOLD}{col}{C.RST}' ({reason}) — {status_str}",
                    )
                    if has_data and samples:
                        masked = [mask_value(v, severity) for v in samples]
                        print_detail(f"Sample: {', '.join(masked)}")
                    self.sensitive_columns_found.append((table, col, severity))
                    self.add_finding(
                        severity,
                        "Data Exposure",
                        f"Table '{table}' column '{col}' ({reason}) — {'has data' if has_data else 'empty'}",
                    )
                print()

        if total_sensitive == 0:
            print_finding("OK", "No sensitive data detected in accessible tables")
        else:
            print_finding(
                "HIGH" if total_sensitive > 5 else "MEDIUM",
                f"Found {C.BOLD}{total_sensitive}{C.RST} sensitive columns across all tables",
            )
            if total_value_hits > 0:
                print_detail(
                    f"{total_value_hits} detected by scanning actual cell values"
                )

    # ── Row Count & RLS Check ─────────────────────────────────────────────

    def check_rls_status(self):
        if not self.tables_found:
            return

        print_section("4. ROW LEVEL SECURITY (RLS) CHECK")

        if self.role == "service_role":
            print_finding("CRITICAL", "service_role bypasses ALL RLS policies")
            print_detail(
                "This scan cannot determine RLS status because service_role ignores it"
            )
            self.add_finding(
                "CRITICAL",
                "RLS",
                "service_role bypasses all RLS — cannot verify policies",
            )
            print()

        for table in self.tables_found:
            # A single request with count=exact returns the total row count in the
            # Content-Range response header (e.g. '0-0/1234'), without fetching rows.
            head = {**self.headers, "Prefer": "count=exact", "Range": "0-0"}
            url = f"{self.base_url}/rest/v1/{table}?select=*"
            status, data, err, resp_headers = api_request(
                url, head, timeout=10, return_headers=True
            )

            if status not in (200, 206):
                print_finding("INFO", f"{table}: inaccessible (HTTP {status})")
                continue

            count = parse_content_range_count(resp_headers)

            if count is None:
                print_finding("INFO", f"{table}: could not determine row count")
            elif count > 1000:
                print_finding(
                    "HIGH",
                    f"{table}: {C.BOLD}{count:,}{C.RST} rows accessible — likely missing RLS",
                )
            elif count > 0:
                print_finding(
                    "MEDIUM", f"{table}: {C.BOLD}{count:,}{C.RST} row(s) accessible"
                )
            else:
                print_finding("OK", f"{table}: 0 rows accessible")

    # ── Storage Bucket Enumeration ───────────────────────────────────────

    def scan_storage(self):
        print_section("5. STORAGE BUCKET ENUMERATION")

        url = f"{self.base_url}/storage/v1/bucket"
        status, data, err = api_request(url, self.headers)

        if err and status is None:
            print_finding("INFO", f"Storage API unreachable: {err}")
            return

        if status == 401 or status == 403:
            print_finding("OK", "Storage API properly rejects this token")
            return

        if status == 200 and isinstance(data, list):
            if len(data) == 0:
                print_finding("OK", "No storage buckets found")
                return

            print_finding(
                "HIGH" if len(data) > 0 else "OK",
                f"Found {C.BOLD}{len(data)}{C.RST} storage bucket(s)",
            )
            self.add_finding(
                "HIGH", "Storage", f"{len(data)} storage bucket(s) accessible"
            )

            for bucket in data:
                name = bucket.get("name", "?")
                public = bucket.get("public", False)

                if public:
                    print_finding(
                        "HIGH", f"Bucket '{C.BOLD}{name}{C.RST}' — {C.RED}PUBLIC{C.RST}"
                    )
                    self.add_finding("HIGH", "Storage", f"Public bucket: {name}")
                else:
                    print_finding("MEDIUM", f"Bucket '{C.BOLD}{name}{C.RST}' — private")

                # Try to list files
                files_url = f"{self.base_url}/storage/v1/object/list/{name}"
                body = json.dumps({"prefix": "", "limit": 10, "offset": 0}).encode(
                    "utf-8"
                )
                try:
                    req = urllib.request.Request(
                        files_url, data=body, headers=self.headers, method="POST"
                    )
                    with urllib.request.urlopen(req, timeout=10) as resp:
                        files_data = json.loads(resp.read().decode("utf-8"))
                        if isinstance(files_data, list) and len(files_data) > 0:
                            file_count = len(files_data)
                            print_detail(f"{file_count} file(s) accessible in bucket")
                            for f in files_data[:5]:
                                fname = f.get("name", "?")
                                fsize = (
                                    f.get("metadata", {}).get("size", "?")
                                    if isinstance(f.get("metadata"), dict)
                                    else "?"
                                )
                                print_detail(f"  → {fname} ({fsize} bytes)")
                except Exception:
                    pass
        else:
            print_finding("INFO", f"Storage API returned HTTP {status}")

    # ── Auth Endpoint Probing ────────────────────────────────────────────

    def scan_auth(self):
        print_section("6. AUTH ENDPOINT ANALYSIS")

        endpoints = [
            ("/auth/v1/settings", "Auth settings (public config)"),
            ("/auth/v1/admin/users", "Admin user list"),
            ("/auth/v1/admin/audit", "Admin audit log"),
        ]

        for path, description in endpoints:
            url = f"{self.base_url}{path}"
            status, data, err = api_request(url, self.headers, timeout=10)

            if status == 200:
                if "admin" in path:
                    print_finding(
                        "CRITICAL", f"{description} — {C.RED}ACCESSIBLE{C.RST}"
                    )
                    self.add_finding("CRITICAL", "Auth", f"{description} is accessible")

                    if isinstance(data, dict):
                        users = data.get("users", [])
                        if isinstance(users, list) and len(users) > 0:
                            print_detail(f"Found {len(users)} user(s)")
                            for user in users[:3]:
                                email = user.get("email", "?")
                                role_u = user.get("role", "?")
                                print_detail(
                                    f"  → {mask_value(email, 'HIGH')} (role: {role_u})"
                                )
                    elif isinstance(data, list):
                        print_detail(f"Returned {len(data)} records")
                elif "settings" in path:
                    print_finding("INFO", f"{description} — accessible")
                    if isinstance(data, dict):
                        providers = []
                        for key, val in data.items():
                            if key.startswith("external_") and isinstance(val, dict):
                                enabled = val.get("enabled", False)
                                if enabled:
                                    provider = key.replace("external_", "")
                                    providers.append(provider)
                        if providers:
                            print_detail(f"Enabled providers: {', '.join(providers)}")
                        mailer = data.get("mailer_autoconfirm")
                        if mailer is not None:
                            print_detail(f"Mailer auto-confirm: {mailer}")
                        phone_confirm = data.get("phone_autoconfirm")
                        if phone_confirm is not None:
                            print_detail(f"Phone auto-confirm: {phone_confirm}")
            elif status == 401 or status == 403:
                print_finding("OK", f"{description} — properly restricted")
            elif status is None:
                print_finding("INFO", f"{description} — unreachable ({err})")
            else:
                print_finding("INFO", f"{description} — HTTP {status}")

    # ── Edge Functions Enumeration ────────────────────────────────────────

    def scan_functions(self):
        print_section("7. EDGE FUNCTIONS")

        url = f"{self.base_url}/functions/v1/"
        status, data, err = api_request(url, self.headers, timeout=10)

        if status is None:
            print_finding("INFO", f"Functions endpoint unreachable: {err}")
            return

        if status == 200:
            if isinstance(data, list):
                print_finding(
                    "MEDIUM", f"Found {C.BOLD}{len(data)}{C.RST} edge function(s)"
                )
                for fn in data[:10]:
                    name = (
                        fn.get("name", fn.get("slug", "?"))
                        if isinstance(fn, dict)
                        else str(fn)
                    )
                    print_detail(f"  → {name}")
            else:
                print_finding("INFO", "Functions endpoint returned non-list response")
        elif status == 401 or status == 403:
            print_finding("OK", "Functions endpoint properly restricted")
        else:
            print_finding("INFO", f"Functions endpoint returned HTTP {status}")

    # ── Realtime Check ────────────────────────────────────────────────────

    def scan_realtime(self):
        print_section("8. REALTIME CONFIGURATION")

        # Check if realtime endpoint is accessible
        url = f"{self.base_url}/realtime/v1/api/channels"
        status, data, err = api_request(url, self.headers, timeout=10)

        if status == 200:
            print_finding("MEDIUM", "Realtime API channels endpoint is accessible")
            if isinstance(data, list):
                print_detail(f"Found {len(data)} active channel(s)")
            self.add_finding(
                "MEDIUM", "Realtime", "Realtime channels endpoint accessible"
            )
        elif status == 401 or status == 403:
            print_finding("OK", "Realtime API properly restricted")
        elif status is None:
            print_finding("INFO", f"Realtime API unreachable: {err}")
        else:
            print_finding("INFO", f"Realtime API returned HTTP {status}")

    # ── Summary Report ───────────────────────────────────────────────────

    def print_summary(self):
        print_section("SUMMARY REPORT")

        # Count by severity
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        for severity, _, _ in self.findings:
            counts[severity] = counts.get(severity, 0) + 1

        critical = counts["CRITICAL"]
        high = counts["HIGH"]
        medium = counts["MEDIUM"]

        # Overall risk
        if critical > 0:
            risk_color = C.BG_RED
            risk_msg = "CRITICAL RISK — Immediate action required!"
        elif high > 0:
            risk_color = C.RED
            risk_msg = "HIGH RISK — Significant security issues found"
        elif medium > 0:
            risk_color = C.YEL
            risk_msg = "MEDIUM RISK — Review recommended"
        else:
            risk_color = C.GRN
            risk_msg = "LOW RISK — No major issues detected"

        print(f"  {risk_color}{C.BOLD}  {risk_msg}  {C.RST}\n")

        # Counts
        print(
            f"  {C.RED}CRITICAL:{C.RST} {critical}   {C.MAG}HIGH:{C.RST} {high}   {C.YEL}MEDIUM:{C.RST} {medium}   {C.BLU}INFO:{C.RST} {counts['INFO']}\n"
        )

        # Key stats
        print(f"  {C.BOLD}Tables exposed:{C.RST}            {len(self.tables_found)}")
        print(
            f"  {C.BOLD}Sensitive columns found:{C.RST}   {len(self.sensitive_columns_found)}"
        )
        print(f"  {C.BOLD}Total findings:{C.RST}            {len(self.findings)}")
        print()

        # All findings grouped
        if self.findings:
            print(f"  {C.BOLD}All Findings:{C.RST}")
            for severity, category, message in self.findings:
                color = severity_color(severity)
                print(
                    f"    {color}[{severity:8}]{C.RST} {C.DIM}({category}){C.RST} {message}"
                )

        # Recommendations
        print(f"\n  {C.BOLD}Recommendations:{C.RST}")

        if self.role == "service_role":
            print(
                f"  {C.RED}1.{C.RST} Rotate the full-access key IMMEDIATELY if exposed publicly"
            )
            print(f"  {C.RED}2.{C.RST} Never use service_role/secret keys in client-side code")
            print(
                f"  {C.RED}3.{C.RST} Store service_role keys in environment variables server-side only"
            )

        if self.tables_found:
            print(f"  {C.YEL}4.{C.RST} Enable Row Level Security (RLS) on all tables")
            print(f"  {C.YEL}5.{C.RST} Create appropriate RLS policies for each table")

        if self.sensitive_columns_found:
            print(
                f"  {C.YEL}6.{C.RST} Review and restrict access to columns containing PII"
            )
            print(f"  {C.YEL}7.{C.RST} Consider encrypting sensitive data at rest")

        print(f"  {C.BLU}8.{C.RST} Regularly audit your Supabase security settings")
        print(
            f"  {C.BLU}9.{C.RST} Use the principle of least privilege for all API keys"
        )
        print()

    # ── Run All Scans ────────────────────────────────────────────────────

    def run(self):
        banner()

        print(f"  {C.BOLD}Target:{C.RST}  {self.base_url}")
        print(f"  {C.BOLD}Token:{C.RST}   {self.token[:20]}...{self.token[-10:]}")
        print(
            f"  {C.BOLD}Time:{C.RST}    {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"
        )

        start = time.time()

        self.analyze_jwt()
        self.enumerate_tables()
        self.scan_sensitive_data()
        self.check_rls_status()
        self.scan_storage()
        self.scan_auth()
        self.scan_functions()
        self.scan_realtime()

        elapsed = time.time() - start
        self.print_summary()

        print(f"  {C.DIM}Scan completed in {elapsed:.1f}s{C.RST}\n")


# ─── Main ────────────────────────────────────────────────────────────────────


def main():
    parser = argparse.ArgumentParser(
        description="Supabase Security Scanner — Scan exposed JWTs and detect data exposure",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 scan.py https://xxxxx.supabase.co eyJhbGciOiJI...
  python3 scan.py xxxxx.supabase.co eyJhbGciOiJI...
        """,
    )
    parser.add_argument(
        "url", help="Supabase project URL (e.g., https://xxxxx.supabase.co)"
    )
    parser.add_argument("token", help="Supabase API key / JWT token")

    args = parser.parse_args()

    scanner = SupabaseScanner(args.url, args.token)
    scanner.run()


if __name__ == "__main__":
    main()
