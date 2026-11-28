"""Fixed numerical inputs for Apache access, Linux auth and Linux syslog events."""
import hashlib
import json
import math
import re
from urllib.parse import unquote_plus

FAMILIES = ("apache_access", "linux_auth", "linux_syslog")
HTTP_FEATURES = [
    "status_code", "log_response_bytes", "response_size_missing", "path_length", "path_depth",
    "query_length", "query_parameter_count", "path_digit_ratio", "percent_escape_count", "dotdot_count",
    "has_file_extension", "is_php", "method_get", "method_post", "method_head", "method_other",
    "request_missing", "http_token_count",
]
COMMON_FEATURES = ["is_" + family for family in FAMILIES] + [
    "outcome_" + value for value in ("success", "failure", "informational", "unknown")
] + ["has_source_ip", "has_username", "username_is_root"]
SERVICES = ("sshd", "sudo", "su", "systemd", "cron", "kernel", "other")
EVENTS = ("login_attempt", "invalid_user", "authentication_failure", "session_start", "session_end", "privilege_command")
LINUX_FEATURES = ["service_" + service for service in SERVICES] + ["event_" + event for event in EVENTS] + [
    "log_message_length", "message_word_count", "message_digit_ratio", "message_special_ratio",
    "failure_keyword", "denied_keyword", "error_keyword", "warning_keyword", "session_open_keyword",
    "session_close_keyword", "privilege_keyword", "invalid_user", "auth_password", "auth_publickey",
    "command_present", "log_command_length", "command_shell_syntax", "command_root_path",
    "command_download_tool", "command_permission_tool", "target_user_is_root",
]
# Content of the request itself. Added in v2 because the v1 web model leaned on status code / response
# size, which in this corpus act as a proxy for the label (attack probes mostly hit missing pages).
PAYLOAD_FEATURES = [
    "payload_quote_count", "payload_angle_bracket_count", "payload_sql_keyword_count", "payload_sql_tautology",
    "payload_sql_comment", "payload_traversal_count", "payload_sensitive_file", "payload_script_tag",
    "payload_js_event_or_call", "payload_shell_metachar_count", "payload_shell_command", "payload_template_injection",
    "payload_java_reflection", "payload_embedded_url", "payload_php_wrapper", "payload_encoding_layers",
    "payload_percent_ratio", "payload_special_ratio", "payload_max_token_length", "payload_entropy",
]
# Response-side fields that a request-content model can be trained without (see train.py ablation).
RESPONSE_FEATURES = ["status_code", "log_response_bytes", "response_size_missing"]
AUTH_CONTEXT_FEATURES = [
    "prior_5m_ip_events", "prior_5m_ip_failures", "prior_5m_username_events",
    "prior_5m_username_failures", "prior_30m_ip_events", "prior_30m_username_events",
    "success_after_prior_ip_failure",
]
HTTP_HASH_BINS = 64
LINUX_HASH_BINS = 128
HTTP_HASH_FEATURES = ["http_token_hash_" + str(i).zfill(3) for i in range(HTTP_HASH_BINS)]
LINUX_HASH_FEATURES = ["message_hash_" + str(i).zfill(3) for i in range(LINUX_HASH_BINS)]
FEATURE_NAMES = (HTTP_FEATURES + PAYLOAD_FEATURES + COMMON_FEATURES + LINUX_FEATURES + AUTH_CONTEXT_FEATURES
                 + HTTP_HASH_FEATURES + LINUX_HASH_FEATURES)
SCHEMA_VERSION = "hybrid-v2"

SQL_KEYWORDS = re.compile(r"\b(union|select|insert|update|delete|drop|sleep|benchmark|waitfor|information_schema|concat|extractvalue|updatexml|load_file|outfile)\b")
SQL_TAUTOLOGY = re.compile(r"(['\"]?\s*\b(or|and)\b\s*['\"]?\w*['\"]?\s*(=|like)\s*['\"]?\w*)|(\b\d+\s*=\s*\d+\b)")
SENSITIVE_FILES = re.compile(r"(etc/(passwd|shadow|hosts|group)|win\.ini|boot\.ini|proc/self|\.htaccess|\.env\b|wp-config|web\.config|id_rsa)")
SHELL_COMMANDS = re.compile(r"\b(cat|wget|curl|bash|sh|nc|netcat|whoami|uname|id|chmod|python|perl|powershell|cmd\.exe|ping|nslookup|echo)\b")
TEMPLATE_INJECTION = re.compile(r"(\$\{|%\{|#\{|\{\{|<%|#_memberaccess|ognl|\$\()")
JAVA_REFLECTION = re.compile(r"(java\.lang|runtime\b|getruntime|processbuilder|classloader|\.exec\(|forname)")
EMBEDDED_URL = re.compile(r"(https?|ftp|file|gopher|dict|ldap|jndi):", re.I)
PHP_WRAPPER = re.compile(r"(php://|data://|expect://|zip://|phar://|<\?php)")


def decode_layers(text, limit=4):
    """URL-decode repeatedly; return the final text and how many layers of encoding were removed."""
    layers = 0
    for _ in range(limit):
        decoded = unquote_plus(text)
        if decoded == text:
            break
        text, layers = decoded, layers + 1
    return text, layers


def shannon_entropy(text):
    if not text:
        return 0.0
    counts = {}
    for char in text:
        counts[char] = counts.get(char, 0) + 1
    return -sum(c / len(text) * math.log2(c / len(text)) for c in counts.values())


def payload_features(raw_request):
    text, layers = decode_layers(raw_request)
    lower = text.lower()
    tokens = re.findall(r"[^/?&=;,\s]+", lower)
    return {
        "payload_quote_count": lower.count("'") + lower.count('"'),
        "payload_angle_bracket_count": lower.count("<") + lower.count(">"),
        "payload_sql_keyword_count": len(SQL_KEYWORDS.findall(lower)),
        "payload_sql_tautology": int(bool(SQL_TAUTOLOGY.search(lower))),
        "payload_sql_comment": int(bool(re.search(r"(--|#\s*$|/\*)", lower))),
        "payload_traversal_count": len(re.findall(r"\.\.[/\\]", lower)),
        "payload_sensitive_file": int(bool(SENSITIVE_FILES.search(lower))),
        "payload_script_tag": int(bool(re.search(r"<\s*/?\s*(script|svg|img|iframe|body)", lower))),
        "payload_js_event_or_call": int(bool(re.search(r"(on\w+\s*=|javascript:|alert\s*\(|document\.(cookie|domain)|prompt\s*\()", lower))),
        "payload_shell_metachar_count": len(re.findall(r"[;|`]|\$\(|&&", lower)),
        "payload_shell_command": len(SHELL_COMMANDS.findall(lower)),
        "payload_template_injection": int(bool(TEMPLATE_INJECTION.search(lower))),
        "payload_java_reflection": int(bool(JAVA_REFLECTION.search(lower))),
        "payload_embedded_url": len(EMBEDDED_URL.findall(lower)),
        "payload_php_wrapper": int(bool(PHP_WRAPPER.search(lower))),
        "payload_encoding_layers": layers,
        "payload_percent_ratio": raw_request.count("%") / max(1, len(raw_request)),
        "payload_special_ratio": sum(not c.isalnum() and c not in "/._-" for c in text) / max(1, len(text)),
        "payload_max_token_length": math.log1p(max((len(t) for t in tokens), default=0)),
        "payload_entropy": shannon_entropy(text),
    }


def add_hashed_tokens(values, prefix, bins, tokens):
    for token in tokens:
        index = int.from_bytes(hashlib.blake2b(token.encode(), digest_size=4).digest(), "little") % bins
        values[prefix + str(index).zfill(3)] += 1
    for index in range(bins):
        key = prefix + str(index).zfill(3)
        values[key] = math.log1p(values[key])


def extract_features(event):
    if event["log_type"] not in FAMILIES:
        raise ValueError("Unsupported model log family")
    values = dict.fromkeys(FEATURE_NAMES, 0)
    values["is_" + event["log_type"]] = 1
    # For web events the outcome is derived from the status code, so it is a response feature, not a
    # request feature; keeping it would leak status into models trained without RESPONSE_FEATURES.
    if event["log_type"] != "apache_access":
        values["outcome_" + event["outcome"]] = 1
    values["has_source_ip"] = int(bool(event.get("source_ip")))
    values["has_username"] = int(bool(event.get("username")))
    values["username_is_root"] = int(event.get("username") == "root")
    details = event["details"]
    if event["log_type"] == "apache_access":
        path = details.get("path") or ""
        query = details.get("query") or ""
        method = details.get("method")
        size = details.get("response_bytes")
        last = path.rsplit("/", 1)[-1]
        values.update(zip(HTTP_FEATURES, [
            details["status_code"], math.log1p(size or 0), int(size is None), len(path),
            len([part for part in path.split("/") if part]), len(query), len(query.split("&")) if query else 0,
            sum(char.isdigit() for char in path) / max(1, len(path)), path.count("%") + query.count("%"),
            path.count(".."), int("." in last), int(last.lower().endswith(".php")), int(method == "GET"),
            int(method == "POST"), int(method == "HEAD"), int(method is not None and method not in ("GET", "POST", "HEAD")),
            int(method is None), len(re.findall(r"[a-z_][a-z0-9_]{1,}", unquote_plus(path + " " + query).lower())),
        ]))
        values.update(payload_features(path + ("?" + query if query else "")))
        request_text = unquote_plus((path + " " + query).lower())
        tokens = re.findall(r"[a-z_][a-z0-9_]{1,}", request_text)
        if method:
            tokens.append("method_" + method.lower())
        add_hashed_tokens(values, "http_token_hash_", HTTP_HASH_BINS, tokens)
        return values

    service = (event.get("service") or "").lower()
    service = next((name for name in SERVICES[:-1] if service == name or (name == "systemd" and service.startswith("systemd"))), "other")
    values["service_" + service] = 1
    if event["event_type"] in EVENTS:
        values["event_" + event["event_type"]] = 1
    message = details.get("message") or ""
    safe_text = message
    for field in ("source_ip", "username"):
        literal = event.get(field)
        if literal:
            safe_text = re.sub(r"(?<!\w)" + re.escape(literal) + r"(?!\w)", "<" + field + ">", safe_text)
    safe_text = re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", "<ip>", safe_text)
    safe_text = re.sub(r"\bport\s+\d+", "port <port>", safe_text, flags=re.I)
    safe_text = re.sub(r"\b(uid|gid|pid)=\d+", r"\1=<id>", safe_text)
    lower = message.lower()
    values.update(
        log_message_length=math.log1p(len(safe_text)), message_word_count=len(safe_text.split()),
        message_digit_ratio=sum(char.isdigit() for char in safe_text) / max(1, len(safe_text)),
        message_special_ratio=sum(not char.isalnum() and not char.isspace() for char in safe_text) / max(1, len(safe_text)),
        failure_keyword=int(bool(re.search(r"\b(failed|failure|failures)\b", lower))),
        denied_keyword=int(bool(re.search(r"\b(denied|refused|unauthorized)\b", lower))),
        error_keyword=int(bool(re.search(r"\b(error|fatal|panic|segfault)\b", lower))),
        warning_keyword=int(bool(re.search(r"\b(warning|warn)\b", lower))),
        session_open_keyword=int("session opened" in lower), session_close_keyword=int("session closed" in lower),
        privilege_keyword=int(bool(re.search(r"\b(sudo|su|root|privilege)\b", lower))),
        invalid_user=int(bool(details.get("invalid_user"))), auth_password=int(details.get("authentication_method") == "password"),
        auth_publickey=int(details.get("authentication_method") == "publickey"),
    )
    command = details.get("command") or ""
    command_lower = command.lower()
    values.update(
        command_present=int(bool(command)), log_command_length=math.log1p(len(command)),
        command_shell_syntax=int(bool(re.search(r"[|;&\x60]|\$\(", command))),
        command_root_path=int(bool(re.search(r"/(root|etc|usr|var|bin|sbin)(/|\b)", command_lower))),
        command_download_tool=int(bool(re.search(r"\b(curl|wget)\b", command_lower))),
        command_permission_tool=int(bool(re.search(r"\b(chmod|chown|usermod|useradd)\b", command_lower))),
        target_user_is_root=int(details.get("target_user") == "root"),
    )
    context = details.get("auth_context") or {}
    for name in AUTH_CONTEXT_FEATURES:
        value = context.get(name, 0)
        values[name] = int(value) if name == "success_after_prior_ip_failure" else math.log1p(value)
    template = safe_text.lower()
    template = re.sub(r"\b\d{4}-\d\d-\d\d[t ]\S+", " timestamp ", template)
    template = re.sub(r"\b[0-9a-f]{8,}\b", " id ", template)
    template = re.sub(r"\b\d+(?:\.\d+)*\b", " num ", template)
    host = event.get("host") or ""
    if host:
        template = template.replace(host.lower(), " host ")
    tokens = re.findall(r"[a-z_][a-z_]{2,}", template)
    tokens.append("service_" + (event.get("service") or "").lower())
    add_hashed_tokens(values, "message_hash_", LINUX_HASH_BINS, tokens)
    return values


def feature_group(features):
    payload = json.dumps([features[name] for name in FEATURE_NAMES], separators=(",", ":"))
    return hashlib.sha256(payload.encode()).hexdigest()
