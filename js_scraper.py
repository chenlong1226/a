import re
import os
import json
import urllib.parse
import sys
import hashlib
import ssl
import warnings

if sys.platform == "win32":
    import io
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

try:
    import requests
    from requests.packages.urllib3.exceptions import InsecureRequestWarning
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False
    from urllib.request import urlopen, Request
    from urllib.error import URLError

try:
    from bs4 import BeautifulSoup
    HAS_BS4 = True
except ImportError:
    HAS_BS4 = False


HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
    "Accept": "text/html,application/javascript,*/*",
    "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
}

HTTP_METHODS = ["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"]


def _create_ssl_context():
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def fetch_url(url):
    if HAS_REQUESTS:
        warnings.filterwarnings("ignore", category=InsecureRequestWarning)
        resp = requests.get(url, headers=HEADERS, timeout=15, verify=False)
        resp.raise_for_status()
        return resp.text, resp.url
    else:
        req = Request(url, headers=HEADERS)
        ctx = _create_ssl_context()
        with urlopen(req, timeout=15, context=ctx) as resp:
            return resp.read().decode("utf-8", errors="ignore"), resp.url


def fetch_js_content(url):
    if HAS_REQUESTS:
        warnings.filterwarnings("ignore", category=InsecureRequestWarning)
        resp = requests.get(url, headers=HEADERS, timeout=15, verify=False)
        resp.raise_for_status()
        return resp.text
    else:
        req = Request(url, headers=HEADERS)
        ctx = _create_ssl_context()
        with urlopen(req, timeout=15, context=ctx) as resp:
            return resp.read().decode("utf-8", errors="ignore")


def resolve_url(href, base_url):
    return urllib.parse.urljoin(base_url, href)


def sanitize_folder_name(url):
    parsed = urllib.parse.urlparse(url)
    host = parsed.netloc.replace(":", "_").replace(".", "_")
    return host


def extract_js_links(html, base_url):
    links = set()
    if HAS_BS4:
        soup = BeautifulSoup(html, "html.parser")
        for script in soup.find_all("script"):
            src = script.get("src")
            if src:
                links.add(resolve_url(src, base_url))
    else:
        for match in re.finditer(r'<script[^>]+src=["\'](.*?)["\']', html, re.IGNORECASE):
            src = match.group(1)
            links.add(resolve_url(src, base_url))
    return links


def extract_inline_scripts(html):
    pattern = r'<script[^>]*>(.*?)</script>'
    inline_scripts = []
    for match in re.finditer(pattern, html, re.DOTALL | re.IGNORECASE):
        tag = match.group(0)
        if re.search(r'\bsrc\s*=', tag, re.IGNORECASE):
            continue
        code = match.group(1).strip()
        if code:
            inline_scripts.append(code)
    return inline_scripts


def guess_sourcemap_links(js_content, base_url):
    sourcemap_urls = []
    m = re.search(r'sourceMappingURL=(\S+)', js_content)
    if m:
        sourcemap_urls.append(resolve_url(m.group(1), base_url))
    for match in re.finditer(r'sourceMappingURL[:=]\s*["\']?(\S+?)["\']?\s*(?://|\*/|$)', js_content):
        sourcemap_urls.append(resolve_url(match.group(1), base_url))
    return sourcemap_urls


# ==================== 核心：深度 API 提取 ====================

def extract_api_calls(js_content):
    """提取所有 HTTP 请求调用，结构化返回方法+URL+参数"""
    results = []
    seen = set()

    def _add(item):
        key = f"{item['method']}|{item['url']}"
        if key not in seen:
            seen.add(key)
            results.append(item)

    # --- 1. axios / axiosInstance 风格 ---
    # axios({method: 'post', url: '/api/xxx', data: {...}})
    axios_config_pattern = r'axios\s*\(\s*\{([^}]+(?:\{[^}]*\}[^}]*)*)\}\s*\)'
    for match in re.finditer(axios_config_pattern, js_content):
        config = match.group(1)
        method = _extract_field(config, "method")
        url_val = _extract_field(config, "url")
        if url_val:
            _add({
                "method": method or "UNKNOWN",
                "url": _strip_template(url_val),
                "source": "axios(config)",
                "context": match.group(0)[:200]
            })

    # axios.get/post/put/delete/patch('/api/xxx', {...})
    for method in HTTP_METHODS:
        m_lower = method.lower()
        for match in re.finditer(
            'axios\\s*\\.\\s*' + m_lower + '\\s*\\(\\s*([^,)]+)\\s*,?[^{]*\\{[^}]*\\}[^)]*\\)',
            js_content
        ):
            raw = match.group(1).strip()
            url_val, params = _split_first_arg(raw)
            _add({
                "method": method,
                "url": _strip_template(url_val),
                "params": "",
                "source": f"axios.{method.lower()}()",
                "context": match.group(0)[:200]
            })
        for match in re.finditer(
            'axios\\s*\\.\\s*' + m_lower + '\\s*\\(\\s*([^,)]+)\\s*\\)',
            js_content
        ):
            raw = match.group(1).strip()
            url_val = _strip_template(raw)
            _add({
                "method": method,
                "url": url_val,
                "params": "",
                "source": f"axios.{method.lower()}()",
                "context": match.group(0)[:200]
            })

    # axiosInstance.get/post etc.
    for method in HTTP_METHODS:
        m_lower = method.lower()
        for match in re.finditer(
            '(?:axiosInstance|instance|http|client|request|service|api)\\s*\\.\\s*' + m_lower + '\\s*\\(\\s*([^,)]+)\\s*,?[^{]*\\{[^}]*\\}[^)]*\\)',
            js_content
        ):
            raw = match.group(1).strip()
            url_val, params = _split_first_arg(raw)
            _add({
                "method": method,
                "url": _strip_template(url_val),
                "params": "",
                "source": f"instance.{method.lower()}()",
                "context": match.group(0)[:200]
            })
        for match in re.finditer(
            '(?:axiosInstance|instance|http|client|request|service|api)\\s*\\.\\s*' + m_lower + '\\s*\\(\\s*([^,)]+)\\s*\\)',
            js_content
        ):
            raw = match.group(1).strip()
            url_val, params = _split_first_arg(raw)
            _add({
                "method": method,
                "url": _strip_template(url_val),
                "params": params[:120] if params else "",
                "source": f"instance.{method.lower()}()",
                "context": match.group(0)[:200]
            })

    # --- 2. fetch 风格 ---
    # fetch('/api/xxx', {method: 'POST', body: ...})
    for match in re.finditer(
        r'fetch\s*\(\s*([^,)]+)\s*,\s*\{([^}]*)\}\s*\)',
        js_content
    ):
        url_raw = match.group(1).strip()
        options = match.group(2)
        method = _extract_field(options, "method")
        _add({
            "method": method or "GET",
            "url": _strip_template(url_raw),
            "source": "fetch()",
            "context": match.group(0)[:200]
        })

    # fetch with string URL only (default GET)
    for match in re.finditer(r'fetch\s*\(\s*(["\'])((?:(?!\1)[^\\]|\\.)*)\1\s*\)', js_content):
        url_val = match.group(2)
        if url_val and ("api" in url_val.lower() or url_val.startswith("/") or url_val.startswith("http")):
            _add({
                "method": "GET",
                "url": _strip_template(url_val),
                "source": "fetch()",
                "context": match.group(0)[:200]
            })

    # --- 3. jQuery ajax ---
    for match in re.finditer(
        r'\$\.(?:ajax|get|post|getJSON|put|delete)\s*\(\s*([^,)]+)(?:,|\))',
        js_content
    ):
        url_raw = match.group(1).strip()
        func_name = re.search(r'\$\.(\w+)', match.group(0))
        fname = func_name.group(1) if func_name else "ajax"
        method_map = {"get": "GET", "post": "POST", "put": "PUT", "delete": "DELETE", "getJSON": "GET"}
        method = method_map.get(fname, "UNKNOWN")
        _add({
            "method": method,
            "url": _strip_template(url_raw),
            "source": f"$.{fname}()",
            "context": match.group(0)[:200]
        })

    # $.ajax config object
    for match in re.finditer(r'\$\.ajax\s*\(\s*\{([^}]+(?:\{[^}]*\}[^}]*)*)\}\s*\)', js_content):
        config = match.group(1)
        url_val = _extract_field(config, "url")
        method = _extract_field(config, "type") or _extract_field(config, "method")
        if url_val:
            _add({
                "method": method or "UNKNOWN",
                "url": _strip_template(url_val),
                "source": "$.ajax()",
                "context": match.group(0)[:200]
            })

    # --- 4. XMLHttpRequest ---
    for match in re.finditer(r'(?:\.open|\.send)\s*\(\s*["\'](GET|POST|PUT|DELETE|PATCH)["\']\s*,\s*(["\'])((?:(?!\2)[^\\]|\\.)*)\2', js_content):
        method = match.group(1)
        url_val = match.group(3)
        _add({
            "method": method,
            "url": _strip_template(url_val),
            "source": "XHR.open()",
            "context": match.group(0)[:200]
        })

    # --- 5. uni-app / wechat ---
    for match in re.finditer(r'uni\.request\s*\(\s*\{([^}]+(?:\{[^}]*\}[^}]*)*)\}\s*\)', js_content):
        config = match.group(1)
        url_val = _extract_field(config, "url")
        method = _extract_field(config, "method")
        if url_val:
            _add({
                "method": method or "UNKNOWN",
                "url": _strip_template(url_val),
                "source": "uni.request()",
                "context": match.group(0)[:200]
            })

    for match in re.finditer(r'wx\.request\s*\(\s*\{([^}]+(?:\{[^}]*\}[^}]*)*)\}\s*\)', js_content):
        config = match.group(1)
        url_val = _extract_field(config, "url")
        method = _extract_field(config, "method")
        if url_val:
            _add({
                "method": method or "UNKNOWN",
                "url": _strip_template(url_val),
                "source": "wx.request()",
                "context": match.group(0)[:200]
            })

    # --- 6. 通用函数名模式：包含 request/http/api 的函数调用带 URL 参数 ---
    func_pattern = r'(?:request|http|api|call|invoke|send)\s*\(\s*\{[^}]*url\s*[:=]\s*(["\'])([^"\']+)\1[^}]*\}\s*\)'
    for match in re.finditer(func_pattern, js_content, re.IGNORECASE):
        url_val = match.group(2)
        method = _extract_field(match.group(0), "method")
        _add({
            "method": method or "UNKNOWN",
            "url": _strip_template(url_val),
            "source": "generic request()",
            "context": match.group(0)[:200]
        })

    return results


def extract_api_function_definitions(js_content):
    """提取封装了 API 调用的函数定义"""
    funcs = []
    # 函数名 + URL 字符串出现在函数体内
    pattern = r'(?:function\s+(\w+)|(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s*)?\([^)]*\)\s*=>)\s*\{[^}]*?(["\'][/\w][^"\']*api[^"\']*["\'])[^}]*\}'
    for match in re.finditer(pattern, js_content):
        name = match.group(1) or match.group(2)
        url_val = match.group(3)
        if name:
            funcs.append({"name": name, "url": _strip_template(url_val)})

    # export function xxx / export const xxx = () => ...
    pattern2 = r'export\s+(?:default\s+)?(?:function\s+(\w+)|(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s*)?\([^)]*\)\s*=>)\s*\{[^}]*?(["\'][/\w][^"\']*[^"\']*["\'])[^}]*\}'
    for match in re.finditer(pattern2, js_content):
        name = match.group(1) or match.group(2)
        url_val = match.group(3)
        if name:
            funcs.append({"name": name, "url": _strip_template(url_val)})

    return funcs


def extract_route_definitions(js_content):
    """提取前端路由定义"""
    routes = []
    # Vue Router: { path: '/xxx', component: ..., name: 'xxx' }
    route_pattern = r'path\s*:\s*(["\'])([^"\']+)\1'
    for match in re.finditer(route_pattern, js_content):
        path_val = match.group(2)
        if not path_val.startswith(("http", "//")) and "/" in path_val:
            routes.append(path_val)

    # React Router: <Route path="/xxx" ... />
    react_route = r'<Route\s+[^>]*path\s*=\s*["\']([^"\']+)["\']'
    for match in re.finditer(react_route, js_content):
        routes.append(match.group(1))

    return list(dict.fromkeys(routes))


def extract_api_base_urls(js_content):
    """提取 API baseURL / VITE_API_BASE / REACT_APP_API 等"""
    bases = []
    patterns = [
        r'(?:baseURL|base_url|BASE_URL|API_BASE_URL|VITE_API_BASE|REACT_APP_API)\s*[:=]\s*(["\'])([^"\']+)\1',
        r'(?:baseURL|base_url|BASE_URL|API_BASE_URL|VITE_API_BASE|REACT_APP_API)\s*=\s*`([^`]+)`',
        r'process\.env\.(\w+)\s*\|?\|\s*(["\'])([^"\']+)\2',
    ]
    for pattern in patterns:
        for match in re.finditer(pattern, js_content):
            groups = match.groups()
            val = groups[-1] if groups[-1] else groups[-2]
            if val and len(val) > 1:
                bases.append(val)
    return list(dict.fromkeys(bases))


def extract_api_paths(js_content):
    """提取所有可能是 API 路径的字符串（含 /api/、/v1/ 等）"""
    paths = []
    patterns = [
        r'["\']((?:/[\w\-_%]+)+/(?:api|v\d+|graphql|rest|services|web|app)/[^"\'\s]*)["\']',
        r'["\'](/[\w\-_/]*/(?:api|v\d+|graphql|rest|services|web|app)/[\w\-_/]*)["\']',
        r'["\'](/[\w\-_]+/[\w\-_]+/[\w\-_]+(?:/[\w\-_]+)+)["\']',
    ]
    for pattern in patterns:
        for match in re.finditer(pattern, js_content):
            p = match.group(1)
            if p and "/" in p and not p.startswith("//"):
                paths.append(p)
    return list(dict.fromkeys(paths))


def extract_request_bodies(js_content):
    """提取请求体参数定义"""
    bodies = []
    # 请求 body 字段赋值: name, email, password, username, phone, ...
    body_fields = ["username", "password", "email", "phone", "mobile", "token", "id", "name",
                   "title", "content", "page", "size", "pageSize", "pageNum",
                   "startTime", "endTime", "keyword", "status", "type", "code", "data"]
    for field in body_fields:
        pattern = ('(?:(?:data|body|params|formData)\\s*[:=]\\s*\\{[^}]*\\b' + field +
                   '\\b[^}]*\\}|(?:data|body|params|formData)\\s*\\.\\s*' + field + '\\s*[:=])')
        for match in re.finditer(pattern, js_content, re.IGNORECASE):
            bodies.append(match.group(0)[:200])

    return list(dict.fromkeys(bodies))[:30]


def _extract_field(obj_str, field_name):
    """从类似 JS 配置对象字符串中提取 key 的值"""
    pattern = field_name + '\\s*[:=]\\s*(["\'])([^"\']*)\\1'
    m = re.search(pattern, obj_str, re.IGNORECASE)
    return m.group(2) if m else None


def _strip_template(s):
    """清理 URL，去掉模板字符串前缀"""
    if not s:
        return ""
    s = s.strip().strip("'\"").strip("`")
    return s


def _split_first_arg(s):
    """把 '"/api/xxx", {params}' 拆成 URL 和剩余参数"""
    s = s.strip()
    if s.startswith(("'", '"', '`')):
        quote = s[0]
        idx = s.find(quote, 1)
        if idx > 0:
            url = s[:idx + 1]
            rest = s[idx + 1:].strip().strip(",").strip()
            return url, rest
    elif s.startswith(("https://", "http://", "/")):
        idx = s.find(",")
        if idx > 0:
            return s[:idx].strip(), s[idx + 1:].strip()
    return s, ""


# ==================== 综合分析 ====================

def analyze_js(filename, js_content, source_url=""):
    info = {
        "file": filename,
        "source_url": source_url,
        "size": len(js_content),
        "api_base_urls": [],
        "api_calls": [],
        "api_paths": [],
        "api_function_defs": [],
        "route_defs": [],
        "request_bodies": [],
        "secrets": [],
        "domains": [],
        "storage_keys": [],
        "suspicious_patterns": [],
        "comments": [],
        "interesting_strings": [],
    }

    # ---------- 接口信息（核心）----------
    info["api_base_urls"] = extract_api_base_urls(js_content)
    info["api_calls"] = extract_api_calls(js_content)
    info["api_paths"] = extract_api_paths(js_content)
    info["api_function_defs"] = extract_api_function_definitions(js_content)
    info["route_defs"] = extract_route_definitions(js_content)
    info["request_bodies"] = extract_request_bodies(js_content)

    # ---------- 密钥 / Token ----------
    secret_patterns = [
        (r'(?:api[_-]?key|apikey|api_key|token|access[_-]?token|auth[_-]?token)\s*[:=]\s*["\']([^"\']{8,})["\']', "API Key"),
        (r'(?:secret|password|passwd)\s*[:=]\s*["\']([^"\']{4,})["\']', "Secret/Password"),
        (r'sk-[a-zA-Z0-9]{20,}', "OpenAI-style Key"),
        (r'(?:accessToken|access_token|bearer)\s*[:=]\s*["\']([^"\']{8,})["\']', "Access Token"),
        (r'[a-zA-Z0-9_]{20,}\.[a-zA-Z0-9_]{20,}\.[a-zA-Z0-9_-]{20,}', "JWT Token"),
    ]
    for pattern, label in secret_patterns:
        for match in re.finditer(pattern, js_content, re.IGNORECASE if "sk-" not in pattern else 0):
            if match.lastindex and match.lastindex >= 1:
                val = match.group(1)
            else:
                val = match.group(0)
            if val not in info["secrets"]:
                info["secrets"].append(f"[{label}] {val}")

    # ---------- 域名 ----------
    for match in re.finditer(r'(?:https?://)?([a-zA-Z0-9][-a-zA-Z0-9]*\.[a-zA-Z0-9][-a-zA-Z0-9]*(?:\.[a-zA-Z]{2,})+)', js_content):
        domain = match.group(1)
        if domain not in info["domains"] and not domain.startswith("0.") and "." in domain:
            info["domains"].append(domain)

    # ---------- 存储 Key ----------
    storage_patterns = [
        r'(?:localStorage|sessionStorage)\.(?:getItem|setItem|removeItem)\s*\(\s*["\']([^"\']+)["\']',
        r'(?:getCookie|setCookie)\s*\(\s*["\']([^"\']+)["\']',
    ]
    for pattern in storage_patterns:
        for match in re.finditer(pattern, js_content):
            info["storage_keys"].append(match.group(1))

    # ---------- 可疑模式 ----------
    suspicious = [
        (r'eval\s*\(', "eval()"),
        (r'document\.write\s*\(', "document.write()"),
        (r'innerHTML\s*=', "innerHTML (XSS risk)"),
        (r'(?:atob|btoa)\s*\(\s*["\']', "base64 decode/encode"),
        (r'console\.log\s*\(', "console.log()"),
        (r'debugger', "debugger"),
        (r'XMLHttpRequest', "XHR"),
        (r'WebSocket\s*\(', "WebSocket"),
        (r'EventSource\s*\(', "SSE"),
    ]
    for pattern, label in suspicious:
        for match in re.finditer(pattern, js_content, re.IGNORECASE):
            detail = f"[{label}]"
            if match.lastindex and match.lastindex >= 1:
                detail += f" {match.group(1)}"
            info["suspicious_patterns"].append(detail)

    # ---------- 注释 ----------
    for match in re.finditer(r'/\*[\s\S]*?\*/', js_content):
        comment = match.group(0).strip()
        if len(comment) > 10:
            info["comments"].append(comment[:300])
    for match in re.finditer(r'//(.+?)$', js_content, re.MULTILINE):
        comment = match.group(0).strip()
        if len(comment) > 10:
            info["comments"].append(comment[:300])

    # ---------- 有趣字符串 ----------
    interesting = (
        r'["\']([^"\']{10,}?(?:config|debug|test|admin|secret|hidden|backup|internal|private|beta|api|auth|token|key|password|version|endpoint|server|host|domain)[^"\']{0,30})["\']'
    )
    for match in re.finditer(interesting, js_content, re.IGNORECASE):
        val = match.group(1)
        if val not in info["interesting_strings"]:
            info["interesting_strings"].append(val)

    # 去重
    for key in info:
        if isinstance(info[key], list):
            info[key] = list(dict.fromkeys(info[key]))

    return info


# ==================== 输出 ====================

def print_api_summary(all_results):
    """打印接口汇总报告"""
    all_api_calls = []
    all_base_urls = []
    all_paths = []
    all_route_defs = []
    all_funcs = []

    for r in all_results:
        all_api_calls.extend(r.get("api_calls", []))
        all_base_urls.extend(r.get("api_base_urls", []))
        all_paths.extend(r.get("api_paths", []))
        all_route_defs.extend(r.get("route_defs", []))
        all_funcs.extend(r.get("api_function_defs", []))

    # 按 method 分组
    by_method = {}
    for call in all_api_calls:
        m = call["method"]
        by_method.setdefault(m, []).append(call)

    print("\n" + "=" * 75)
    print("                    API / 接 口 分 析 汇 总")
    print("=" * 75)

    # Base URL
    if all_base_urls:
        print("\n[Base URL / API 根地址]")
        for b in list(dict.fromkeys(all_base_urls)):
            print(f"   -> {b}")

    # 按 HTTP 方法列出所有接口
    if by_method:
        print(f"\n[HTTP 接口调用]  共 {len(all_api_calls)} 个")
        method_order = ["GET", "POST", "PUT", "DELETE", "PATCH", "UNKNOWN"]
        for method in method_order:
            calls = by_method.get(method, [])
            if not calls:
                continue
            print(f"\n  --- {method} ({len(calls)} 个) ---")
            printed = set()
            for call in calls:
                key = f"{call['method']}|{call['url']}"
                if key not in printed:
                    printed.add(key)
                    src = call.get("source", "")
                    print(f"    {method:6s}  {call['url']:50s}  [{src}]")
                if len(printed) > 60:
                    print(f"    ... 还有 {len(calls) - 60} 个")
                    break

    # API 路径
    if all_paths:
        print(f"\n[API 路径片段]  共 {len(all_paths)} 个")
        for p in list(dict.fromkeys(all_paths))[:40]:
            print(f"   -> {p}")

    # 路由
    if all_route_defs:
        print(f"\n[前端路由]  共 {len(all_route_defs)} 个")
        for r in list(dict.fromkeys(all_route_defs))[:40]:
            print(f"   -> {r}")

    # 封装函数
    if all_funcs:
        print(f"\n[API 封装函数]  共 {len(all_funcs)} 个")
        for f in all_funcs[:30]:
            print(f"   -> {f['name']}()  ->  {f['url']}")

    print("=" * 75)


def print_full_report(all_results):
    """逐文件详情"""
    print("\n" + "=" * 75)
    print("                    逐 文 件 详 情")
    print("=" * 75)

    for result in all_results:
        filename = os.path.basename(result["file"])
        print(f"\n{'─' * 75}")
        print(f"[{filename}]  ({result['size']:,} bytes)")
        if result["source_url"]:
            print(f"  来源: {result['source_url']}")

        sections = [
            ("Base URL", result.get("api_base_urls", [])),
            ("API 调用", [f"{c['method']:6s} {c['url']}" for c in result.get("api_calls", [])]),
            ("API 路径", result.get("api_paths", [])),
            ("路由定义", result.get("route_defs", [])),
            ("封装函数", [f"{f['name']} -> {f['url']}" for f in result.get("api_function_defs", [])]),
            ("密钥/Token", result.get("secrets", [])),
            ("域名", result.get("domains", [])[:10]),
            ("存储 Key", result.get("storage_keys", [])),
            ("可疑模式", result.get("suspicious_patterns", [])),
        ]
        for title, items in sections:
            if items:
                print(f"\n  [{title}]:")
                for item in items[:25]:
                    print(f"     * {item[:120]}")

    # 全局汇总
    print(f"\n{'=' * 75}")
    total_calls = sum(len(r.get("api_calls", [])) for r in all_results)
    total_paths = sum(len(r.get("api_paths", [])) for r in all_results)
    total_routes = sum(len(r.get("route_defs", [])) for r in all_results)
    total_funcs = sum(len(r.get("api_function_defs", [])) for r in all_results)
    total_secrets = sum(len(r.get("secrets", [])) for r in all_results)
    print(f"  文件数: {len(all_results)}")
    print(f"  API 调用: {total_calls}  |  API 路径: {total_paths}  |  路由: {total_routes}")
    print(f"  封装函数: {total_funcs}  |  密钥: {total_secrets}")
    print("=" * 75 + "\n")


def save_results(work_dir, all_results):
    """保存 JSON 到目标文件夹"""
    result_path = os.path.join(work_dir, "result.json")

    # 生成简洁版接口汇总
    api_summary = {
        "target": work_dir,
        "total_files": len(all_results),
        "api_calls": [],
        "api_base_urls": [],
        "api_paths": [],
        "route_defs": [],
        "api_function_defs": [],
    }
    for r in all_results:
        api_summary["api_calls"].extend(r.get("api_calls", []))
        api_summary["api_base_urls"].extend(r.get("api_base_urls", []))
        api_summary["api_paths"].extend(r.get("api_paths", []))
        api_summary["route_defs"].extend(r.get("route_defs", []))
        api_summary["api_function_defs"].extend(r.get("api_function_defs", []))

    for k in api_summary:
        if isinstance(api_summary[k], list):
            api_summary[k] = list({json.dumps(v, ensure_ascii=False): v for v in api_summary[k]}.values())

    output = {
        "summary": api_summary,
        "files": all_results,
    }

    with open(result_path, "w", encoding="utf-8") as f:
        json.dump(output, f, ensure_ascii=False, indent=2)
    print(f"[*] 结果已保存到: {result_path}")

    # 同时存一个纯接口列表方便查看
    api_only_path = os.path.join(work_dir, "api_summary.json")
    with open(api_only_path, "w", encoding="utf-8") as f:
        json.dump(api_summary, f, ensure_ascii=False, indent=2)
    print(f"[*] 接口汇总已保存到: {api_only_path}")

    # 人类可读的接口列表
    txt_path = os.path.join(work_dir, "api_list.txt")
    with open(txt_path, "w", encoding="utf-8") as f:
        f.write(f"API 接口列表 - 目标: {work_dir}\n")
        f.write(f"共 {len(api_summary['api_calls'])} 个接口调用\n")
        f.write("=" * 70 + "\n\n")
        if api_summary["api_base_urls"]:
            f.write("[Base URL]\n")
            for b in api_summary["api_base_urls"]:
                f.write(f"  {b}\n")
            f.write("\n")
        by_method = {}
        for c in api_summary["api_calls"]:
            by_method.setdefault(c["method"], []).append(c)
        for method in HTTP_METHODS + ["UNKNOWN"]:
            calls = by_method.get(method, [])
            if not calls:
                continue
            f.write(f"\n[{method}]  ({len(calls)} 个)\n")
            for c in calls:
                f.write(f"  {c['method']:6s}  {c['url']}\n")
        if api_summary["api_paths"]:
            f.write(f"\n[API 路径]  ({len(api_summary['api_paths'])} 个)\n")
            for p in api_summary["api_paths"]:
                f.write(f"  {p}\n")
    print(f"[*] 可读列表已保存到: {txt_path}")


def download_js_to_dir(js_urls, js_dir):
    os.makedirs(js_dir, exist_ok=True)
    saved = {}
    for url in js_urls:
        try:
            content = fetch_js_content(url)
            parsed = urllib.parse.urlparse(url)
            filename = parsed.path.split("/")[-1]
            if not filename or not filename.endswith(".js"):
                h = hashlib.md5(url.encode()).hexdigest()[:8]
                filename = f"script_{h}.js"
            filepath = os.path.join(js_dir, filename)
            with open(filepath, "w", encoding="utf-8") as f:
                f.write(content)
            saved[url] = filepath
            print(f"  [OK] {filename} ({len(content):,} bytes)")
        except Exception as e:
            print(f"  [FAIL] {url} — {e}")
    return saved


# ==================== 主流程 ====================

def main():
    if len(sys.argv) > 1:
        target_url = sys.argv[1]
    else:
        target_url = input("Please input target url: ").strip()

    if not target_url.startswith(("http://", "https://")):
        target_url = "https://" + target_url

    folder_name = sanitize_folder_name(target_url)
    work_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), folder_name)
    js_dir = os.path.join(work_dir, "js")
    inline_dir = os.path.join(work_dir, "inline")

    print(f"\n[*] Target: {target_url}")
    print(f"[*] Work dir: {work_dir}")
    print("-" * 50)

    try:
        html, final_url = fetch_url(target_url)
        print(f"[OK] HTML fetched ({len(html):,} bytes), final URL: {final_url}")
    except Exception as e:
        print(f"[FAIL] Cannot fetch page: {e}")
        return

    js_links = extract_js_links(html, final_url)
    inline_scripts = extract_inline_scripts(html)

    print(f"\n[*] Found {len(js_links)} external JS files")
    for link in list(js_links)[:10]:
        print(f"    -> {link}")
    if len(js_links) > 10:
        print(f"    ... ({len(js_links)} total)")

    print(f"\n[*] Found {len(inline_scripts)} inline scripts")
    for i, s in enumerate(inline_scripts):
        print(f"    [{i+1}] {len(s):,} bytes")

    all_results = []

    # 下载并分析外部 JS
    if js_links:
        print(f"\n[*] Downloading external JS to {js_dir} ...")
        saved_map = download_js_to_dir(js_links, js_dir)

        for url, filepath in saved_map.items():
            print(f"\n[*] Analyzing: {os.path.basename(filepath)}")
            try:
                with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                    js_content = f.read()
                sm_links = guess_sourcemap_links(js_content, url)
                if sm_links:
                    print(f"    [sourcemap] {sm_links[0]}")
                result = analyze_js(filepath, js_content, source_url=url)
                all_results.append(result)
            except Exception as e:
                print(f"    [WARN] Analysis failed: {e}")
    else:
        print("\n    (no external JS)")

    # 分析内联脚本
    if inline_scripts:
        os.makedirs(inline_dir, exist_ok=True)
        for i, script in enumerate(inline_scripts):
            print(f"\n[*] Analyzing inline script [{i+1}]")
            filename = f"inline_{i+1}.js"
            filepath = os.path.join(inline_dir, filename)
            try:
                with open(filepath, "w", encoding="utf-8") as f:
                    f.write(script)
                result = analyze_js(filepath, script, source_url=f"{final_url} (inline #{i+1})")
                all_results.append(result)
            except Exception as e:
                print(f"    [WARN] Analysis failed: {e}")

    if not all_results:
        print("\n[WARN] Nothing to analyze.")
        return

    # 打印报告
    print_api_summary(all_results)
    print_full_report(all_results)

    # 保存结果
    save_results(work_dir, all_results)

    print(f"\n[DONE] All files saved to: {work_dir}/")
    print(f"  {js_dir}/     <- downloaded JS")
    print(f"  {inline_dir}/ <- inline scripts")
    print(f"  {work_dir}/result.json     <- full analysis")
    print(f"  {work_dir}/api_summary.json <- API summary only")
    print(f"  {work_dir}/api_list.txt    <- human-readable API list")

    return all_results


if __name__ == "__main__":
    main()
