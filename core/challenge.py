"""OpenAI Sentinel proof-of-work token generator."""

import hashlib, json, logging, random, time, uuid, pybase64
from datetime import datetime, timedelta, timezone

log = logging.getLogger(__name__)

MAX_ITERATION = 500000

CORES = [8, 16, 24, 32]

_DEFAULT_CACHED_SCRIPTS = ["https://cdn.oaistatic.com/_next/static/cXh69klOLzS0Gy2joLDRS/_ssgManifest.js?dpl=453ebaec0d44c2decab71692e1bfe39be35a24b3"]
_DEFAULT_CACHED_DPL = "prod-f501fe933b3edf57aea882da888e1a544df99840"

_cached_scripts = list(_DEFAULT_CACHED_SCRIPTS)
_cached_dpl = _DEFAULT_CACHED_DPL

NAVIGATOR_KEYS = [
    "registerProtocolHandler−function registerProtocolHandler() { [native code] }",
    "storage−[object StorageManager]", "locks−[object LockManager]",
    "appCodeName−Mozilla", "permissions−[object Permissions]",
    "share−function share() { [native code] }", "webdriver−false",
    "managed−[object NavigatorManagedData]", "vendor−Google Inc.",
    "mediaDevices−[object MediaDevices]", "vibrate−function vibrate() { [native code] }",
    "cookieEnabled−true", "product−Gecko", "xr−[object XRSystem]",
    "clipboard−[object Clipboard]", "onLine−true",
]

DOCUMENT_KEYS = ["_reactListeningo743lnnpvdg", "location"]

WINDOW_KEYS = [
    "0", "window", "self", "document", "name", "location",
    "customElements", "history", "navigation", "locationbar",
    "menubar", "personalbar", "scrollbars", "statusbar", "toolbar",
    "status", "closed", "frames", "length", "top", "opener", "parent",
    "frameElement", "navigator", "origin", "external", "screen",
    "innerWidth", "innerHeight", "scrollX", "pageXOffset", "scrollY",
    "pageYOffset", "visualViewport", "screenX", "screenY",
    "outerWidth", "outerHeight", "devicePixelRatio",
    "clientInformation", "screenLeft", "screenTop", "styleMedia",
    "isSecureContext", "trustedTypes", "performance", "crypto",
    "indexedDB", "sessionStorage", "localStorage", "scheduler",
    "alert", "atob", "blur", "btoa", "cancelAnimationFrame",
    "clearInterval", "clearTimeout", "close", "confirm",
    "createImageBitmap", "fetch", "focus", "getComputedStyle",
    "getSelection", "matchMedia", "moveBy", "moveTo", "open",
    "postMessage", "print", "prompt", "queueMicrotask",
    "requestAnimationFrame", "requestIdleCallback", "resizeBy",
    "resizeTo", "scroll", "scrollBy", "scrollTo", "setInterval",
    "setTimeout", "stop", "structuredClone", "caches", "cookieStore",
]


def update_sentinel_config(scripts=None, dpl=None):
    global _cached_scripts, _cached_dpl
    if scripts:
        _cached_scripts = list(scripts)
        log.info("sentinel config refreshed: scripts=%s", scripts[0][:80] if scripts else "empty")
    if dpl:
        _cached_dpl = dpl
        log.info("sentinel config refreshed: dpl=%s", dpl[:40] if dpl else "empty")


def _pow_timestamp():
    now = datetime.now(timezone(timedelta(hours=-5)))
    return now.strftime("%a %b %d %Y %H:%M:%S") + " GMT-0500 (Eastern Standard Time)"


def _pow_config(user_agent):
    return [
        random.choice([1920 + 1080, 2560 + 1440, 1920 + 1200, 2560 + 1600]),
        _pow_timestamp(),
        4294705152,
        0,
        user_agent,
        random.choice(_cached_scripts),
        _cached_dpl,
        "en-US",
        "en-US,es-US,en,es",
        0,
        random.choice(NAVIGATOR_KEYS),
        random.choice(DOCUMENT_KEYS),
        random.choice(WINDOW_KEYS),
        time.perf_counter() * 1000,
        str(uuid.uuid4()),
        "",
        random.choice(CORES),
        time.time() * 1000 - (time.perf_counter() * 1000),
    ]


def _mine_solution(seed, diff, config):
    diff_len = len(diff)
    seed_encoded = seed.encode()
    static1 = (json.dumps(config[:3], separators=(',', ':'), ensure_ascii=False)[:-1] + ',').encode()
    static2 = (',' + json.dumps(config[4:9], separators=(',', ':'), ensure_ascii=False)[1:-1] + ',').encode()
    static3 = (',' + json.dumps(config[10:], separators=(',', ':'), ensure_ascii=False)[1:]).encode()
    target_diff = bytes.fromhex(diff)

    for i in range(MAX_ITERATION):
        di = str(i).encode()
        dj = str(i >> 1).encode()
        final = static1 + di + static2 + dj + static3
        b64 = pybase64.b64encode(final)
        h = hashlib.sha3_512(seed_encoded + b64).digest()
        if h[:diff_len] <= target_diff:
            return b64.decode(), True

    fallback = "wQ8Lk5FbGpA2NcR9dShT6gYjU7VxZ4D" + pybase64.b64encode(f'"{seed}"'.encode()).decode()
    return fallback, False


def solve_pow(user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:135.0) Gecko/20100101 Firefox/135.0"):
    config = _pow_config(user_agent)
    seed = format(random.random())
    diff = "0fffff"
    solution, _ = _mine_solution(seed, diff, config)
    return 'gAAAAAC' + solution


def fetch_sentinel(user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:135.0) Gecko/20100101 Firefox/135.0"):
    """Fetch sentinel token from OpenAI's sentinel endpoint."""
    import httpx

    pow_token = solve_pow(user_agent)

    flow_id = str(uuid.uuid4())
    payload = json.dumps({"id": flow_id, "p": pow_token, "flow": "sora_create_task"})

    try:
        resp = httpx.post(
            "https://chatgpt.com/backend-api/sentinel/req",
            content=payload,
            headers={
                "content-type": "application/json",
                "user-agent": user_agent,
            },
            timeout=30.0,
        )
        result = resp.json()
        turnstile_dx = result.get("turnstile", {}).get("dx", "")
        token = result.get("token", "")

        sentinel_payload = json.dumps({
            "id": str(uuid.uuid4()),
            "p": pow_token,
            "t": turnstile_dx,
            "c": token,
            "flow": "sora_create_task",
        })
        return sentinel_payload, pow_token
    except Exception as e:
        return None, pow_token