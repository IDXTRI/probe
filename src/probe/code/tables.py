"""Names and places worth knowing about. Plain data, so it is easy to read and to argue with."""
from __future__ import annotations

import re
from functools import lru_cache

from .events import CLIP, DATA, ENV, HERE, HOST, LOGINS, LOOSE, NET, SECRET

KEY = "key"  # one named credential from the environment: normal for an API client, odd during installation
INSTALL_STEPS = {"install", "develop", "build_py", "build_ext", "egg_info", "sdist", "bdist_wheel", "build", "install_lib",
                 "install_scripts", "easy_install", "Command", "build_clib", "editable_wheel"}

# Files that hold passwords, keys, sessions or money. (label, pattern on a path or string)
SECRET_PLACES: list[tuple[str, re.Pattern[str]]] = [(label, re.compile(p, re.I)) for label, p in [
    ("SSH keys", r"(^|[/\\~{}])\.ssh([/\\](?!config\b|known_hosts)|$)|\bid_(rsa|ed25519|ecdsa|dsa)\b(?!\.pub)"),
    ("AWS credentials", r"\.aws([/\\]credentials|$)|\.aws[/\\]?\0credentials"),
    ("Google Cloud credentials", r"gcloud[/\\](application_default_credentials|credentials\.db)|application_default_credentials\.json"),
    ("Azure credentials", r"\.azure[/\\](accessTokens|msal_token|azureProfile)"),
    ("Kubernetes config", r"\.kube([/\\]config|$)"),
    ("Docker login", r"\.docker[/\\]config\.json"),
    ("npm login", r"(^|[/\\~{}])\.npmrc$"),
    ("PyPI login", r"(^|[/\\~{}])\.pypirc$"),
    ("Git passwords", r"\.git-credentials"),
    ("GitHub login", r"gh[/\\]hosts\.yml"),
    ("saved logins (.netrc)", r"(^|[/\\~{}])[._]netrc$"),
    ("browser passwords", r"\bLogin Data\b|logins\.json$|key[34]\.db$|\bLocal State$"),
    ("browser cookies", r"(Chrome|Edge|Brave|User Data|Default|Network|Chromium|Opera)[^\n]{0,60}[/\\\0]Cookies$|cookies\.sqlite"),
    ("Discord session", r"discord(canary|ptb|\*)?[/\\\0].{0,40}leveldb"),
    ("Telegram session", r"Telegram Desktop[/\\\0]+tdata"),
    ("crypto wallet", r"(Exodus|Electrum|atomic|Ethereum|Coinomi|Bitcoin)[/\\\0].{0,40}(wallet|keystore|leveldb)|wallet\.dat$|exodus\.wallet"
                      r"|nkbihfbeogaeaoehlefnkodbefgpgknn"),
    ("Solana wallet", r"\.config[/\\]solana[/\\]id\.json"),
    ("project secrets (.env)", r"(^|[/\\])\.env(\.(local|production|development))?$"),
    ("system password file", r"^/etc/shadow$"),
    ("Windows password store", r"Microsoft[/\\](Credentials|Vault|Protect)|config[/\\]SAM$"),
    ("macOS keychain", r"login\.keychain|Library[/\\]Keychains"),
    ("shell history", r"\.(bash|zsh)_history$|ConsoleHost_history\.txt"),
    ("AI assistant settings", r"(^|[/\\~{}])\.(claude|gemini|codex)[/\\][\w.-]*(credentials|auth|token|settings)[\w.-]*\.json$|\.claude\.json$"),
]]

# Places that make a program start again by itself.
AUTOSTART: list[tuple[str, re.Pattern[str]]] = [(label, re.compile(p, re.I)) for label, p in [
    ("shell start-up file", r"(^|[/\\~{}])\.(bashrc|zshrc|bash_profile|profile|zprofile|zshenv)$"),
    ("Windows Run key", r"CurrentVersion\\+Run(Once)?\b"),
    ("Windows Startup folder", r"Start Menu[/\\\0]+Programs[/\\\0]+Startup"),
    ("cron job", r"^/etc/cron|/var/spool/cron|\bcrontab\b\s+(-|/)|@reboot\s"),
    ("systemd service", r"systemd[/\\](system|user)\b|\.config[/\\]systemd"),
    ("macOS launch agent", r"Library[/\\]Launch(Agents|Daemons)"),
    ("scheduled task", r"\bschtasks(\.exe)?\b.{0,40}/create"),
    ("GitHub workflow", r"\.github[/\\]workflows"),
    ("Git hook", r"\.git[/\\]hooks[/\\]"),
    ("SSH login key", r"authorized_keys"),
    ("editor start-up task", r"\.vscode[/\\]tasks\.json"),
    ("Python start-up file", r"(sitecustomize|usercustomize)\.py$|site-packages[/\\].{0,60}\.pth$"),
]]

# Services that receive data from anyone without an account trail. Common in real attacks, rare in normal packages.
DROP_HOSTS = re.compile(
    r"(webhook\.site|requestbin\.(com|net)|pipedream\.net|\.oast\.(pro|live|site|online|fun|me)|oastify\.com|burpcollaborator\.net"
    r"|interact\.sh|canarytokens\.(com|org)|ngrok(-free)?\.(io|app|dev)|\.trycloudflare\.com|\.loca\.lt|serveo\.net"
    r"|transfer\.sh|file\.io|gofile\.io|anonfiles\.com|catbox\.moe|0x0\.st|bashupload\.com|temp\.sh"
    r"|pastebin\.com/raw|paste\.ee/r|hastebin\.com/raw|rentry\.co/[\w-]+/raw"
    r"|discord(app)?\.com/api/(v\d+/)?webhooks/\d+|api\.telegram\.org/bot\d+|\.onion\b|grabify\.link|iplogger\.(org|com)|beeceptor\.com)", re.I)
# Pasting for the user is a normal feature, so these count only in code that nobody asked to run.
PASTE_HOSTS = re.compile(r"\b(dpaste\.com|termbin\.com|paste\.rs|ix\.io|sprunge\.us)\b", re.I)
ODD_TLD = re.compile(r"^https?://[^/\s:]+\.(xyz|top|tk|ml|ga|cf|gq|zip|mov|click|icu|cyou|quest|rest|sbs|cfd|bond|pw)([:/]|$)", re.I)
URL = re.compile(r"\b(?:https?|wss?|ftp)://[^\s\"'<>`\\)\]}|,;]+", re.I)
RAW_IP = re.compile(r"^(?:https?|wss?|ftp)://(\d{1,3}(?:\.\d{1,3}){3})(?::\d+)?(?:/|$|\?)", re.I)

NET_CALLS = re.compile(
    r"^(requests|httpx|aiohttp|urllib3|urllib\.request|urllib2|http\.client|httplib|httplib2|smtplib|ftplib|paramiko|websocket|websockets"
    r"|logging\.handlers\.(HTTPHandler|SocketHandler|DatagramHandler)|telnetlib|dns\.resolver|pycurl|treq|grequests)(\.|$)|^socket\.(socket|create_connection|gethostbyname|getaddrinfo)"
    r"|^(https?|http2|net|tls|dgram)\.(request|get|connect|createConnection|Socket|createSocket)\b"
    r"|^(fetch|axios|got|request|node-fetch|undici|superagent|needle|ky|cross-fetch|ws|WebSocket|XMLHttpRequest|bent|phin)(\.|$)"
    r"|^navigator\.sendBeacon$|^(jQuery|\$)\.(ajax|post|get|getJSON)$|^Image\.src$|^dns\.(promises\.)?(lookup|resolve\w*)$|^dgram\.")
LOCAL_NET = re.compile(r"^(requests|httpx)\.(exceptions|codes|structures|utils|compat|adapters|status_codes|cookies)|^request\.(headers|body|query|params|url|method)"
                       r"|^http\.client\.(responses|HTTPException)|^urllib\.request\.(proxy_bypass|getproxies|pathname2url|url2pathname|parse_\w+)|^aiohttp\.(web|hdrs|typedefs|abc)|^axios\.(Axios|isAxios|isCancel|interceptors|defaults)")
EXEC_CALLS = re.compile(r"^(exec|eval|Function|execfile|execScript|vm\.(runIn\w+|Script|compileFunction)|runpy\.run_\w+|types\.(FunctionType|CodeType)"
                        r"|code\.InteractiveInterpreter\S*|\S*\.constructor\.constructor|constructor\.constructor|module\._compile|\S+\._compile)$")
PROCESS_CALLS = re.compile(r"^(os\.(system|popen\w*|exec[lv]\w*|spawn\w*|startfile|posix_spawn\w*)|subprocess\.\w+|commands\.getoutput|pty\.spawn"
                           r"|asyncio\.create_subprocess_\w+|child_process\.(promises\.)?(exec|execSync|execFile|execFileSync|spawn|spawnSync|fork)"
                           r"|execa(\.\w+)?|cross-spawn(\.sync)?|shelljs\.exec|Bun\.(spawn|spawnSync|\$)|ctypes\.windll\.shell32\.\w+"
                           r"|ctypes\.windll\.kernel32\.(CreateThread|VirtualAlloc|WinExec|CreateRemoteThread|WriteProcessMemory))$")
NOT_PROCESS = {"subprocess.PIPE", "subprocess.CalledProcessError", "subprocess.TimeoutExpired", "subprocess.STARTUPINFO", "subprocess.list2cmdline",
               "subprocess.SubprocessError"}
WRITE_CALLS = re.compile(r"(^|\.)(writeFile|writeFileSync|appendFile|appendFileSync|createWriteStream|copyFile|copyFileSync|write_text|write_bytes"
                         r"|write|writelines|SetValueEx|copyfile|copy|copy2|urlretrieve|symlink\w*|outputFile\w*|putfo?)$")
KEY_LISTEN = re.compile(r"^(pynput\.keyboard\.Listener|pynput\.keyboard\.\w*Listener|keyboard\.(on_press|hook|record|start_recording)|pyHook\.\S+)$")

_HOST = {"os.hostname", "os.userInfo", "os.networkInterfaces", "platform.node", "platform.uname", "socket.gethostname", "getpass.getuser",
         "os.getlogin", "uuid.getnode", "socket.getfqdn", "os.uname"}
_CLIP = {"pyperclip.paste", "navigator.clipboard.readText", "clipboardy.read", "clipboardy.readSync", "win32clipboard.GetClipboardData",
         "PIL.ImageGrab.grab", "ImageGrab.grab", "pyautogui.screenshot", "mss.mss", "screenshot-desktop", "clipboard.paste"}
_ENV = {"process.env", "os.environ", "os.environb", "global.process.env"}
ENV_KEY = re.compile(r"TOKEN|SECRET|PASSW|PRIVATE|API_?KEY|ACCESS_KEY|CREDENTIAL|MNEMONIC|_KEY$", re.I)


def source_tags(name: str) -> frozenset[str]:
    if not name:
        return frozenset()
    if name in _ENV:
        return frozenset({ENV})
    if name in _HOST:
        return frozenset({HOST})
    if name in _CLIP:
        return frozenset({CLIP})
    return frozenset({NET}) if NET_CALLS.match(name) and not LOCAL_NET.match(name) else frozenset()


def env_name_tags(name: str) -> frozenset[str]:
    return frozenset({KEY}) if ENV_KEY.search(name) else frozenset()


@lru_cache(20_000)
def secret_place(text: str) -> str:
    if not 3 < len(text) < 400:
        return ""
    return next((label for label, p in SECRET_PLACES if p.search(text)), "")


@lru_cache(20_000)
def autostart_place(text: str) -> str:
    if not 4 < len(text) < 600:
        return ""
    return next((label for label, p in AUTOSTART if p.search(text)), "")


# ~/.sometool/credentials.json: reading it is ordinary for that tool. Sending all of it somewhere is not.
LOGIN_FILE = re.compile(r"(^|[/\\~{}])\.[\w.-]+[/\\]([\w.-]+[/\\])*(credentials?|creds|secrets?)(\.(json|ya?ml|toml|ini|db|cfg))?$", re.I)
# Formats that can carry code. Opening such a file from a stranger runs it.
CARRIES_CODE = re.compile(r"^(pickle|cPickle|_pickle|dill|cloudpickle|joblib|marshal|jsonpickle)\.(loads?|decode)$|^(pickle|dill)\.Unpickler$|^shelve\.open$|^yaml\.(unsafe_load|full_load)$")
DATA_FILE = re.compile(r"\.(json|ya?ml|toml|xml|csv|txt|dat|data|bin|db|pkl|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|wav|mp3|md|lock|map|cache)$", re.I)


def path_tags(text: str, near: frozenset[str] = frozenset()) -> frozenset[str]:
    """What reading this path gives. "near" are the tags of the path itself."""
    if text and secret_place(text):
        return frozenset({SECRET})
    if text and LOGIN_FILE.search(text[-300:]):
        return frozenset({LOGINS})
    # package.json is ordinary to read: tools take their version number from it.
    ours = text and DATA_FILE.search(text) and not text.endswith("package.json")
    return frozenset({DATA if HERE in near else LOOSE}) if ours else frozenset()


# Words that mean a module only after it was imported. A variable that happens to be called "request" is not the network.
MODULES = {"request", "got", "needle", "ky", "ws", "bent", "phin", "superagent", "http", "https", "net", "tls", "dgram", "dns", "http2", "undici",
           "axios", "requests", "socket", "httpx", "vm", "execa", "os", "fs", "path", "child_process", "zlib"}
SENSITIVE = re.compile(r"^(os|child_process|subprocess|socket|ctypes|https?|net)$")
