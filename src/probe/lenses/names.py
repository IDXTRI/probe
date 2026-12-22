"""Well-known package names, to notice a name that is one letter away from one of them."""
from __future__ import annotations

import re

NPM = """react lodash express axios chalk commander debug moment request typescript webpack eslint prettier jquery async underscore uuid
classnames react-dom prop-types yargs dotenv rxjs glob mkdirp rimraf semver minimist bluebird body-parser cross-env jsonwebtoken
mongoose mongodb socket.io nodemon mocha jest babel-core cheerio inquirer colors winston passport bcrypt cors redis sequelize
electron puppeteer playwright tailwindcss postcss autoprefixer rollup esbuild vite angular bootstrap handlebars nodemailer helmet
morgan multer validator discord.js ethers web3 crypto-js date-fns styled-components node-fetch form-data color-convert ansi-styles
strip-ansi supports-color cross-spawn event-stream ua-parser-js js-yaml fs-extra shelljs""".split()
PYPI = """requests numpy pandas django flask urllib3 boto3 botocore setuptools cryptography certifi pyyaml click jinja2 pillow scipy
matplotlib tensorflow keras pytorch scikit-learn beautifulsoup4 selenium sqlalchemy psycopg2 pymongo redis celery fastapi uvicorn
pydantic pytest colorama tqdm rich httpx aiohttp paramiko pycryptodome python-dateutil simplejson docutils pygments werkzeug
markupsafe protobuf grpcio openai anthropic langchain transformers huggingface-hub opencv-python discord.py telethon ultralytics
litellm virtualenv lxml pyinstaller pywin32 psutil termcolor python-dotenv websockets""".split()
KNOWN = {"npm": NPM, "pypi": PYPI}
# Real, well-known packages that happen to sit close to another one.
FINE = {"preact", "requests", "request", "color", "colors", "glob", "globs", "psycopg", "psycopg2", "nuxt", "ethers", "ether", "mocks", "jest",
        "redis", "ioredis", "discord", "boto", "keras", "async", "esbuild", "cor", "keyv", "vitest", "vite", "swr", "pynput", "click", "clack"}


def squash(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.lower())


def one_edit(a: str, b: str) -> bool:
    """One letter added, removed, changed or two neighbours swapped."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    i = 0
    while i < min(len(a), len(b)) and a[i] == b[i]:
        i += 1
    if len(a) == len(b):
        return a[i + 1:] == b[i + 1:] or a[i:i + 2] == b[i:i + 2][::-1] and a[i + 2:] == b[i + 2:]
    long, short = (a, b) if len(a) > len(b) else (b, a)
    return long[i + 1:] == short[i:]


def near(name: str, registry: str) -> str:
    n = squash(name)
    names = {squash(k): k for k in KNOWN[registry]}
    if len(n) < 5 or n in names or n in FINE:
        return ""
    for flat, k in names.items():
        if len(flat) >= 5 and (one_edit(n, flat) or n.replace("-", "") == flat.replace("-", "")):
            return k
    return ""
