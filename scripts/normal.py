"""False alarms on well-known packages. Usage: python scripts/normal.py tune|second|fresh|last|newest [-v]

"tune" is the list the rules were adjusted on. "second" was scored once with the frozen detector, then used for adjusting too.
"fresh" and "last" were each chosen after a freeze and scored once, "fresh" before the second round of work and "last" after it. "newest" came after the third round.
Archives come straight from the registries and are kept in .cache/, with the exact versions in scripts/normal-versions.json.
"""
from __future__ import annotations

import json
import os
import sys
import time
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from pathlib import Path

sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[union-attr]
sys.path.insert(0, str(Path(__file__).parents[1] / "src"))
from probe import fetch  # noqa: E402
from probe.scan import scan_bytes  # noqa: E402

ROOT = Path(__file__).parents[1]
CACHE, PINS = ROOT / ".cache", ROOT / "scripts" / "normal-versions.json"
LISTS = {
    "tune": {
        "npm": "lodash react express axios chalk commander debug webpack typescript eslint prettier jquery esbuild puppeteer electron husky sharp "
               "node-gyp bcrypt core-js socket.io dotenv shelljs execa npm yarn ws got handlebars ejs",
        "pypi": "requests numpy flask django setuptools pip boto3 botocore click pyyaml cryptography pytest jinja2 paramiko fabric scrapy "
                "selenium keyring virtualenv ipython black poetry httpx aiohttp psutil celery ansible-core pywin32 pyinstaller docker",
    },
    "second": {
        "npm": "vue svelte next vite rollup @babel/core postcss tailwindcss jest mocha cypress playwright-core sass node-sass sqlite3 "
               "better-sqlite3 canvas mongoose mongodb pg mysql2 redis ioredis nodemailer passport jsonwebtoken moment dayjs uuid rxjs "
               "zod pnpm lerna nx turbo semver glob rimraf fs-extra cross-spawn concurrently pm2 nodemon forever simple-git "
               "@aws-sdk/client-s3 firebase-tools discord.js openai three",
        "pypi": "pandas scipy matplotlib pillow scikit-learn sqlalchemy fastapi uvicorn pydantic rich tqdm typer poetry-core hatchling "
                "wheel build twine tox nox pre-commit mypy ruff pylint coverage sphinx mkdocs jupyterlab notebook nltk spacy gensim "
                "redis pymongo psycopg2-binary mysqlclient kombu gunicorn gevent twisted tornado websockets discord.py google-auth "
                "azure-identity awscli kubernetes openai huggingface-hub streamlit pexpect",
    },
    "fresh": {
        "npm": "async bluebird underscore request body-parser cors morgan winston pino koa fastify hapi @nestjs/core graphql knex sequelize prisma "
               "bootstrap d3 chart.js leaflet immer redux mobx classnames yargs inquirer ora rollup-plugin-terser terser swc @swc/core lightningcss "
               "babel-loader ts-node tsx keytar serialport node-pty fsevents",
        "pypi": "six certifi urllib3 idna attrs packaging python-dateutil pytz markupsafe werkzeug starlette alembic marshmallow lxml "
                "beautifulsoup4 opencv-python-headless sympy networkx seaborn plotly dash bokeh jsonschema cffi pynacl pyjwt bcrypt invoke "
                "watchdog pyperclip pyautogui pynput mitmproxy impacket scapy nuitka cython setuptools-scm conan",
    },
    "last": {
        "npm": "ember-cli backbone marked highlight.js sweetalert2 swiper three-stdlib gsap lottie-web socket.io-client http-proxy http-server serve "
               "nuxt astro gatsby-cli @angular/cli storybook grunt gulp bower yeoman-generator plop verdaccio release-it semantic-release np "
               "snyk netlify-cli vercel wrangler aws-cdk serverless pkg nexe node-notifier open robotjs usb cpu-features",
        "pypi": "sentry-sdk loguru structlog httptools uvloop hypercorn locust robotframework behave hypothesis faker factory-boy "
                "pyarrow polars duckdb dask xarray numba statsmodels lightgbm xgboost transformers tokenizers datasets torchmetrics gradio "
                "ansible-lint salt supervisor glances streamlink yt-dlp gallery-dl pipx pipenv pdm uv hatch virtualenvwrapper ptpython",
    },
    "newest": {
        "npm": "express-session multer argon2 typeorm kafkajs amqplib mqtt @grpc/grpc-js @nestjs/cli cordova ionic electron-builder "
               "electron-updater ssh2 degit create-react-app create-vite cross-env dotenv-cli env-cmd bufferutil leveldown node-pre-gyp "
               "@mapbox/node-pre-gyp prebuild-install core-util-is karma testcafe nightwatch webdriverio appium selenium-webdriver "
               "localtunnel ngrok systeminformation node-cron ffmpeg-static phantomjs-prebuilt clipboardy trash",
        "pypi": "pyinfra flit cibuildwheel cx-Freeze mss airflow-code-editor ipykernel pycryptodome pyopenssl asyncssh netmiko napalm "
                "scrapy-splash requests-oauthlib python-dotenv schedule apscheduler dramatiq rq huey pyserial pyusb bleak pygame arcade "
                "kivy textual prompt-toolkit xonsh thefuck httpie mycli pgcli litecli cookiecutter copier dvc wandb mlflow comet-ml",
    },
}


def download(job: tuple[str, str]) -> list[tuple[str, str, str]]:
    registry, name = job
    pins = json.loads(PINS.read_text()) if PINS.exists() else {}
    folder = CACHE / registry / name.replace("/", "__")
    if not (folder / "done").exists():
        folder.mkdir(parents=True, exist_ok=True)
        pin = pins.get(f"{registry}:{name}")
        spec = f"{name}{'@' if registry == 'npm' else '=='}{pin}" if pin else name
        rows = []
        for d in (fetch.npm if registry == "npm" else fetch.pypi)(spec):
            (folder / d.file).write_bytes(d.data)
            rows.append([d.file, d.kind, d.about["version"]])
        (folder / "done").write_text(json.dumps(rows))
    return [(name, str(folder / f), k) for f, k, _ in json.loads((folder / "done").read_text())]


def check(job: tuple[str, str, str]) -> dict[str, object]:
    name, path, kind = job
    t = time.perf_counter()
    r = scan_bytes(Path(path).name, Path(path).read_bytes(), kind, {"name": name})
    return {"name": name, "file": r.name, "verdict": r.verdict, "seconds": time.perf_counter() - t, "files": len(r.files),
            "found": [(f.level, f.rule, f.place, f.when, f.snippet[:110]) for f in r.findings if f.level != "note"]}


def main() -> None:
    which, verbose = sys.argv[1], "-v" in sys.argv
    jobs = [(reg, n) for reg, names in LISTS[which].items() for n in names.split()]
    with ThreadPoolExecutor(8) as pool:
        files = [row for rows in pool.map(download, jobs) for row in rows]
    pins = json.loads(PINS.read_text()) if PINS.exists() else {}
    for reg, n in jobs:
        pins[f"{reg}:{n}"] = json.loads((CACHE / reg / n.replace("/", "__") / "done").read_text())[0][2]
    PINS.write_text(json.dumps(pins, indent=1, sort_keys=True) + "\n")
    start = time.perf_counter()
    with ProcessPoolExecutor(int(os.environ.get("PROBE_WORKERS", "2"))) as pool:
        rows = list(pool.map(check, files))
    took = time.perf_counter() - start
    names = {(r["name"]) for r in rows}
    stop = {r["name"] for r in rows if r["verdict"] == "stop"}
    look = {r["name"] for r in rows if r["verdict"] == "look"} - stop
    if verbose:
        for r in rows:
            for f in r["found"]:  # type: ignore[attr-defined]
                print(r["file"], *f, sep=" | ")
        print("slowest:", *(f"{r['file']} {r['seconds']:.1f}s" for r in sorted(rows, key=lambda r: -float(str(r["seconds"])))[:5]), sep="\n  ")
    print(f"{which}: {len(names)} packages, {len(rows)} archives, {sum(int(str(r['files'])) for r in rows):,} files, {took:.0f} s")
    print(f"  wrongly told to stop: {len(stop)}  {sorted(map(str, stop))}")
    print(f"  asked to look:        {len(look)}  {sorted(map(str, look))}")


if __name__ == "__main__":
    main()
