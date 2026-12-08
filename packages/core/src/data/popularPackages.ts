import type { Ecosystem } from "../types.ts";

/**
 * Bundled top-200 widely-depended packages per ecosystem for deterministic
 * offline typosquatting similarity detection (zero external calls).
 */
export const TOP_200_NPM: readonly string[] = [
  "lodash", "chalk", "react", "react-dom", "express", "axios", "typescript", "tslib", "commander", "debug",
  "dotenv", "uuid", "moment", "dayjs", "date-fns", "zod", "yup", "joi", "ajv", "semver",
  "glob", "minimatch", "rimraf", "mkdirp", "fs-extra", "chokidar", "yargs", "inquirer", "ora", "boxen",
  "picocolors", "kleur", "ansi-styles", "strip-ansi", "wrap-ansi", "string-width", "supports-color", "colors", "colorette", "nanoid",
  "next", "vite", "webpack", "esbuild", "rollup", "parcel", "turbo", "babel-core", "eslint", "prettier",
  "jest", "vitest", "mocha", "chai", "sinon", "playwright", "puppeteer", "cypress", "supertest", "msw",
  "tailwindcss", "postcss", "autoprefixer", "sass", "less", "styled-components", "emotion", "clsx", "classnames", "tailwind-merge",
  "vue", "nuxt", "svelte", "angular", "solid-js", "preact", "astro", "remix", "gatsby", "lit",
  "redux", "zustand", "jotai", "recoil", "mobx", "immer", "rxjs", "xstate", "tanstack-query", "swr",
  "fastify", "koa", "hono", "nestjs", "elysia", "trpc", "graphql", "apollo-server", "socket.io", "ws",
  "cors", "helmet", "compression", "morgan", "pino", "winston", "bunyan", "body-parser", "cookie-parser", "multer",
  "passport", "jsonwebtoken", "jose", "bcrypt", "bcryptjs", "argon2", "crypto-js", "otplib", "openid-client", "oauth4webapi",
  "prisma", "drizzle-orm", "typeorm", "sequelize", "mongoose", "knex", "pg", "mysql2", "sqlite3", "better-sqlite3",
  "ioredis", "redis", "mongodb", "cassandra-driver", "elasticsearch", "bullmq", "agenda", "amqplib", "kafkajs", "nats",
  "openai", "anthropic", "langchain", "ai", "tiktoken", "cheerio", "jsdom", "marked", "markdown-it", "DOMPurify",
  "sharp", "jimp", "canvas", "pdfkit", "pdf-lib", "xlsx", "csv-parse", "papaparse", "xml2js", "fast-xml-parser",
  "yaml", "js-yaml", "toml", "ini", "json5", "superjson", "qs", "query-string", "form-data", "node-fetch",
  "undici", "got", "ky", "cross-fetch", "isomorphic-fetch", "http-proxy", "http-proxy-middleware", "express-rate-limit", "rate-limiter-flexible", "lru-cache",
  "p-limit", "p-queue", "p-retry", "async", "bluebird", "execa", "cross-env", "concurrently", "nodemon", "tsx",
  "stripe", "twilio", "nodemailer", "resend", "aws-sdk", "firebase", "supabase", "sentry", "datadog", "opentelemetry",
];

export const TOP_200_PYPI: readonly string[] = [
  "requests", "urllib3", "certifi", "charset-normalizer", "idna", "pip", "setuptools", "wheel", "packaging", "typing-extensions",
  "numpy", "pandas", "scipy", "matplotlib", "seaborn", "scikit-learn", "torch", "tensorflow", "keras", "jax",
  "transformers", "huggingface-hub", "tokenizers", "datasets", "accelerate", "diffusers", "openai", "anthropic", "langchain", "tiktoken",
  "fastapi", "uvicorn", "starlette", "pydantic", "pydantic-settings", "flask", "werkzeug", "jinja2", "markupsafe", "itsdangerous",
  "django", "djangorestframework", "celery", "kombu", "billiard", "tornado", "aiohttp", "httpx", "httpcore", "anyio",
  "sqlalchemy", "alembic", "psycopg2", "psycopg2-binary", "psycopg", "asyncpg", "pymysql", "pymongo", "redis", "motor",
  "boto3", "botocore", "s3transfer", "jmespath", "awscli", "google-cloud-storage", "google-auth", "google-api-python-client", "azure-core", "azure-storage-blob",
  "pytest", "pytest-cov", "pytest-asyncio", "pytest-mock", "coverage", "tox", "nox", "hypothesis", "faker", "factory-boy",
  "black", "ruff", "flake8", "pylint", "mypy", "isort", "pre-commit", "bandit", "safety", "pip-audit",
  "pyyaml", "toml", "tomli", "tomli-w", "python-dotenv", "click", "typer", "rich", "tqdm", "colorama",
  "cryptography", "pyjwt", "passlib", "bcrypt", "paramiko", "pyopenssl", "cffi", "pycparser", "pynacl", "authlib",
  "pillow", "opencv-python", "imageio", "scikit-image", "pypdf", "pypdf2", "pdfplumber", "reportlab", "openpyxl", "xlsxwriter",
  "beautifulsoup4", "lxml", "html5lib", "scrapy", "selenium", "playwright", "webdriver-manager", "feedparser", "markdown", "bleach",
  "python-dateutil", "pytz", "tzdata", "arrow", "pendulum", "croniter", "schedule", "apscheduler", "tenacity", "retrying",
  "six", "attrs", "cattrs", "dataclasses-json", "marshmallow", "jsonschema", "orjson", "ujson", "msgpack", "protobuf",
  "grpcio", "grpcio-tools", "websockets", "python-socketio", "pika", "kafka-python", "confluent-kafka", "stripe", "twilio", "sendgrid",
  "sentry-sdk", "prometheus-client", "opentelemetry-api", "opentelemetry-sdk", "structlog", "loguru", "psutil", "watchdog", "filelock", "platformdirs",
  "networkx", "igraph", "statsmodels", "xgboost", "lightgbm", "catboost", "optuna", "mlflow", "wandb", "streamlit",
  "gradio", "jupyter", "ipython", "ipykernel", "notebook", "jupyterlab", "plotly", "bokeh", "altair", "sympy",
  "cython", "numba", "polars", "pyarrow", "duckdb", "dask", "ray", "spacy", "nltk", "gensim",
];

export const TOP_200_CARGO: readonly string[] = [
  "serde", "serde_json", "tokio", "rand", "log", "syn", "quote", "proc-macro2", "libc", "bitflags",
  "cfg-if", "anyhow", "thiserror", "clap", "regex", "lazy_static", "once_cell", "chrono", "time", "uuid",
  "futures", "futures-util", "futures-core", "futures-io", "async-trait", "pin-project", "pin-project-lite", "bytes", "mio", "socket2",
  "hyper", "reqwest", "http", "http-body", "tower", "tower-http", "axum", "actix-web", "rocket", "warp",
  "tracing", "tracing-subscriber", "tracing-core", "env_logger", "fern", "slog", "eyre", "color-eyre", "miette", "snafu",
  "itertools", "num-traits", "num-bigint", "num-integer", "num-derive", "smallvec", "tinyvec", "arrayvec", "indexmap", "hashbrown",
  "ahash", "fnv", "rustc-hash", "dashmap", "parking_lot", "crossbeam", "crossbeam-channel", "crossbeam-utils", "rayon", "flume",
  "base64", "hex", "url", "percent-encoding", "idna", "mime", "cookie", "headers", "h2", "rustls",
  "native-tls", "openssl", "ring", "sha2", "sha1", "md-5", "hmac", "aes", "aes-gcm", "chacha20poly1305",
  "ed25519-dalek", "x25519-dalek", "p256", "rsa", "jsonwebtoken", "argon2", "bcrypt", "zeroize", "subtle", "getrandom",
  "toml", "serde_yaml", "serde_urlencoded", "bincode", "rmp-serde", "ciborium", "postcard", "prost", "tonic", "quick-xml",
  "csv", "flate2", "zstd", "lz4_flex", "brotli", "tar", "zip", "walkdir", "glob", "globset",
  "ignore", "notify", "tempfile", "dirs", "directories", "which", "shell-words", "shlex", "duct", "indicatif",
  "console", "colored", "owo-colors", "termcolor", "ratatui", "crossterm", "dialoguer", "comfy-table", "prettytable-rs", "strum",
  "derive_more", "darling", "heck", "convert_case", "unicode-segmentation", "unicode-width", "unicode-normalization", "memchr", "aho-corasick", "nom",
  "pest", "winnow", "chumsky", "logos", "tree-sitter", "pulldown-cmark", "handlebars", "tera", "askama", "minijinja",
  "sqlx", "diesel", "rusqlite", "sea-orm", "postgres", "tokio-postgres", "mysql_async", "mongodb", "redis", "deadpool",
  "aws-sdk-s3", "aws-config", "opentelemetry", "prometheus", "metrics", "criterion", "proptest", "quickcheck", "mockall", "wiremock",
  "insta", "assert_cmd", "predicates", "pretty_assertions", "rstest", "serial_test", "wasm-bindgen", "js-sys", "web-sys", "napi",
  "pyo3", "cxx", "bindgen", "cc", "pkg-config", "semver", "version_check", "rustversion", "dotenvy", "config",
];

export const POPULAR_PACKAGES_BY_ECOSYSTEM: Record<Ecosystem, readonly string[]> = {
  npm: TOP_200_NPM,
  pypi: TOP_200_PYPI,
  cargo: TOP_200_CARGO,
};
