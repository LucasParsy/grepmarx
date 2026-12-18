![Grepmarx](media/grepmarx-logo.png)

# Grepmarx - Application Security Platform

Grepmarx is a web application providing a single platform to quickly understand, analyze and identify vulnerabilities in possibly large and unknown code bases.

## Features

SAST (Static Analysis Security Testing) capabilities:

- Multiple languages support: C/C++, C#, Go, HTML, Java, Kotlin, JavaScript, TypeScript, OCaml, PHP, Python, Ruby, Bash, Rust, Scala, Solidity, Terraform, Swift
- Multiple frameworks support: Spring, Laravel, Symfony, Django, Flask, Node.js, jQuery, Express, Angular...
- 1600+ existing analysis rules
- Easily extend analysis rules using Opengrep / Semgrep syntax: https://semgrep.dev/editor
- Manage rules in rule packs to tailor code scanning

SCA (Software Composition Analysis) capabilities:

- Multiple package-dependency formats support: NPM, Maven, Gradle, Composer, pip, Gopkg, Gem, Cargo, NuPkg, CSProj, PubSpec, Cabal, Mix, Conan, Clojure, Docker, GitHub Actions, Jenkins HPI, Kubernetes
- SBOM (Software Bill-of-Materials) generation (CycloneDX compliant)

Extra

- Analysis workbench designed to efficiently browse scan results
- Scan code that doesn't compile
- Comprehensive LOC (Lines of Code) counter
- Inspector: automatic application features discovery
- ... and a Dark Mode

## Screenshots

| Scan customization                        | Analysis workbench                        | Rule pack edition                        |
| ----------------------------------------- | ----------------------------------------- | ---------------------------------------- |
| ![Scan customization](media/screen-1.png) | ![Analysis workbench](media/screen-2.png) | ![Rule pack edition](media/screen-3.png) |

## Execution

Grepmarx is provided with a configuration to be executed in [Docker](https://www.docker.com/) and [Gunicorn](https://gunicorn.org/).

#### [Docker](https://www.docker.com/) execution

---

Make sure you have docker-composer installed on the system, and the docker daemon is running.
The application can then be easily executed in a docker container. The steps:

> Get the code

```bash
$ git clone https://github.com/Orange-Cyberdefense/grepmarx.git
$ cd grepmarx
```

> Start the app in Docker

```bash
$ sudo docker-compose pull && sudo docker-compose build && sudo docker-compose up -d
```

Visit `http://localhost:5000` in your browser. The app should be up & running.

#### [Gunicorn](https://gunicorn.org/)

---

Gunicorn 'Green Unicorn' is a Python WSGI HTTP Server for UNIX. A supervisor configuration file is provided to start it along with the required Celery worker (used for security scans queuing).

> Install using pip

```bash
$ pip install gunicorn supervisor
```

> Start the app using gunicorn binary

```bash
$ supervisord -c supervisord.conf
```

Visit `http://localhost:8001` in your browser. The app should be up & running.

## Upgrading from the original project

This fork restarted the database migration history: 
If the database was at the last version of the original project (revision `79bd193662ac`, check with
`flask db current`), do:

```bash
$ flask db stamp --purge 0001_baseline
$ # with docker-compose:
$ sudo docker-compose run --rm --entrypoint "flask db stamp --purge 0001_baseline" grepmarx
```

then start grepmarx as usual (it runs `flask db upgrade`). Older databases (any other revision) can't
be upgraded: start from an empty database.

Existing projects, scans and findings are kept. The upgrade also moves each project's files under
`data/projects/` to the layout of this fork (one folder per snapshot and per analysis), so run
`flask db upgrade` from grepmarx's folder, as the Docker entrypoint does: from another folder, the
files are not found and a warning is logged.

## Add rule repositories

In order to run a scan you will need to manually add at least one entry in `Administration/Repository`. Here are a few examples of Semgrep/Opengrep rule repositories which can be used:

- `https://github.com/opengrep/opengrep-rules`: the standard library for Opengrep rules
- `https://github.com/patched-codes/semgrep-rules`: a collection of permissively licensed Semgrep rules
- `https://github.com/trailofbits/semgrep-rules`: semgrep rules developed by Trail of Bits
- `https://github.com/Decurity/semgrep-smart-contracts`: semgrep rules that look for patterns of vulnerabilities in smart contracts
- `https://github.com/0xdea/semgrep-rules`: semgrep rules by 0xdea
- `https://github.com/mindedsecurity/semgrep-rules-android-security`: Semgrep rules derived from the OWASP MASTG specifically for Android applications
- `https://github.com/akabe1/akabe1-semgrep-rules`: collection of akabe1's custom Semgrep rules
- `https://github.com/s0rcy/semgrep-rules`: collection of s0rcy's personal Semgrep rules for security analysis and research

**Make sure you agree & comply with the LICENSE file of the rules repositories you use!**

At this stage, all you have to do is create Rules Packs according to your needs and then launch your scans.

## Build from sources

> Get the code

```bash
$ git clone https://github.com/Orange-Cyberdefense/grepmarx.git
$ cd grepmarx
```

> Install virtualenv modules

```bash
$ virtualenv env
$ source env/bin/activate
```

> Install Python modules

```bash
$ # SQLite Database (Development)
$ pip3 install -r requirements.txt
$ # OR with PostgreSQL connector (Production)
$ # pip install -r requirements-pgsql.txt
```

> Install additionnal requirements

```bash
# Opengrep (SAST engine): statically linked binary from the GitHub releases (opengrep_linux_aarch64 on ARM)
$ sudo curl -fsSL -o /usr/local/bin/opengrep https://github.com/opengrep/opengrep/releases/download/v2.1.0/opengrep_linux_x86
$ sudo chmod 755 /usr/local/bin/opengrep
# Dependency scan requirements (cdxgen)
$ sudo apt install -y npm openjdk-21-jdk maven gradle golang composer
$ sudo npm install -g @cyclonedx/cdxgen@12.9.3
# Application Inspector dependencies
$ sudo apt install -y dotnet-runtime-8.0
```

Make sure nodejs version is between 20.X and 26.X, otherwise cdxgen will fail.

> Build the page scripts

The page scripts are written in TypeScript (`frontend/src/`) and bundled by Vite into
`app/base/static/dist/` (Node.js and npm are only needed for this build):

```bash
$ npm ci
$ npm run build
```

While developing, `npm run watch` rebuilds on every change.

> Download the vulnerability database used by the dependency scan (SCA)

depscan stores its vulnerability database in `VDB_HOME` (default for grepmarx: `data/vdb`, relative to
the directory the application runs from; the Docker images keep it in their data volume). The "app"
scope used by grepmarx (application packages, no OS packages) is a ~3 GB download, ~4.6 GB on disk.
Without a database, the first SCA scan downloads it, which can take a while; it is downloaded again
when older than `VDB_AGE_HOURS` (default 48 hours). To download it beforehand (or from a cron job, to
keep scans from waiting on a refresh):

```bash
$ VDB_HOME=data/vdb depscan-vdb download --scope app
```

SCA scans list the dependencies declared in manifests and lock files without installing them: an
install would run code from the scanned sources (Python packages built from source run their
`setup.py`). Commit lock files (`package-lock.json`, `poetry.lock`...) to get transitive dependencies.

> A Redis server is required to queue security scans. Install the `redis` package with your favorite distro package manager, then:

```bash
$ redis-server
```

> Set the FLASK_APP environment variable

```bash
$ export FLASK_APP=run.py
$ # Set up the DEBUG environment
$ # export FLASK_ENV=development
```

> Create the database schema (and upgrade it after each update of grepmarx)

```bash
$ flask db upgrade
```

Coming from the original Orange Cyberdefense grepmarx? See [Upgrading from the original
project](#upgrading-from-the-original-project).

> Start the celery worker process

Change concurrency for increase the simultaneous scans number

```bash
$ celery -A app.celery_worker.celery worker --pool=prefork --loglevel=info --detach --concurrency=1 -Q scans

```

> Start the application (development mode)

```bash
$ # --host=0.0.0.0 - expose the app on all network interfaces (default 127.0.0.1)
$ # --port=5000    - specify the app port (default 5000)
$ flask run --host=0.0.0.0 --port=5000
```

> Access grepmarx in browser: http://127.0.0.1:5000/

## Tests

The test suite drives the application end to end through Flask's test client: first run, login, rules,
a real opengrep + ApplicationInspector scan of a small sample project, exports and administration. The
real dependency scan (depscan) test needs an already downloaded vulnerability database (`VDB_HOME`, or
`/var/lib/grepmarx/vdb` in the devcontainer) and is skipped otherwise.

```bash
$ pip install -r requirements-dev.txt
$ npm ci                  # frontend toolchain: the suite rebuilds the page scripts when they changed
$ pytest                  # temporary SQLite database
$ pytest --db postgres    # temporary PostgreSQL database (server given by GREPMARX_TEST_PG_URL)
$ pytest --run-network    # also run the tests needing internet access (git clone)
```

Tests run in a temporary working directory with a throwaway database: the `data/` folder and the
application database are never touched. Scan tests are skipped when opengrep or ApplicationInspector
cannot run (see `GREPMARX_OPENGREP` / `GREPMARX_APPLICATION_INSPECTOR`). In the devcontainer, everything
is already installed and `--db postgres` uses the local server.

Two tools compare a git revision with the working tree, for changes that should not alter what users
see: `tools/compare/compare.sh [REV]` diffs the HTML of every page and download, and
`tools/ui-check/ui-check.sh [REV]` loads the pages in headless chromium (JS errors, failed requests,
tables, charts, side-by-side screenshots; needs chromium and Node.js, both in the devcontainer).
For changes with a database migration, `tools/compare/upgrade-check.sh [REV]` fills a database and
`data/` folder with REV, upgrades them with the working tree, then checks the schema and compares
every page of that data as rendered before and after the upgrade.

## Credits & Links

- The web application dashboard is based on [AdminLTE Flask](https://github.com/app-generator/flask-dashboard-adminlte)
- SAST code scanning is powered by the [opengrep](https://opengrep.dev/) engine
- SBOM generation is done with the great [CycloneDX cdxgen](https://github.com/CycloneDX/cdxgen), and SCA is performed using the awesome [OWASP dep-scan](https://github.com/owasp-dep-scan/dep-scan)
- LOC counting is handled by [scc](https://github.com/boyter/scc)
- Features discovery is done using [Application Inspector](https://github.com/microsoft/ApplicationInspector)

<br />

---

Grepmarx - Provided by **[Orange Cyberdefense](https://orangecyberdefense.com)**.
