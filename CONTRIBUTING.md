# Contributing to huntx

This is the human-sized summary of how work gets in. The detailed conventions -
typing, docstrings, the tool discipline, traps we already fell into - are in
[AGENTS.md](AGENTS.md); this page covers the workflow around them.

## Getting set up

```bash
git clone <repo> && cd huntx
pip install -e ".[dev]"          # or: uv pip install -e ".[dev]"
```

When working on the web UI, `cd web && npm run dev` starts vite on 5173 and
proxies the API and MCP to a running `huntx serve`. The production bundle is
built into `src/huntx/web/`. It is generated, not committed: `python -m build`
renders it through `hatch_build.py` and puts it in the wheel, so a built wheel
installs without Node.

## Checks before committing

```bash
ruff check src tests             # has to pass
pytest                           # everything green, and it stays that way
pytest --cov=huntx --cov-report=term-missing
                                 # branch coverage above the floor in pyproject
```

Changed packaging (`pyproject.toml`, entry points, static assets)? Then also
build with `python -m build`, run `twine check dist/*`, install the wheel in a
fresh venv and smoke-test `huntx --version`, `init` and `serve`.

## Writing code

- **Type every function** - annotate parameters and return values with modern
  syntax. The package ships `py.typed`.
- **Docstrings and comments explain why**, not what. A comment that just
  repeats the code should go, or the code should be changed until it says the
  same thing.
- **There is one write dispatch.** Every change to a project store goes
  through `huntx/tools.py`, with role gates and scope enforcement. No other
  path exists.
- **Behavior and its tests move together.** If a contract changes, its test
  changes in the same commit. Many tests are single sentences of
  `docs/METHOD.md` turned into code - keep that link when adding rules.
- Everything committed to the repo is in English. Chat can be in Polish.

## Commits

Use the imperative in the subject and explain *why* in the body: which problem
the change solves and which contract it moves. Several small commits that bring
their tests along are better than one big one.

## Branches and pull requests

- **Branch names** start with their kind and, if there is one, the issue
  number: `feat/3-proxy-mitm`, `fix/...`, `docs/...`, `chore/...`. Keep them
  short-lived, one concern each, deleted after merge.
- **Every branch reaches `main` as a pull request** and is squash-merged, so
  `main` has one commit per concern and the branch's back-and-forth stays out
  of it. Write `Closes #N` in the PR description to link the issue and close it
  on merge.
- **`main` is protected** - no direct pushes and no force-pushes; a pull
  request is the only way in. Delete your branch once it is merged.
- **Merging requires green CI.** The required checks run on every pull request
  and merging is blocked until they pass. On a private free repository branch
  protection is not enforced; it applies once the repository is public.
  Required review from CODEOWNERS will be added when there is a second
  maintainer; nobody can approve their own pull request.
- **GitHub Actions run on every pull request** (`.github/workflows/`): lint,
  the Python suite with its coverage floor, the package build and the web
  build. Releases are driven by tags and run their own checks.
- **Releasing is a separate, deliberate step.** Tags and PyPI uploads are up
  to the maintainer, and merging is not releasing. A `vX.Y.Z` tag triggers a
  GitHub Release and the PyPI publish, and the tag has to match the version in
  the code. Nothing gets published on merge - the green pull request is the
  gate.

## Commit messages

We follow [Conventional Commits](https://www.conventionalcommits.org). Every
change gets a type prefix, whether or not there is an issue, which keeps the
history easy to scan and makes automated release notes possible later.

- **Format:** `type: imperative subject`, roughly 50 characters, no full stop
  at the end. A scope is optional: `type(scope): ...`. Mark a breaking change
  with `type!:` or a `BREAKING CHANGE:` footer.
- **Types:** `feat` (new capability), `fix` (bug fix), `docs`, `refactor` (no
  change in behavior), `perf`, `test`, `build`, `ci`, `chore` (tooling and
  upkeep).
- **Body** (after a blank line, wrapped at about 72) explains *why* and which
  contract changed, not what the diff already shows. A test and the behavior
  it pins belong in the same commit.
- **Link the issue if there is one:** `Closes #N` (or `Fixes #N`) in the pull
  request description - with squash-merge that becomes the commit on `main`.
  No issue means no link; the type prefix still classifies the change.
- **PR titles** follow the same rules, because with squash-merge the title
  becomes the commit on `main` and feeds the release notes.

Good:

    feat: add crypto tool for minting JWT/JWE
    fix: guard an empty scope file
    docs: add architecture diagrams
    refactor: fold the web build into the CI workflow
    chore: bump ruff to 0.8

Not good:

    added crypto tool.     no: missing type, past tense, trailing period
    crypto                 no: missing type, no verb, no context
    fix: bug               no: which bug?
    update engine.py       no: missing type, names a file instead of the change

A complete message:

    feat: add dns_resolve batch tool for the worker

    One call resolves a candidate host list before probing, so enumeration
    stops guessing hostnames one request per turn.

## Left to the maintainer

- Branches and pull requests are how everyone works, but `main` itself, tags
  and every kind of publication (PyPI, releases) are decided explicitly by the
  maintainer.
- Do not copy in third-party source, prompts, table names, log prefixes or
  ports. Borrowing ideas is fine; borrowing expression and identifiers is not.
- Keep secrets out of the repository entirely. Their only home is the global
  `~/.config/huntx/config.toml` (accounts and keys).

## Cutting a release (maintainers)

A release is a git tag. Pushing a tag requires write access, so only
maintainers can make one (a pull request from a fork can never bring a tag
with it).

### Version scheme

Versions are [SemVer](https://semver.org) written so they are also valid
[PEP 440](https://peps.python.org/pep-0440/):

| Stage | `__version__` / tag | PyPI shows |
|---|---|---|
| beta | `1.0.0-beta.1`, `1.0.0-beta.2`, ... | `1.0.0b1` (pre-release) |
| release candidate | `1.0.0-rc.1`, ... | `1.0.0rc1` (pre-release) |
| stable | `1.0.0` | `1.0.0` |

The hyphen is load-bearing: the release workflow marks any tag containing `-`
as a GitHub pre-release and keeps the `latest` image tag off it, and the image
tag needs a SemVer string. The Python spelling (`1.0.0b1`) has no hyphen and
would ship as a stable release, so it is never used. `pip install huntx` skips
pre-releases; `pip install --pre huntx` takes them.

### Steps

1. Raise `__version__` in `src/huntx/__init__.py` (its only source) and merge
   that through an ordinary PR.
2. Tag the merge commit and push the tag:
   ```
   git tag -s v1.0.0-beta.1 -m "v1.0.0-beta.1"
   git push origin v1.0.0-beta.1
   ```
3. On the tag, `.github/workflows/release.yml` verifies it matches
   `__version__`, runs the suite, builds the wheel and sdist, uploads them to
   PyPI with Trusted Publishing (the `pypi` environment), and creates a GitHub
   Release with notes grouped according to `.github/release.yml`. Release tags
   are protected: once pushed, a `v*` tag cannot be moved or deleted, and PyPI
   never accepts the same version twice - a botched release is fixed with the
   next number.
