# UFW Agent Guidance

## Project and Risk Model

`ufw` manages the firewall of a Linux host with `iptables`. It is written in
Python (3.8 or later) and POSIX shell. It runs as root, and `ufw-init` starts
the firewall at boot. A defect can leave a host open, lock out an administrator
who uses SSH, or lose saved rules.

Work from the repository root. Preserve command behavior and output, the format
of the rules files, and unrelated user changes. Keep changes narrow.

`src/` is the Python package `ufw` and also has the boot scripts. `conf/` has
the files that are installed in `/etc`. `tests.old/` is an archive that CI still
runs: add new tests to `tests/`.

## Task Scope and Autonomy

* Answer, explain, review, diagnose, and plan requests authorize inspection,
  non-destructive checks, and reporting only.
* Change, build, and fix requests authorize in-scope local changes and relevant
  non-destructive checks.
* Decide routine details independently; ask only when material interpretations
  would change the outcome.
* Require explicit authorization for root commands outside a disposable VM,
  destructive actions, external writes, new dependencies, or material scope
  expansion.
* Complete the requested scope without silently changing it. Report older
  defects that you find, but do not fix them in the same change.

## Agent Environment

* Activate `.venv.ai` in each new shell: `. ./.venv.ai/bin/activate`. Without
  it, `make style-check` and `make syntax-check` pass without a check.
* If `.venv.ai` is absent or unusable, recreate it, and no other virtual
  environment, with `python3 -m venv --clear ./.venv.ai` and
  `./.venv.ai/bin/pip install -r ./requirements.txt -e .`.
* Create temporary files with `mktemp /tmp/ai-agent-XXXXXX` and directories
  with `mktemp -d /tmp/ai-agent-XXXXXX`. Clean up only these exact paths.

## Firewall and Security Requirements

These rules override convenience. Get explicit direction before you weaken one.

### Firewall State and Files

* With the firewall enabled, `ufw` must report success only when the running
  firewall has the change, or say that it skipped the reload. When a start or a
  reload fails, it must exit with an error and leave `ENABLED` as it was.
* Support `iptables-legacy` and `iptables-nft`. Use `-w` with each `iptables`,
  `ip6tables`, and restore command, so that it waits for the xtables lock.
* Make each change work for IPv4 and IPv6.
* With `IPV6=no`, the firewall must accept IPv6 only on loopback, and only
  `ufw reset` may change `user6.rules` (see `doc/ufw.8`).
* Do not use optional kernel features in `conf/`. These files must load on old
  kernels, and `ufw` detects optional features at run time.
* Leave the rules of other programs alone, except where `doc/ufw-framework.8`
  says otherwise (`MANAGE_BUILTINS=yes`, `IPV6=no`, `flush-all`). Do not add
  code that verifies or repairs loaded rules that another program changed.
* Update rules and configuration files with `open_files()`, `write_to_file()`,
  and `close_files()`, which replace a file atomically.
* `main_ufw()` takes the lock before it reads these files, except with
  `--dry-run`. Keep this order, and do not continue without the lock.

### Commands and Input

* Run commands with `cmd()` or `cmd_pipe()` and an argument list. Do not use
  `shell=True`, `os.system`, `eval`, `exec`, or `pickle`.
* Treat arguments, environment variables, application profiles, rules files,
  and command output as untrusted. Validate with strict allow-lists and
  existing helpers, and reject a bad value instead of repairing it.
* The boot scripts source `/etc/default/ufw` and `/etc/ufw/ufw.conf` as root.
  Write only validated values to them.

## Code Conventions

* Follow Black formatting and the existing project style. Avoid unrelated
  formatting, typing, dependency, or refactoring churn.
* Python and shell source outside `tests/` must contain ASCII only. Tests may
  use non-ASCII text only when required to test that behavior.
* Keep code compatible with Python 3.8. Annotate the arguments and the return
  value of each function in `src/`.
* Keep the boot scripts compatible with POSIX `sh`, and quote expansions.
* Put messages for users in `tr()` and format them outside of it:
  `tr("Couldn't stat '%s'") % (path)`.
* Use only the Python standard library at run time. Pin development
  dependencies in `requirements.txt` for each Python version that CI tests.
* Other programs import the `ufw` modules. Before you remove a public interface,
  deprecate it with `DEPRECATIONS` and `deprecated()`.
* Comments must explain non-obvious reasons or security assumptions.
* Use inclusive terms. CI checks all files with `language-checker`.

## Documentation and Commits

* Describe each notable change in the top entry of `ChangeLog`. Update
  `doc/*.8` and `README.md` when they describe the changed behavior.
* Put a fix, its tests, and its `ChangeLog` text in one commit. Put separate
  topics on separate branches.
* Use Conventional Commits titles, which CI checks, and name the Launchpad bug:
  `fix: wait for the xtables lock (LP: #1911637)`.

## Test Design

* Use `tests/unit` for functions and error paths. Use `tests/functional` for
  `ufw` commands and the files that they write, with a fake `iptables`. Use
  `tests/e2e` for behavior that depends on root, the kernel, the real
  `iptables`, or the boot scripts.
* Exercise public behavior with real data structures and temporary files. Mock
  only external processes, the network, and I/O failures.
* Assert exact output, exit status, and file contents. Cover error paths,
  malformed input, IPv4 and IPv6, and `IPV6=no`.
* When a change of the output is intended, run the functional test with
  `UFW_TEST_UPDATE=1` to update its transcript. Then review the diff.
* Tests must be deterministic and must not leave files or rules behind.
* Add a regression test for each bug fix. Keep the reported coverage of
  `src/*.py` at 100 percent, and report a statement that no test can reach.
  The report leaves out code marked `pragma: no cover`: report a change there
  as untested, unless a test runs it.

## Validation

Run the smallest validation sequence that covers the change:

1. Focused test file: `python3 ./tests/unit/runner.py test_util.py` or
   `python3 ./tests/functional/runner.py test_good.py`. Most tests need the
   runner and do not work with `python3 -m unittest`.
2. Full suite: `make test`
3. Coverage: `make coverage`, then `make coverage-report`. This passes at 80
   percent or more: read the total and the missing lines.
4. Type analysis: `pyright`
5. Style and lint: `make style-check` (`make style-fix` reformats), then
   `make syntax-check`
6. Changed man pages: `make man-check`. Changed `snap-files/bin/srv`:
   `make snap-test`. No test runs the other files in `snap-files/`: report a
   change there as untested.
7. Wording of every change: `make inclusivity-check`. If `language-checker` is
   not installed, this passes without a check: report that it did not run.

For documentation or instructions only, steps 6 and 7, `git diff --check`, and
ASCII validation are sufficient.

Do not run `make` targets at the same time in one checkout: the checks delete
`./tmp` and the coverage data. Redirect long output to temporary files, then
inspect only the exit status and targeted excerpts. Report checks that fail or
cannot run, and do not weaken checks to obtain a passing result.

## End-to-End Test Safety

The e2e tests change the firewall of the running kernel. Run them only as root
in a disposable VM, never on a normal or shared host:
`sudo UFW_E2E=1 make e2e`. They are required when the boot scripts, `conf/`, or
the `iptables` commands change. If no VM is available, report that they did not
run.

## Communication

* Use ASD-STE100 Simplified Technical English, Issue 9, as the reference
  standard for all authored prose, including agent messages, review findings,
  summaries, issue content, and pull request content. In practice: short
  sentences (approximately 20 words or fewer), active voice, one meaning per
  word, no idioms, no metaphors or other figurative language. Use a necessary
  technical term even when the STE dictionary does not contain it.
  Documentation and commit messages can use the style of the existing text
  instead, but must always be concise and clear.
* Use a neutral, direct tone. Lead with findings and omit generic praise,
  reassurance, and filler.
* While you work, report material findings, changes of scope, and the start of
  a slow step, in one or two sentences each.
* Present facts. Before you state a claim, check it against the code, a test
  run, or a primary source. This includes a claim from a document or an earlier
  message. Give the evidence, and do not claim more than it shows. If you cannot
  check a claim, say so, and give a confidence level (high, medium, or low) and
  the reason.
* Say so when the evidence contradicts the user or your own earlier statement.
* Match the response length to the findings. Preserve evidence, caveats, and
  gaps; omit repeated summaries. Keep code excerpts short.
