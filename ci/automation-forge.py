#!/usr/bin/env python3
"""Publish one update PR or maintain one monitoring issue on the owning forge."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, build_opener, HTTPRedirectHandler

sys.dont_write_bytecode = True  # see release-channel.py
ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('channel', ROOT / 'ci/release-channel.py')
channel = importlib.util.module_from_spec(spec)
spec.loader.exec_module(channel)
ACTIVE_PHASE = 'startup'


def phase(label):
    global ACTIVE_PHASE
    if not re.fullmatch(r'[a-z0-9-]+', label):
        raise ValueError('Invalid automation phase')
    ACTIVE_PHASE = label
    print('Repository automation phase: ' + label, flush=True)


def failure_detail(error):
    if isinstance(error, HTTPError):
        error.close()
        kind = ('authorization' if error.code in {401, 403} else
                'missing-input-or-output' if error.code == 404 else
                'rate-limit' if error.code == 429 else
                'transport' if 500 <= error.code <= 599 else 'http-failure')
        detail = kind + ' (HTTP ' + str(error.code) + ')'
        if error.code == 404 and ACTIVE_PHASE.startswith(('find-', 'read-', 'create-', 'update-')):
            # Forgejo answers 404 to a restricted account with no collaborator row.
            detail += (' - if the repository exists, the UPDATE_TOKEN account has no access to it; '
                       'the owner can grant it with dave-fork-ci ci/ensure-updater-access.py')
        return detail
    if isinstance(error, URLError):
        return 'transport'
    if isinstance(error, channel.CommandFailure):
        return str(error)
    kind = channel.failure_category(str(error))
    return 'validation-failed' if kind == 'command-failed' else kind


# Idempotent reads are retried after transport failures; writes are never retried.
API_RETRY_DELAYS = (5, 20)
API_RETRY_STATUS = {502, 503, 504}


def transient_api_failure(error):
    if isinstance(error, HTTPError):
        return error.code in API_RETRY_STATUS
    return isinstance(error, (URLError, socket.timeout, TimeoutError, ConnectionError))


def api(rules, method, endpoint, data=None, *, token=None):
    delays = iter(API_RETRY_DELAYS if method == 'GET' else ())
    while True:
        try:
            return api_once(rules, method, endpoint, data, token=token)
        except (HTTPError, URLError, OSError) as error:
            delay = next(delays, None)
            if delay is None or not transient_api_failure(error):
                raise
            if isinstance(error, HTTPError):
                error.close()
            print('Retrying ' + method + ' after a transient API failure in ' + str(delay) + 's', file=sys.stderr, flush=True)
            time.sleep(delay)


def api_once(rules, method, endpoint, data=None, *, token=None):
    origin = 'https://api.github.com' if rules['forge'] == 'github' else 'https://git.monke.fail/api/v1'
    token = os.environ.get('AUTOMATION_TOKEN', '') if token is None else token
    if not token:
        raise ValueError('Missing repository automation token')
    class NoRedirect(HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            raise ValueError('API redirect refused')
    request = Request(origin + endpoint, method=method,
                      data=None if data is None else json.dumps(data).encode(),
                      headers={'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json',
                               'Accept': 'application/json', 'User-Agent': 'release-automation'})
    with build_opener(NoRedirect()).open(request, timeout=60) as response:
        payload = response.read()
        return json.loads(payload) if payload else None


def attribution(rules):
    if rules['forge'] != 'forgejo':
        return ''
    phase('read-poster-identity')
    account = api(rules, 'GET', '/user')['login']
    return ('**Posted by:** `Forgejo Actions` · **Content:** `none (no model used)` · '
            '**Model:** `none (no model used)` · **Account:** `' + account +
            '` · **Evidence:** `none (no model used)` · **Role:** `report`\n\n')


def report(rules):
    phase('read-monitor-report')
    value = json.loads((Path(os.environ['RUNNER_TEMP']) / 'version-monitor.json').read_text())
    marker = '<!-- release-version-monitor -->'
    body = attribution(rules) + 'Scheduled manual source/version monitoring. Candidates require review; '
    body += 'checks with errors and unclassified files are not considered current.\n\n'
    body += '```json\n' + json.dumps(value, indent=2) + '\n```\n\n' + marker
    prefix = '/repos/' + rules['repository']
    try:
        phase('find-monitor-issue')
        issues = api(rules, 'GET', prefix + '/issues?state=open&limit=100&per_page=100')
        existing = next((i for i in issues if marker in (i.get('body') or '') and not i.get('pull_request')), None)
        if existing:
            phase('update-monitor-issue')
            api(rules, 'PATCH', prefix + '/issues/' + str(existing['number']), {'body': body})
        else:
            phase('create-monitor-issue')
            api(rules, 'POST', prefix + '/issues', {'title': 'Manual package and file version monitoring', 'body': body})
    except HTTPError as error:
        if error.code != 410:
            raise
        error.close()
        print('Issues are disabled on ' + rules['repository'] + '; skipping monitoring issue update')
        return
    print('Updated the repository version-monitoring issue')


DEFAULT_PR_CHECKS = 'pr-checks.yml'


def pr_checks_workflow(rules):
    """The workflow whose `test` job is the required check, unless the policy names another."""
    workflow = rules.get('testWorkflow', DEFAULT_PR_CHECKS)
    if not isinstance(workflow, str) or not re.fullmatch(r'[A-Za-z0-9_-]+[.]ya?ml', workflow):
        raise ValueError('Invalid test workflow')
    return workflow
INPUT_MARKER = '<!-- tracked-input-update -->'
INPUT_FILES = ('flake.nix', 'flake.lock', 'nix/forks.json')
# One long-lived branch and PR per repository, updated in place. Older releases
# named a new branch after every pin set; those PRs are still recognised so the
# first run on this version can close them.
INPUT_BRANCH = 'automation/input-updates'
LEGACY_INPUT_PREFIX = 'automation/input-updates-'
INPUT_COMMIT = ['-c', 'user.name=Input updater', '-c', 'user.email=input-updater@monke.fail']
# A push restarts the PR's checks. Leave a candidate whose checks are still
# running, so a slow check queue cannot cancel every candidate in turn, unless
# its checks have been pending for longer than this.
PENDING_GRACE_SECONDS = 12 * 3600


def input_pr(rules, pr):
    ref = pr.get('head', {}).get('ref', '')
    return (INPUT_MARKER in (pr.get('body') or '')
            and pr.get('base', {}).get('ref') == rules['branch']
            and (ref == INPUT_BRANCH or ref.startswith(LEGACY_INPUT_PREFIX))
            and pr.get('head', {}).get('repo', {}).get('full_name', '').lower() == rules['repository'].lower())


# Conclusions of a run that checked nothing, so it is not the head's check.
NEVER_RAN = {'cancelled', 'skipped', 'startup_failure', 'stale', 'action_required'}


def required_status_checks(rules):
    """Further required contexts, each a job of the same name in one workflow."""
    checks = rules.get('requiredStatusChecks', [])
    for check in checks:
        if (not re.fullmatch(r'[A-Za-z0-9_-]+', check.get('context', ''))
                or not re.fullmatch(r'[A-Za-z0-9_-]+[.]ya?ml', check.get('workflow', ''))):
            raise ValueError('Invalid required status check')
    return [(check['context'], check['workflow']) for check in checks]


RESTART_NOTE = 'Pushed again because the required checks had not started.'


def needs_fresh_push(rules, prefix, head, branch):
    """Whether unchanged pins need one more push to get their checks. Never more than one."""
    if not rules.get('updaterApp') or RESTART_NOTE in channel.run('git', 'show', '-s', '--format=%B', head):
        return False
    return not pull_request_checks_started(rules, prefix, head, branch)


def runs_on_pull_request(workflow):
    path = channel.ROOT / '.github/workflows' / workflow
    return path.is_file() and re.search(r"""^  pull_request:|^['"]?on['"]?:[^#\n]*\bpull_request\b""",
                                        path.read_text(), re.MULTILINE) is not None


def pull_request_checks_started(rules, prefix, head, branch):
    """False when a required workflow has no pull_request run, or only an unapproved or cancelled one."""
    token = os.environ.get('AUTOMATION_STATUS_TOKEN')
    if not token:
        raise ValueError('Missing GitHub Actions token')
    for workflow in dict.fromkeys([pr_checks_workflow(rules), *(workflow for _, workflow in required_status_checks(rules))]):
        runs = api(rules, 'GET', prefix + '/actions/workflows/' + workflow + '/runs?head_sha=' + head
                   + '&branch=' + quote(branch, safe='') + '&event=pull_request&per_page=20', token=token).get('workflow_runs') or []
        newest = max(runs, key=lambda run: run['id'], default=None)
        if not newest or newest.get('conclusion') in NEVER_RAN:
            return False
    return True


def dispatch_input_checks(rules, prefix, pr):
    if rules['forge'] != 'github':
        return
    branch, sha = pr['head']['ref'], pr['head']['sha']
    required = [workflow for _, workflow in required_status_checks(rules)]
    configured = list(dict.fromkeys([*rules.get('inputCheckWorkflows', []), *required]))
    pr_workflow = pr_checks_workflow(rules)
    workflows = configured + ([] if pr_workflow in configured else [pr_workflow])
    auth = {}
    if rules.get('updaterApp'):
        # The updater App's pushes start pull_request workflows without approval,
        # and those runs satisfy the ruleset themselves. Dispatch only the checks
        # that have no pull_request trigger, with the job token: the App itself
        # holds no Actions permission.
        workflows = [workflow for workflow in configured if not runs_on_pull_request(workflow)]
        token = os.environ.get('AUTOMATION_STATUS_TOKEN')
        if workflows and not token:
            raise ValueError('Missing GitHub Actions token')
        auth = {'token': token}
    # Without the App, a bot-authored pull_request run requires approval. Dispatch
    # the same checks on the exact update branch without waiting for that approval.
    pr_checks = False
    for workflow in workflows:
        if not re.fullmatch(r'[A-Za-z0-9_-]+[.]ya?ml', workflow):
            raise ValueError('Invalid input check workflow')
        endpoint = prefix + '/actions/workflows/' + workflow
        # A bot PR's unapproved pull_request run has run nothing; only a dispatched
        # run of these two counts as their checks.
        own_runs = workflow in {pr_workflow, 'package-updates.yml', *required}
        runs_endpoint = (endpoint + '/runs?head_sha=' + sha + '&per_page=20&branch=' + quote(branch, safe='')
                         + ('&event=workflow_dispatch' if own_runs else ''))
        try:
            delays = iter(API_RETRY_DELAYS)
            while True:
                runs = api(rules, 'GET', runs_endpoint, **auth).get('workflow_runs') or []
                newest = max(runs, key=lambda run: run['id'], default=None)
                if newest and newest.get('conclusion') not in NEVER_RAN:
                    break
                phase('dispatch-input-checks')
                try:
                    api(rules, 'POST', endpoint + '/dispatches', {'ref': branch}, **auth)
                    break
                except (HTTPError, URLError, OSError) as error:
                    delay = next(delays, None)
                    if delay is None or not transient_api_failure(error):
                        raise
                    if isinstance(error, HTTPError):
                        error.close()
                    print('Retrying dispatch after a transient API failure in ' + str(delay) + 's',
                          file=sys.stderr, flush=True)
                    time.sleep(delay)
            if workflow == pr_workflow and not rules.get('updaterApp'):
                pr_checks = True
        except HTTPError as error:
            error.close()
            # The implicit PR checks workflow may not be dispatchable on older installs.
            if workflow in configured or error.code not in (404, 422):
                raise
            print('PR checks workflow cannot be dispatched; update the installed automation')
    return pr_checks


def publish_input_status(rules, prefix, number, head, *, timeout=1800):
    # A dispatched check run is not a PR check for branch rulesets. Bridge each
    # reviewed workflow's result using the Actions token that owns the context.
    token = os.environ.get('AUTOMATION_STATUS_TOKEN')
    if not token:
        raise ValueError('Missing GitHub Actions status token')

    def post(context, state, description, run=None):
        live = api(rules, 'GET', prefix + '/pulls/' + str(number))
        if (live.get('state') != 'open' or not input_pr(rules, live)
                or live.get('head', {}).get('sha') != head):
            return False
        phase('publish-input-check')
        data = {'context': context, 'state': state, 'description': description}
        if run:
            data['target_url'] = 'https://github.com/' + rules['repository'] + '/actions/runs/' + str(run['id'])
        api(rules, 'POST', prefix + '/statuses/' + head, data, token=token)
        return True

    def reject(context, message, run=None):
        # An earlier success on this head must not outlive a newer result.
        post(context, 'failure', 'Not passed on the exact input update head', run)
        raise ValueError(message)

    for context, workflow in [('test', pr_checks_workflow(rules)), *required_status_checks(rules)]:
        phase('wait-input-check')
        endpoint = (prefix + '/actions/workflows/' + workflow + '/runs?head_sha=' + head
                    + '&event=workflow_dispatch&branch=' + INPUT_BRANCH + '&per_page=20')

        def newest_run():
            runs = api(rules, 'GET', endpoint)['workflow_runs']
            return max((run for run in runs if run.get('head_sha') == head
                        and run.get('head_branch') == INPUT_BRANCH
                        and run.get('event') == 'workflow_dispatch'), key=lambda run: run['id'], default=None)

        deadline, waiting = time.monotonic() + timeout, False
        while True:
            # Only the newest run counts. A cancelled one is waited out in case its
            # replacement is not listed yet; it never falls back to an older run.
            run = newest_run()
            if run and run.get('status') == 'completed' and run.get('conclusion') not in NEVER_RAN:
                break
            if time.monotonic() >= deadline:
                reject(context, 'Timed out waiting for the input update ' + context, run)
            if not waiting:
                # Replaces any earlier success on this head while the newer run decides.
                waiting = post(context, 'pending', 'Waiting for the newest run', run)
            time.sleep(20)
        if run.get('conclusion') != 'success':
            reject(context, 'The input update check workflow did not pass: ' + context, run)
        # Read the jobs of the attempt just judged, not of a rerun started since.
        jobs = api(rules, 'GET', prefix + '/actions/runs/' + str(run['id']) + '/attempts/'
                   + str(run['run_attempt']) + '/jobs?per_page=100')['jobs']
        passed = [job for job in jobs if job.get('name') == context and job.get('head_sha') == head]
        # A skipped or missing job ran nothing and is never reported as success.
        if len(passed) != 1 or passed[0].get('conclusion') != 'success':
            reject(context, 'The ' + context + ' job did not pass on the input update head', run)
        latest = newest_run()
        if (not latest or latest['id'] != run['id'] or latest.get('status') != 'completed'
                or latest.get('run_attempt') != run['run_attempt']):
            reject(context, 'The ' + context + ' check was started again while it was being read', run)
        if not post(context, 'success', 'Passed on the exact input update head', run):
            return


def open_input_prs(rules, prefix):
    result, seen, page = [], set(), 1
    while True:
        batch = api(rules, 'GET', prefix + '/pulls?state=open&limit=100&per_page=100&page=' + str(page))
        if (not isinstance(batch, list) or len({p['number'] for p in batch}) != len(batch)
                or any(p['number'] in seen for p in batch)):
            raise ValueError('Incomplete open PR pagination')
        result.extend(batch)
        seen.update(p['number'] for p in batch)
        if len(batch) < 100:
            return result
        page += 1


def input_branch_is_pin_only(base, head):
    """Check the complete branch diff, including code within flake.nix."""
    ancestor = channel.run('git', 'merge-base', base, head)
    names = channel.run('git', 'diff', '--no-renames', '--name-only', ancestor, head).splitlines()
    if any(name not in INPUT_FILES for name in names):
        return False
    def contents(revision, path):
        result = subprocess.run(['git', 'show', revision + ':' + path], cwd=channel.ROOT,
                                capture_output=True, check=True)
        return result.stdout
    try:
        if 'flake.nix' in names or 'nix/forks.json' in names:
            policy = json.loads(contents(ancestor, 'ci/tracking-inputs.json'))
        if 'flake.nix' in names:
            updater = load_updater()
            def normalized(revision):
                text = contents(revision, 'flake.nix').decode('utf-8')
                for name in sorted(policy['inputs']):
                    match = updater.url_match(text, name)
                    if any(marker in match.group(1) for marker in ('${', '\\', '\n', '\r')):
                        raise ValueError('Preserving nonliteral input URL')
                    text = text[:match.start(1)] + '<tracked-pin>' + text[match.end(1):]
                return text
            if normalized(ancestor) != normalized(head):
                return False
        if 'flake.lock' in names:
            json.loads(contents(head, 'flake.lock'))
        if 'nix/forks.json' in names:
            def inventory(revision):
                records = json.loads(contents(revision, 'nix/forks.json'))
                for name, record in records.items():
                    if name in policy['inputs'] and 'revision' in record:
                        record['revision'] = '<tracked-pin>'
                return records
            if inventory(ancestor) != inventory(head):
                return False
    except (channel.CommandFailure, subprocess.CalledProcessError, ValueError, KeyError, TypeError):
        return False
    return True


def consolidate_input_prs(rules, prefix, prs, current, replacement_head):
    for pr in prs:
        if pr['number'] == current['number'] or not input_pr(rules, pr):
            continue
        old_head = pr.get('head', {}).get('sha', '')
        if not re.fullmatch(r'[a-f0-9]{40}', old_head):
            continue
        files = api(rules, 'GET', prefix + '/pulls/' + str(pr['number']) + '/files?limit=100&per_page=100')
        if not files or len(files) >= 100 or any(f['filename'] not in INPUT_FILES or f.get('previous_filename')
                                                    or f.get('status') in ('renamed', 'removed') for f in files):
            print('Preserving update PR with additional changes: ' + str(pr['number']))
            continue
        equivalent = True
        for file in files:
            try:
                old = api(rules, 'GET', prefix + '/contents/' + file['filename'] + '?ref=' + old_head)
                new = api(rules, 'GET', prefix + '/contents/' + file['filename'] + '?ref=' + replacement_head)
            except HTTPError as error:
                if error.code != 404:
                    raise
                error.close()
                equivalent = False
                break
            if (not isinstance(old, dict) or not isinstance(new, dict)
                    or old.get('type') != 'file' or new.get('type') != 'file'
                    or not re.fullmatch(r'[a-f0-9]{40}', old.get('sha', ''))
                    or old['sha'] != new.get('sha')):
                equivalent = False
                break
        if not equivalent:
            print('Preserving update PR whose pins are not proven in the replacement: ' + str(pr['number']))
            continue
        live = api(rules, 'GET', prefix + '/pulls/' + str(pr['number']))
        if (live.get('state') != 'open' or not input_pr(rules, live)
                or live.get('head', {}).get('sha') != old_head
                or live.get('base', {}).get('sha') != pr.get('base', {}).get('sha')):
            print('Preserving update PR that changed during verification: ' + str(pr['number']))
            continue
        replacement = api(rules, 'GET', prefix + '/pulls/' + str(current['number']))
        if (replacement.get('state') != 'open' or not input_pr(rules, replacement)
                or replacement.get('head', {}).get('sha') != replacement_head):
            print('Preserving update PR because its replacement changed: ' + str(pr['number']))
            continue
        phase('close-superseded-input-pr')
        api(rules, 'PATCH', prefix + '/pulls/' + str(pr['number']), {'state': 'closed'})


def remote_input_head(rules, env):
    """The update branch's current revision, fetched for use as a parent, or None."""
    phase('read-input-branch')
    listed = channel.run('git', '-c', 'credential.helper=', 'ls-remote', rules['remote'],
                         'refs/heads/' + INPUT_BRANCH, env=env)
    if not listed:
        return None
    phase('fetch-input-branch')
    channel.run('git', '-c', 'credential.helper=', 'fetch', '-q', '--no-tags', rules['remote'],
                'refs/heads/' + INPUT_BRANCH, env=env)
    head = channel.run('git', 'rev-parse', 'FETCH_HEAD^{commit}')
    if not re.fullmatch(r'[0-9a-f]{40}', head):
        raise ValueError('Invalid update branch revision')
    return head


def proposes_staged_pins(head):
    return not channel.run('git', 'diff', '--cached', '--name-only', head, '--', *INPUT_FILES)


def checks_still_running(rules, prefix, head):
    if rules['forge'] != 'forgejo':
        return False
    phase('read-input-checks')
    state = (api(rules, 'GET', prefix + '/commits/' + head + '/status') or {}).get('state')
    age = time.time() - int(channel.run('git', 'show', '-s', '--format=%ct', head))
    return state == 'pending' and age < PENDING_GRACE_SECONDS


def schedule_input_merge(rules, prefix, pr):
    # Forgejo only; the GitHub REST API has no auto-merge. Pin-only changes still
    # have to pass the required PR checks, and channel promotion still gates hosts.
    if rules['forge'] != 'forgejo' or rules.get('inputAutoMerge') is False:
        return
    phase('schedule-input-merge')
    try:
        api(rules, 'POST', prefix + '/pulls/' + str(pr['number']) + '/merge',
            {'Do': 'squash', 'merge_when_checks_succeed': True, 'delete_branch_after_merge': True})
    except HTTPError as error:
        error.close()
        if error.code == 409:
            return  # already scheduled
        if error.code == 405:
            print('Automatic merge is not allowed for update PR ' + str(pr['number']) + '; it awaits review')
            return
        raise
    print('Update PR ' + str(pr['number']) + ' merges when its required checks pass')


def export_inputs(output):
    """Write the resolved pins as data, for a publisher that evaluates nothing."""
    phase('export-input-pins')
    names = channel.run('git', 'diff', '--name-only', '--', *INPUT_FILES).splitlines()
    Path(output).write_text(json.dumps({'base': channel.run('git', 'rev-parse', 'HEAD^{commit}'),
                                        'files': {name: (channel.ROOT / name).read_text() for name in names}}))
    if os.environ.get('GITHUB_OUTPUT'):
        with open(os.environ['GITHUB_OUTPUT'], 'a') as stream:
            stream.write('changed=' + ('true' if names else 'false') + '\n')


def apply_input_proposal(path):
    """Apply another job's pins to this clean checkout, refusing anything but pin changes."""
    phase('verify-input-proposal')
    path = Path(path)
    if path.is_symlink() or path.stat().st_size > 8 * 1024 * 1024:
        raise ValueError('Invalid input proposal')
    proposal = json.loads(path.read_text())
    if not isinstance(proposal, dict) or set(proposal) != {'base', 'files'} or not isinstance(proposal['files'], dict):
        raise ValueError('Invalid input proposal')
    base, files = channel.run('git', 'rev-parse', 'HEAD^{commit}'), proposal['files']
    if proposal['base'] != base or channel.run('git', 'status', '--porcelain', '--untracked-files=no'):
        raise ValueError('The input proposal is for another revision')
    for name, text in files.items():
        target = channel.ROOT / name
        if name not in INPUT_FILES or not isinstance(text, str) or target.is_symlink() or not target.is_file():
            raise ValueError('The input proposal changes more than pins')
    if not files:
        return
    for name, text in files.items():
        (channel.ROOT / name).write_text(text)
    channel.run('git', 'add', '--', *files)
    candidate = channel.run('git', *INPUT_COMMIT, 'commit-tree', channel.run('git', 'write-tree'), '-p', base, '-m', 'candidate')
    channel.run('git', 'reset', '-q')
    if not input_branch_is_pin_only(base, candidate):
        raise ValueError('The input proposal changes more than pins')
    verify_lock_pins(base)


def load_updater():
    spec = importlib.util.spec_from_file_location('pin_updater', Path(__file__).with_name('update-inputs.py'))
    updater = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(updater)
    return updater


def verify_lock_pins(base):
    """The applied lock moves tracked inputs to new revisions of the same sources, as flake.nix declares.

    Transitive inputs belong to each upstream and may change; the PR's own checks evaluate them."""
    def show(name):
        return channel.run('git', 'show', base + ':' + name)
    updater = load_updater()
    tracked = json.loads(show('ci/tracking-inputs.json'))['inputs']
    before, after = json.loads(show('flake.lock')), json.loads((channel.ROOT / 'flake.lock').read_text())
    flake = (channel.ROOT / 'flake.nix').read_text()
    try:
        if set(after) != set(before) or any(after[key] != before[key] for key in ('version', 'root')):
            raise ValueError
        old_inputs, new_inputs = (lock['nodes'][lock['root']]['inputs'] for lock in (before, after))
        if set(old_inputs) != set(new_inputs):
            raise ValueError
        for name in old_inputs:
            if not isinstance(old_inputs[name], str) or not isinstance(new_inputs[name], str):
                if old_inputs[name] != new_inputs[name]:
                    raise ValueError
                continue
            old, new = before['nodes'][old_inputs[name]], after['nodes'][new_inputs[name]]
            if name not in tracked:
                if old != new:
                    raise ValueError
                continue
            moving = {'rev', 'narHash', 'lastModified', 'revCount', 'ref'}
            if ({k: v for k, v in old['locked'].items() if k not in moving}
                    != {k: v for k, v in new['locked'].items() if k not in moving}
                    or old.get('flake') != new.get('flake')):
                raise ValueError
            url = updater.pin_url(new['locked'])
            if url is not None and updater.url_match(flake, name).group(1) != url:
                raise ValueError
            # The follows edges are declared in flake.nix, which this update cannot
            # change. If an upstream drops such an input, a person updates flake.nix.
            edges = new.get('inputs', {})
            if any(isinstance(edge, list) and edges.get(key) != edge
                   for key, edge in old.get('inputs', {}).items()):
                raise ValueError
        for key, node in after['nodes'].items():
            if key != after['root'] and node['locked'].get('type') != 'path' and not re.fullmatch(
                    r'sha256-[A-Za-z0-9+/]{43}=', node['locked']['narHash']):
                raise ValueError
    except (ValueError, KeyError, TypeError, AttributeError):
        raise ValueError('The proposed lock file changes more than tracked pins') from None


def verify_input_proposal(path):
    """Check a proposal without publishing it, and leave the checkout clean."""
    apply_input_proposal(path)
    channel.run('git', 'reset', '-q', '--hard')


def inputs(rules):
    phase('inspect-input-diff')
    changed = channel.run('git', 'diff', '--name-only', '--', *INPUT_FILES)
    if not changed:
        print('Tracked inputs are unchanged')
        return
    names = changed.splitlines()
    phase('stage-input-pins')
    channel.run('git', 'add', '--', *names)
    tree = channel.run('git', 'write-tree')
    base = channel.run('git', 'rev-parse', 'HEAD^{commit}')
    prefix = '/repos/' + rules['repository']
    phase('find-existing-input-pr')
    prs = open_input_prs(rules, prefix)
    current = next((p for p in prs if p.get('head', {}).get('ref') == INPUT_BRANCH and input_pr(rules, p)), None)
    with channel.tempfile.TemporaryDirectory(prefix='input-push-') as directory:
        with channel.build_environment(dict(os.environ, CHANNEL_TOKEN=os.environ['AUTOMATION_TOKEN'])):
            env = channel.git_env(directory)
            head = remote_input_head(rules, env)
            if head and not input_branch_is_pin_only(base, head):
                raise ValueError('Preserving input branch with additional or unverified edits')
            if current:
                live = api(rules, 'GET', prefix + '/pulls/' + str(current['number']))
                if (live.get('state') != 'open' or not input_pr(rules, live)
                        or live.get('head', {}).get('sha') != head):
                    raise ValueError('Preserving input PR whose head changed during verification')
            # An update PR from before the App, or one whose runs were cancelled, gets
            # its checks from a fresh push of the same pins on the current base.
            same_pins = bool(head and proposes_staged_pins(head))
            restart = same_pins and bool(current) and needs_fresh_push(rules, prefix, head, INPUT_BRANCH)
            if same_pins and not restart:
                print('The update PR already proposes these pins')
            elif current and head and checks_still_running(rules, prefix, head):
                print('Leaving update PR ' + str(current['number']) + ' to finish its checks')
            else:
                # The proposal is always the current base plus the new pins. The
                # previous branch head is kept as a parent, so the branch only
                # moves forward and never needs a force push; the PR diff against
                # the base stays the pin files alone.
                parents = ['-p', base]
                if head and channel.run('git', 'merge-base', head, base) != head:
                    parents = ['-p', head] + parents
                phase('commit-input-pins')
                head = channel.run('git', *INPUT_COMMIT, 'commit-tree', tree, *parents,
                                   '-m', 'Update tracked flake inputs to exact revisions',
                                   *(['-m', RESTART_NOTE] if restart else []))
                phase('push-input-branch')
                channel.run('git', '-c', 'credential.helper=', 'push', rules['remote'],
                            head + ':refs/heads/' + INPUT_BRANCH, env=env)
                print('Updated ' + INPUT_BRANCH + ' to ' + head)
    if not current:
        body = attribution(rules) + ('Track the configured channels/branches while retaining exact source and lock pins. '
            'Nix resolved the lockfile and `nix flake check --no-build` passed. '
            'This PR is updated in place when the pins move again. '
            'Required native release builds, cache uploads and independent cache reads still gate channel promotion. '
            'No host activation is authorized.\n\n' + INPUT_MARKER)
        phase('create-input-pr')
        current = api(rules, 'POST', prefix + '/pulls', {'title': 'Update tracked flake inputs',
                                                       'head': INPUT_BRANCH, 'base': rules['branch'], 'body': body})
        print(current.get('html_url', 'Created input update PR'))
    # The listed PR head predates a push made by this run.
    if dispatch_input_checks(rules, prefix, {'head': {'ref': INPUT_BRANCH, 'sha': head}}):
        publish_input_status(rules, prefix, current['number'], head)
    schedule_input_merge(rules, prefix, current)
    consolidate_input_prs(rules, prefix, prs, current, head)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['report', 'inputs', 'export-inputs', 'verify-inputs'])
    parser.add_argument('--output', help='export-inputs: where to write the pins')
    parser.add_argument('--proposal', help='inputs: publish pins exported by another job')
    args = parser.parse_args()
    try:
        rules = json.loads((ROOT / 'ci/channels.json').read_text())
        if args.action == 'export-inputs':
            export_inputs(args.output)
        elif args.action == 'verify-inputs':
            verify_input_proposal(args.proposal)
        elif args.action == 'report':
            report(rules)
        else:
            if args.proposal:
                apply_input_proposal(args.proposal)
            elif rules['forge'] == 'github':
                raise ValueError('GitHub updates publish only an exported proposal')
            inputs(rules)
    except Exception as error:
        print('Repository automation failed during ' + ACTIVE_PHASE + ': ' + failure_detail(error) +
              '; publication did not complete.', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
