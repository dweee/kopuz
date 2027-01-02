#!/usr/bin/env python3
"""Report manual source/version pins and update-check failures without rewrites."""
import hashlib
import base64
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from urllib.error import HTTPError
from urllib.parse import urljoin, urlsplit
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]


def api_host(url, required=None):
    parsed = urlsplit(url)
    if (parsed.scheme != 'https' or parsed.hostname not in {'api.github.com', 'git.monke.fail'}
            or parsed.username is not None or parsed.password is not None
            or parsed.port not in {None, 443} or parsed.fragment
            or (required is not None and parsed.hostname != required)):
        raise ValueError('Unreviewed monitoring endpoint')
    return parsed.hostname


def fetch(url):
    host = api_host(url)
    headers = {'User-Agent': 'release-update-monitor', 'Accept': 'application/json'}
    # Tokens are only sent to their own forge API; never source/artifact URLs.
    token = os.environ.get('GH_TOKEN', '') if host == 'api.github.com' else os.environ.get('MONITOR_TOKEN', '')
    if token:
        headers['Authorization'] = ('Bearer ' if host == 'api.github.com' else 'token ') + token
    class NoRedirect(__import__('urllib.request', fromlist=['HTTPRedirectHandler']).HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None
    opener = __import__('urllib.request', fromlist=['build_opener']).build_opener(NoRedirect())
    # GitHub redirects renamed repositories to their stable repository-ID URL.
    # Validate every hop before constructing the next authenticated request.
    for hops in range(4):
        try:
            with opener.open(Request(url, headers=headers), timeout=45) as response:
                data = response.read(8*1024*1024+1)
                if len(data) > 8*1024*1024:
                    raise ValueError('Oversize release metadata')
                return json.loads(data)
        except HTTPError as error:
            if error.code not in {301, 302, 303, 307, 308}:
                raise
            location = error.headers.get('Location')
            if not location or hops == 3:
                raise ValueError('Monitoring API redirect limit or missing target') from None
            target = urljoin(url, location)
            api_host(target, host)
            url = target


def discover(text):
    """Find explicit release asset URLs and fetchFromGitHub source blocks.

    Dynamic/unrecognized sources are listed separately, never called current.
    """
    result = []
    versions = list(re.finditer(r'\bversion\s*=\s*"([^"\n]+)"', text))
    def expand(value, position):
        earlier = [m.group(1) for m in versions if m.start() < position]
        return re.sub(r'\$\{(?:(?:finalAttrs|final)\.)?version\}', lambda _: earlier[-1], value) if earlier else value
    for match in re.finditer(r'https://github\.com/([\w.-]+)/([\w.-]+)/releases/download/([^/"\s]+)', text):
        result.append((match[1]+'/'+match[2], expand(match[3], match.start())))
    # Bound each source fetcher block. Interpolations may contain braces, so
    # field matching stops at the next hash rather than the first closing brace.
    for match in re.finditer(r'fetchFromGitHub\s*\{(.{0,1500}?)\b(?:hash|sha256)\s*=', text, re.S):
        fields = dict(re.findall(r'\b(owner|repo|rev|tag)\s*=\s*"([^"\n]+)"', match[1]))
        ref = fields.get('tag', fields.get('rev'))
        if fields.get('owner') and fields.get('repo') and ref:
            result.append((fields['owner']+'/'+fields['repo'], expand(ref, match.start())))
    return sorted(set(result))


def raw_file_pins(text):
    pattern = r'(?:url\s*=\s*|"url"\s*:\s*)"(https://(?:raw\.githubusercontent\.com|gist\.githubusercontent\.com)/[^"\s]+)".{0,300}?(?:hash\s*=\s*|"hash"\s*:\s*)"(sha256-[A-Za-z0-9+/=]+)"'
    return [(m[1], m[2]) for m in re.finditer(pattern, text, re.S)
            if '$' not in m[1] and urlsplit(m[1]).path.endswith(('.yaml', '.yml', '.json', '.nix', '.py', '.sh', '.txt', '.toml', '.patch', '.lua', '.js'))]


# A call of a source fetcher. Argument lists, `inherit` and prose mentions are not calls.
FETCH_CALL = re.compile(r'(?<![\w.-])(?:[\w-]+\.)*(fetchurl|fetchgit|fetchzip|fetchPypi|fetchFrom[A-Za-z]+)'
                        r'(?![\w\'-])(?=\s*[{(]|[ \t]+[A-Za-z_])')
FETCH_URL = re.compile(r'"(?:url|urls)"\s*:\s*(?:\[\s*)?"(https://[^"]*)"')


def block(text, start):
    """The brace-delimited argument starting at `start`, or None for any other argument."""
    opening = re.compile(r'\s*\{').match(text, start)
    if not opening:
        return None
    depth = 0
    for index in range(opening.end() - 1, len(text)):
        depth += {'{': 1, '}': -1}.get(text[index], 0)
        if not depth:
            return text[opening.end() - 1:index + 1]
    return None


def readable(refs):
    return bool(refs) and all(re.fullmatch(r'[\w.+-]+', ref) for _, ref in refs)


def unreadable(text):
    """Every fetcher whose pin discovery cannot read, one entry each.

    A readable neighbour in the same file says nothing about these.
    """
    result = []
    code = re.sub(r'(?m)^([ \t]*)#.*$', r'\1', text)
    # `inherit a fetchurl b;` names fetchers without calling them.
    code = re.sub(r'\binherit\b(?!\s*\()[^;{}]*;', lambda m: re.sub(r'[^\n]', ' ', m[0]), code)
    for match in FETCH_CALL.finditer(code):
        argument = block(code, match.end())
        if argument is not None:
            versions = re.findall(r'\bversion\s*=\s*"([^"\n]+)"', code[:match.start()])
            context = f'version = "{versions[-1]}";\n' if versions else ''
            # The block's own version wins over an earlier one.
            call = context + match[1] + ' ' + argument
            if readable(discover(call)) or raw_file_pins(argument):
                continue
        result.append({'fetcher': match[1], 'line': code.count('\n', 0, match.start()) + 1})
    for match in FETCH_URL.finditer(code):
        url = match[1]
        if '$' in url or not (discover(url) or re.match(r'https://(?:raw|gist)\.githubusercontent\.com/', url)):
            result.append({'fetcher': 'url', 'line': code.count('\n', 0, match.start()) + 1})
    return result


def enclosing(text, position):
    """Start of the innermost brace block around `position`, or None."""
    depth = 0
    for index in range(position - 1, -1, -1):
        if text[index] == '}':
            depth += 1
        elif text[index] == '{':
            if not depth:
                return index
            depth -= 1
    return None


def wrapped(text):
    """Pins handed to a wrapper such as mkGithubComponent: an attrset naming a
    repository that is not the argument of a fetcher.

    A literal rev or tag is the pin, else the version with the wrappers' "v".
    """
    code = re.sub(r'(?m)^([ \t]*)#.*$', r'\1', text)
    fetched = []
    for match in FETCH_CALL.finditer(code):
        argument = block(code, match.end())
        if argument is not None:
            start = code.index('{', match.end())
            fetched.append((start, start + len(argument)))
    result = []
    for match in re.finditer(r'(?<![\w.-])owner\s*=\s*"([\w.-]+)"\s*;', code):
        start = enclosing(code, match.start())
        if start is None or any(first <= start < last for first, last in fetched):
            continue
        attributes = block(code, start) or ''
        fields = dict(re.findall(r'(?<![\w.-])(repo|rev|tag|version)\s*=\s*"([^"\n]*)"', attributes))
        # Without any pin attribute the block describes a repository, not a pin of it.
        if 'repo' not in fields or not re.search(r'(?<![\w.-])(?:rev|tag|version)\s*=|\binherit\b[^;]*\b(?:rev|tag|version)\b',
                                                 attributes):
            continue
        ref = fields.get('tag') or fields.get('rev') or ('v' + fields['version'] if fields.get('version') else '')
        result.append({'fetcher': 'wrapper', 'line': code.count('\n', 0, match.start()) + 1,
                       'repo': match[1] + '/' + fields['repo'],
                       'ref': ref if re.fullmatch(r'[\w.+-]+', ref) else None})
    return result


def file_hash(url):
    parsed = urlsplit(url)
    if (parsed.scheme != 'https' or parsed.hostname not in {'raw.githubusercontent.com', 'gist.githubusercontent.com'}
            or parsed.username or parsed.query or parsed.fragment):
        raise ValueError('Unreviewed raw file endpoint')
    class NoRedirect(__import__('urllib.request', fromlist=['HTTPRedirectHandler']).HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            raise ValueError('Raw file redirect refused')
    opener = __import__('urllib.request', fromlist=['build_opener']).build_opener(NoRedirect())
    # No auth header is sent to content hosts.
    with opener.open(Request(url, headers={'User-Agent': 'release-update-monitor'}), timeout=45) as response:
        content = response.read(5*1024*1024+1)
        if len(content) > 5*1024*1024:
            raise ValueError('Oversize monitored file')
    return 'sha256-' + base64.b64encode(hashlib.sha256(content).digest()).decode()


def check_diagnostics(stdout, stderr, returncode, unchanged):
    """Expose bounded failure locations, never arbitrary updater output."""
    groups = {'caddy', 'mopidy', 'scraping', 'redlib', 'manual', 'frontend'}
    failed = set()
    group = None
    for line in (stdout + '\n' + stderr).splitlines():
        match = re.fullmatch(r'\s*"group": "([a-z]+)",?', line)
        if match:
            group = match[1] if match[1] in groups else None
        elif re.fullmatch(r'\s*"status": "failure",?', line) and group:
            failed.add(group)
    return {'exitCode': returncode, 'trackedFilesChanged': not unchanged,
            'failedGroups': sorted(failed)}


def declarations():
    """Deliberate holds, must-match pins and unwatched files, each with a reason."""
    value = json.loads((ROOT / 'ci/pin-holds.json').read_text())
    if value.get('version') != 1:
        raise ValueError('Unknown pin declarations')
    for item in value['declarations']:
        if (item.get('kind') not in {'held', 'must-match', 'external', 'unwatched'} or not item.get('reason')
                or not isinstance(item.get('unreadable', 1), int) or item.get('unreadable', 1) < 0
                or ('input' in item) == ('file' in item)
                or item.get('file', '').endswith('/') != (type(item.get('pins')) is int and item['pins'] >= 0)):
            raise ValueError('Invalid pin declaration')
    return value['declarations']


def declared(items, file, repository=None):
    for item in items:
        path = item.get('file')
        if path and (file == path or path.endswith('/') and file.startswith(path)):
            # "unwatched" explains an unreadable file; it never excuses a stale pin.
            if repository is None:
                return item
            if item['kind'] != 'unwatched' and item.get('repository', repository) == repository:
                return item
    return None


def handler_files():
    """Map each pin file to the repository its handler follows (None: all of the file)."""
    registry = ROOT / 'ci/package-updates.json'
    if not registry.exists():
        return {}
    policy = json.loads(registry.read_text())
    files = {path: None for entry in policy['handlers'].values() for path in entry['files']}
    files.update({entry['file']: entry['repo'] for entry in policy.get('generic', {}).values()})
    return files


def unexplained(report, items, handled, file):
    """Whether a file has more unreadable or wrapped pins than are accounted for."""
    entries = [entry for entry in report.get('unreadable', []) if entry['file'] == file]
    count = len(entries) or 1
    covered = 0
    if file in handled:
        repository = handled[file]
        if repository is None:
            return False  # a dedicated handler regenerates the whole file
        # A generic handler owns one pin: its wrapped pin, or its unreadable one.
        if any(entry.get('repo') == repository for entry in entries):
            covered += 1
        elif any('repo' not in entry for entry in entries) \
                and not any(pin[0] == file and pin[1] == repository for pin in report.get('readPins', [])):
            covered += 1
    for item in items:
        path = item.get('file')
        if path == file:
            covered += item.get('unreadable', 1)
        elif path and path.endswith('/') and file.startswith(path):
            return False  # counted for the directory as a whole
    return count > covered


def read_pins(findings, raw_pins):
    """(file, repository or URL, ref or hash) for every pin discovery could read."""
    return ([(pin['file'], repo, pin['pin']) for repo, pins in findings.items() for pin in pins]
            + [(pin['file'], pin['url'], pin['hash']) for pin in raw_pins])


def directory_pins(report, handled, path):
    """The pins beneath a directory that no handler owns.

    One repository at one ref is one pin however often it is written; every
    unreadable or wrapped site is one of its own.
    """
    def owned(file, repository):
        return file in handled and handled[file] in {None, repository}

    sites = [entry for entry in report.get('unreadable', [])
             if entry['file'].startswith(path) and not owned(entry['file'], entry.get('repo'))]
    wrappers = {(entry['file'], entry['repo']) for entry in sites if 'repo' in entry}
    read = {(repository, ref) for file, repository, ref in report.get('readPins', [])
            if file.startswith(path) and not owned(file, repository) and (file, repository) not in wrappers}
    return len(read) + len(sites)


def classify(report, items, handled, inputs):
    """Separate updates an updater or a declaration owns from those nobody does."""
    report.update({'updating': [], 'held': [], 'stale': [], 'unclassified': [], 'undeclaredInputs': []})
    for update in report['updates']:
        for pin in update.get('pins', [update]):
            file, repository = pin.get('file'), update.get('repository')
            entry = {'file': file, 'repository': repository or pin.get('url'),
                     'latest': update.get('latest', pin.get('latestHash'))}
            item = declared(items, file, repository or '') if file else None
            if file in handled and handled[file] in {None, repository}:
                report['updating'].append(entry)
            elif item:
                report['held'].append({**entry, 'kind': item['kind'], 'reason': item['reason']})
            else:
                report['stale'].append(entry)
    unclassified = {file for file in set(report['manualReview']) if unexplained(report, items, handled, file)}
    # A directory declaration explains a stated number of pins and no more.
    unclassified |= {item['file'] for item in items if item.get('file', '').endswith('/')
                     and directory_pins(report, handled, item['file']) > item.get('pins', 0)}
    report['unclassified'] = sorted(unclassified)
    # Explained fetchers stay out of the report, which has to fit in one issue.
    report['unreadable'] = [entry for entry in report.get('unreadable', [])
                            if any(entry['file'] == name or name.endswith('/') and entry['file'].startswith(name)
                                   for name in report['unclassified'])]
    report.pop('readPins', None)
    reasons = {item['input'] for item in items if 'input' in item}
    report['undeclaredInputs'] = sorted(
        name for name, entry in inputs.items()
        if re.search(r'/[0-9a-f]{40}$', entry['source']) and name not in reasons)
    return report


def failures(report):
    return [name for name in ['errors', 'stale', 'unclassified', 'undeclaredInputs'] if report.get(name)]


def collect(name, text, findings, unclassified, raw_pins, opaque):
    """Everything one file pins, readable or not."""
    refs = discover(text)
    for url, checksum in raw_file_pins(text):
        raw_pins.append({'file': name, 'url': url, 'hash': checksum})
    if name.startswith(('.github/', '.forgejo/')):
        for action in re.finditer(r'uses:\s*["\']?([\w.-]+/[\w.-]+)(?:/[^@\s]+)?@([a-f0-9]{40})', text):
            findings.setdefault(action[1], []).append({'file': name, 'pin': action[2]})
    for repo, ref in refs:
        if '$' in ref or not re.fullmatch(r'[\w.+-]+', ref):
            unclassified.append(name)
        else:
            findings.setdefault(repo, []).append({'file': name, 'pin': ref})
    for entry in unreadable(text):
        opaque.append({'file': name, **entry})
        unclassified.append(name)
    # Wrapper pins are watched for staleness and need an owner of their own.
    for entry in wrapped(text):
        opaque.append({'file': name, 'fetcher': entry['fetcher'], 'line': entry['line'], 'repo': entry['repo']})
        unclassified.append(name)
        if entry['ref']:
            findings.setdefault(entry['repo'], []).append({'file': name, 'pin': entry['ref']})


def scan():
    config = json.loads((ROOT / 'ci/update-monitor.json').read_text())
    files = subprocess.check_output(['git', 'ls-files', '-z'], cwd=ROOT).decode().split('\0')
    findings, unclassified, raw_pins, opaque = {}, [], [], []
    for name in files:
        if not name or not name.endswith(('.nix', '.json', '.toml', '.yaml', '.yml')):
            continue
        if name.startswith(('ci/', 'docs/', 'node_modules/')) or name.endswith(('flake.lock', 'package-lock.json', 'pnpm-lock.yaml')):
            continue
        if any(name == prefix or name.startswith(prefix.rstrip('/') + '/') for prefix in config.get('exclude', [])):
            continue
        path = ROOT / name
        if not path.is_file() or path.is_symlink() or path.stat().st_size > 2*1024*1024:
            continue
        text = path.read_text(errors='replace')
        collect(name, text, findings, unclassified, raw_pins, opaque)
    report = {'version': 1, 'updates': [], 'errors': [], 'manualReview': sorted(unclassified), 'unreadable': opaque,
              'checkedSources': [], 'customChecks': []}
    for pin in raw_pins:
        try:
            actual = file_hash(pin['url'])
            report['checkedSources'].append(pin['url'])
            if actual != pin['hash']:
                report['updates'].append({**pin, 'latestHash': actual, 'kind': 'file-content-changed'})
        except (OSError, ValueError):
            report['errors'].append({'file': pin['file'], 'error': 'raw file check failed'})
    for repo, pins in sorted(findings.items()):
        try:
            try:
                latest = fetch('https://api.github.com/repos/' + repo + '/releases/latest')['tag_name']
            except HTTPError as error:
                # Without releases, commit pins are compared with the default branch.
                if error.code != 404 or not all(re.fullmatch(r'[0-9a-f]{40}', p['pin']) for p in pins):
                    raise
                latest = fetch('https://api.github.com/repos/' + repo + '/commits?per_page=1')[0]['sha']
            report['checkedSources'].append(repo)
            different = []
            for pin in pins:
                if pin['pin'] == latest or pin['pin'].removeprefix('v') == latest.removeprefix('v'):
                    continue
                comparison = fetch('https://api.github.com/repos/' + repo + '/compare/' + pin['pin'] + '...' + latest)
                if comparison.get('status') in {'ahead', 'diverged'}:
                    different.append(pin)
            if different:
                report['updates'].append({'repository': repo, 'latest': latest, 'pins': different})
        except HTTPError as error:
            if error.code == 404:
                report['manualReview'].extend(p['file'] for p in pins)
            else:
                report['errors'].append({'repository': repo, 'error': 'release lookup failed'})
        except (OSError, ValueError, KeyError):
            report['errors'].append({'repository': repo, 'error': 'release lookup failed'})
    # Explicit upstream monitoring also covers application forks whose sources
    # live in-tree rather than in a fetchFromGitHub expression.
    for entry in config.get('upstreams', []):
        try:
            value = fetch(entry['api'])
            latest = value.get('tag_name') or value.get('sha')
            if not latest:
                raise ValueError('No upstream revision')
            current = entry.get('current')
            if current != latest:
                report['updates'].append({'repository': entry['name'], 'latest': latest,
                                          'kind': 'upstream-review', 'current': current or 'in-tree fork'})
        except (OSError, ValueError, KeyError):
            report['errors'].append({'repository': entry['name'], 'error': 'upstream lookup failed'})
    for command in config.get('checks', []):
        before = subprocess.check_output(['git', 'diff', '--binary', 'HEAD'], cwd=ROOT)
        try:
            result = subprocess.run(command, cwd=ROOT, text=True, capture_output=True, timeout=3600)
            unchanged = before == subprocess.check_output(['git', 'diff', '--binary', 'HEAD'], cwd=ROOT)
            # Do not echo updater diagnostics into public reports.
            report['customChecks'].append({'command': command, 'success': result.returncode == 0 and unchanged,
                                           'outputHash': hashlib.sha256(result.stdout.encode()).hexdigest(),
                                           'diagnostics': check_diagnostics(result.stdout, result.stderr, result.returncode, unchanged),
                                           'candidates': [line for line in result.stdout.splitlines()
                                                          if line.startswith(('candidate available ', 'UPDATE ', 'update available '))]})
            if result.returncode or not unchanged:
                report['errors'].append({'command': command, 'error': 'check failed or changed tracked files'})
        except (OSError, subprocess.SubprocessError):
            report['errors'].append({'command': command, 'error': 'check failed'})
    report['manualReview'] = sorted(set(report['manualReview']))
    report['readPins'] = read_pins(findings, raw_pins)
    # This helper is shared; only repositories that declare their holds enforce ownership.
    if not (ROOT / 'ci/pin-holds.json').exists():
        del report['unreadable'], report['readPins']
        return report
    tracking = ROOT / 'ci/tracking-inputs.json'
    inputs = json.loads(tracking.read_text())['inputs'] if tracking.exists() else {}
    return classify(report, declarations(), handler_files(), inputs)


if __name__ == '__main__':
    try:
        report = scan()
        destination = Path(os.environ.get('RUNNER_TEMP', '/tmp')) / 'version-monitor.json'
        destination.write_text(json.dumps(report, indent=2)+'\n')
        summary = os.environ.get('GITHUB_STEP_SUMMARY')
        if summary:
            with open(summary, 'a') as out:
                out.write('### Manual version monitoring\n\n' + json.dumps(report, indent=2).join(['```json\n', '\n```\n']))
        print(str(len(report['updates'])) + ' source update candidates; ' + str(len(report['errors'])) + ' failed checks; '
              + str(len(report['manualReview'])) + ' files require manual review')
        for entry in report.get('stale', []):
            print(f"::error file={entry['file']}::Stale and nobody is updating it: {entry['repository']} -> {entry['latest']}")
        for name in report.get('unclassified', []):
            lines = [f"{entry['fetcher']} at line {entry['line']}" for entry in report['unreadable']
                     if entry['file'] == name]
            print(f'::error file={name}::Unreadable pins that no handler or declaration accounts for: '
                  + ', '.join(lines or ['release lookup']))
        for name in report.get('undeclaredInputs', []):
            print(f'::error file=ci/pin-holds.json::Input {name} is pinned to a revision without a declared reason')
        sys.exit(1 if failures(report) else 0)
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        print('Version monitor failed; no current-version claim is available.', file=sys.stderr)
        sys.exit(1)
