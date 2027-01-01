#!/usr/bin/env python3
import hashlib
import importlib.util
import contextlib
import io
import json
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from threading import Event
from urllib.error import HTTPError
import tempfile
import shutil
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('channel', Path(__file__).with_name('release-channel.py'))
c = importlib.util.module_from_spec(spec)
spec.loader.exec_module(c)
# No test may reach the network: a confirmed miss is the default answer; tests
# that care patch narinfo_status themselves.
REAL_NARINFO_STATUS = c.narinfo_status
c.narinfo_status = lambda origin, path, env: 404
A = '/nix/store/' + 'a'*32 + '-root'
B = '/nix/store/' + 'b'*32 + '-dependency'
ENTRY = {'narHash': 'sha256-'+'A'*43+'=', 'narSize': 12, 'references': []}



class ParallelVerification(unittest.TestCase):
    def test_parallel_map_keeps_order_and_handles_no_items(self):
        self.assertEqual(c.parallel_map(lambda x: x * 2, list(range(50)), 8), [x * 2 for x in range(50)])
        self.assertEqual(c.parallel_map(lambda x: x, [], 8), [])

    def test_a_late_member_failure_is_raised_without_waiting_for_earlier_slow_members(self):
        release, started = Event(), []
        def member(x):
            started.append(x)
            if x == 0:
                release.wait(10)  # a slow first member
                return x
            if x == 3:
                raise ValueError('Incomplete cache publication')
            # On one CPU the other workers could otherwise finish every member
            # before the thread that raised was scheduled again.
            __import__('time').sleep(0.01)
            return x
        timer = __import__('threading').Timer(0.5, release.set)
        timer.start()
        t0 = __import__('time').monotonic()
        with self.assertRaises(ValueError):
            c.parallel_map(member, list(range(200)), 4)
        self.assertLess(__import__('time').monotonic() - t0, 5)
        self.assertLess(len(started), 200)
        timer.cancel()

    def test_verify_many_members_matches_the_sequential_proof(self):
        paths = ['/nix/store/' + '0123456789abcdfghijklmnp'[i] * 32 + '-m' + str(i) for i in range(12)]
        entries = {p: dict(ENTRY, references=[]) for p in paths}
        adopted = {paths[2], paths[7]}
        cached = {p: (dict(ENTRY, narHash='sha256-'+'C'*43+'=') if p in adopted else ENTRY) for p in paths}
        def info(asked, env, origin):
            return {asked[0]: cached[asked[0]]}
        output = io.StringIO()
        with patch.object(c, 'info', side_effect=info), patch.object(c, 'run', return_value='') as run, \
                contextlib.redirect_stdout(output):
            proof = c.verify(paths, entries, {})
        self.assertEqual(proof, c.digest({'roots': sorted(paths), 'metadata': {p: cached[p] for p in paths}}))
        self.assertEqual(run.call_count, len(paths))  # one full NAR read per member
        self.assertTrue(all('--no-contents' not in call.args for call in run.call_args_list))
        self.assertIn('Adopted 2 existing signed cache realisation', output.getvalue())

    def test_one_failing_member_among_many_fails_the_proof(self):
        paths = ['/nix/store/' + '0123456789abcdfghijklmnp'[i] * 32 + '-m' + str(i) for i in range(10)]
        def info(asked, env, origin):
            return {} if asked[0] == paths[6] else {asked[0]: ENTRY}
        with patch.object(c, 'info', side_effect=info), patch.object(c, 'run', return_value=''):
            with self.assertRaises(ValueError) as raised:
                c.verify(paths, {p: ENTRY for p in paths}, {})
        self.assertIn('Incomplete cache publication', str(raised.exception))

    def test_concurrent_retries_restart_the_daemon_once(self):
        restarts, healthy = [], [False]
        def restart():
            __import__('time').sleep(0.2)
            restarts.append(1)
            healthy[0] = True
        with patch.dict(os.environ, {'NIX_REMOTE': 'daemon'}), patch.dict(os.environ, {}, clear=False), \
                patch.object(c, 'daemon_healthy', side_effect=lambda: healthy[0]), \
                patch.object(c, 'restart_daemon', side_effect=restart):
            os.environ.pop('NIX_SHARED_DAEMON', None)
            c.parallel_map(lambda _: c.ensure_daemon(), list(range(8)), 8)
        self.assertEqual(len(restarts), 1)


class Gates(unittest.TestCase):
    def test_metadata_mismatch_reports_fields_and_digests_without_paths(self):
        path = '/nix/store/' + 'a'*32 + '-fixture-secret'
        actual = dict(ENTRY, narSize=13, references=[B])
        output = io.StringIO()
        with patch.object(c, 'info', return_value={path:actual}), contextlib.redirect_stdout(output):
            with self.assertRaises(ValueError): c.verify([path], {path:ENTRY}, {})
        report = json.loads(output.getvalue().split(': ', 1)[1])
        self.assertEqual(report['fields'], ['narSize', 'references'])
        self.assertEqual(report['action'], 'rejected')
        self.assertTrue(report['root'])
        self.assertEqual(report['origin'], 'niks3')
        self.assertEqual(report['expectedMetadataDigest'], c.digest(ENTRY))
        self.assertNotEqual(report['expectedMetadataDigest'], report['actualMetadataDigest'])
        self.assertNotIn('/nix/store', output.getvalue())
        self.assertNotIn('fixture-secret', output.getvalue())

    def test_command_failure_does_not_echo_secrets_or_store_paths(self):
        diagnostic = 'HTTP error 403 at /nix/store/' + 'a'*32 + '-private with token fixture-secret'
        result = subprocess.CompletedProcess(['nix'], 1, stdout='', stderr=diagnostic)
        with patch.object(c.subprocess, 'run', return_value=result):
            with self.assertRaises(c.CommandFailure) as raised: c.run('nix', 'eval')
        self.assertEqual(str(raised.exception), 'authorization (exit 1) [nix eval]')
        self.assertNotIn('fixture-secret', str(raised.exception))
        self.assertNotIn('/nix/store', str(raised.exception))

    def test_a_cache_warning_does_not_hide_the_build_failure(self):
        refused = "warning: unable to download 'https://niks3.monke.fail/oidc/nix-cache-info': HTTP error 401\n"
        for args, stderr, category in [
            (('nix', 'build'), refused + "error: Cannot build 'x.drv'.\n Reason: builder failed with exit code 1.", 'build'),
            (('nix', 'build'), refused + "error: Cannot build 'x.drv'.\n Reason: 1 dependency failed.", 'build'),
            (('nix', 'build'), refused + 'error: hash mismatch in fixed-output derivation', 'source-hash-mismatch'),
            (('nix', 'path-info'), "error: unable to download 'https://niks3.monke.fail/x': HTTP error 401", 'authorization'),
            (('nix', 'path-info'), refused + 'error: something else', 'authorization'),
            (('nix', 'eval'), refused + "error: Cannot build 'x.drv'.", 'transport'),
        ]:
            with self.subTest(args=args, stderr=stderr):
                self.assertEqual(c.command_category(args, stderr), category)

    @patch.dict(os.environ, {"NIX_REMOTE": ""})
    def test_read_only_nix_commands_retry_transient_failures_only(self):
        bad = subprocess.CompletedProcess(['nix'], 1, stdout='', stderr='error: HTTP/2 framing error')
        good = subprocess.CompletedProcess(['nix'], 0, stdout='ok\n', stderr='')
        with patch.object(c.subprocess, 'run', side_effect=[bad, good]) as run, patch.object(c.time, 'sleep'):
            self.assertEqual(c.run('nix', 'path-info', 'x'), 'ok')
        self.assertEqual(run.call_count, 2)
        missing = subprocess.CompletedProcess(['nix'], 1, stdout='', stderr="error: Cannot build '/nix/store/" + 'a'*32 + "-src.drv'")
        with patch.object(c.subprocess, 'run', side_effect=[missing, good]), patch.object(c.time, 'sleep'):
            self.assertEqual(c.run('nix', 'eval', 'x'), 'ok')
        # A build is never retried, and neither is a non-transient failure.
        with patch.object(c.subprocess, 'run', return_value=bad) as run, patch.object(c.time, 'sleep'):
            with self.assertRaises(c.CommandFailure): c.run('nix', 'build', 'x')
        self.assertEqual(run.call_count, 1)
        with patch.object(c.subprocess, 'run', return_value=missing) as run, patch.object(c.time, 'sleep'):
            with self.assertRaises(c.CommandFailure): c.run('nix', 'path-info', 'x')
        self.assertEqual(run.call_count, 1)

    def test_git_fetch_retries_truncated_transfers_but_push_does_not(self):
        bad = subprocess.CompletedProcess(['git'], 128, stdout='', stderr='error: 45030 bytes of body are still expected\nfatal: early EOF\nfatal: fetch-pack: invalid index-pack output')
        good = subprocess.CompletedProcess(['git'], 0, stdout='', stderr='')
        with patch.object(c.subprocess, 'run', side_effect=[bad, good]) as run, patch.object(c.time, 'sleep'), \
                patch.object(c, 'ensure_daemon') as daemon:
            c.run('git', '-C', 'tree', 'fetch', 'https://example.invalid/r.git', 'a' * 40)
        self.assertEqual(run.call_count, 2)
        daemon.assert_not_called()
        with patch.object(c.subprocess, 'run', return_value=bad) as run, patch.object(c.time, 'sleep'):
            with self.assertRaises(c.CommandFailure): c.run('git', 'push', 'https://example.invalid/r.git', 'x')
        self.assertEqual(run.call_count, 1)
        auth = subprocess.CompletedProcess(['git'], 128, stdout='', stderr='fatal: Authentication failed')
        with patch.object(c.subprocess, 'run', return_value=auth) as run, patch.object(c.time, 'sleep'):
            with self.assertRaises(c.CommandFailure): c.run('git', 'fetch', 'https://example.invalid/r.git')
        self.assertEqual(run.call_count, 1)

    def test_channel_git_uses_http_1_1(self):
        with tempfile.TemporaryDirectory() as directory, patch.dict(c.os.environ, {'CHANNEL_TOKEN': 'token'}):
            env = c.git_env(directory)
        self.assertEqual((env['GIT_CONFIG_COUNT'], env['GIT_CONFIG_KEY_0'], env['GIT_CONFIG_VALUE_0']),
                         ('1', 'http.version', 'HTTP/1.1'))

    def test_command_failure_detail_is_redacted(self):
        diagnostic = ('building\nerror: unable to download \'https://user:fixture-secret@host/x\': '
                      'HTTP error 503 for /nix/store/' + 'a'*32 + '-private ghp_abc123')
        result = subprocess.CompletedProcess(['nix'], 1, stdout='', stderr=diagnostic)
        with patch.object(c.subprocess, 'run', return_value=result), patch.object(c, 'TRANSPORT_RETRY_DELAYS', ()):
            with self.assertRaises(c.CommandFailure) as raised: c.run('nix', 'build')
        text = str(raised.exception)
        self.assertTrue(text.startswith('transport (exit 1) [nix build]: error: unable to download'))
        for leak in ['fixture-secret', '/nix/store', 'ghp_abc123', 'private']:
            self.assertNotIn(leak, text)

    def test_fixed_diagnostic_categories_cover_cache_and_source_failures(self):
        self.assertEqual(c.failure_category('hash mismatch in fixed-output derivation'), 'source-hash-mismatch')
        self.assertEqual(c.failure_category('NAR hash mismatch'), 'cache-integrity')
        self.assertEqual(c.failure_category('path lacks a signature by a trusted key'), 'cache-signature')
        self.assertEqual(c.failure_category('HTTP/2 framing error'), 'transport')
        self.assertEqual(c.failure_category('attribute xyz missing'), 'evaluation')

    def test_truncated_nar_blocks_release(self):
        with patch.object(c, 'info', return_value={A: ENTRY}), patch.object(c, 'run', side_effect=RuntimeError('truncated')):
            with self.assertRaises(RuntimeError): c.verify([A], {A: ENTRY}, {})

    def test_reference_mismatch_blocks_before_download(self):
        with patch.object(c, 'info', return_value={A: dict(ENTRY, references=[A])}), patch.object(c, 'run') as run:
            with self.assertRaises(ValueError): c.verify([A], {A: ENTRY}, {})
            run.assert_not_called()

    def test_nonreproducible_rebuild_adopts_signed_cached_realisation(self):
        cached = dict(ENTRY, narHash='sha256-'+'B'*43+'=', narSize=13)
        output = io.StringIO()
        with patch.object(c, 'info', return_value={A: cached}), patch.object(c, 'run', return_value='') as run, contextlib.redirect_stdout(output):
            proof = c.verify([A], {A: ENTRY}, {})
        # The proof covers the cached metadata that a later audit reads remotely.
        self.assertEqual(proof, c.digest({'roots': [A], 'metadata': {A: cached}}))
        # The adopted NAR is still read and signature-checked, never skipped.
        self.assertEqual(run.call_count, 1)
        self.assertNotIn('--no-contents', run.call_args.args)
        report = json.loads(output.getvalue().splitlines()[0].split(': ', 1)[1])
        self.assertEqual(report['action'], 'adopted')
        self.assertEqual(report['fields'], ['narHash', 'narSize'])
        self.assertEqual(report['expectedMetadataDigest'], c.digest(ENTRY))
        self.assertEqual(report['actualMetadataDigest'], c.digest(cached))
        self.assertIn('Adopted 1 existing signed cache realisation', output.getvalue())
        self.assertNotIn('/nix/store', output.getvalue())

    def test_upstream_mismatch_is_never_adopted(self):
        root = dict(ENTRY, references=[B])
        def info(paths, env, origin):
            if paths == [B]:
                return {} if origin == c.CACHE else {B: dict(ENTRY, narSize=99)}
            return {A: root}
        with patch.object(c, 'info', side_effect=info), patch.object(c, 'run', return_value=''):
            with self.assertRaises(ValueError): c.verify([A], {A: root, B: ENTRY}, {})

    def test_adopted_realisation_changed_during_read_blocks(self):
        cached = dict(ENTRY, narHash='sha256-'+'B'*43+'=')
        with patch.object(c, 'info', side_effect=[{A: cached}, {A: ENTRY}]), patch.object(c, 'run', return_value=''):
            with self.assertRaises(ValueError): c.verify([A], {A: ENTRY}, {})

    def test_metadata_retracted_after_read_blocks(self):
        with patch.object(c, 'info', side_effect=[{A: ENTRY}, {}]), patch.object(c, 'run'):
            with self.assertRaises(ValueError): c.verify([A], {A: ENTRY}, {})

    def test_roots_cannot_fall_back_to_upstream(self):
        with patch.object(c, 'info', return_value={}) as info, patch.object(c, 'run'):
            with self.assertRaises(ValueError): c.verify([A], {A: ENTRY}, {})
            self.assertEqual(info.call_args.args[2], c.CACHE)
            self.assertEqual(info.call_count, 1)

    def test_dependency_can_use_reviewed_upstream(self):
        root = dict(ENTRY, references=[B])
        calls = []
        def info(paths, env, origin):
            calls.append((paths, origin))
            return {} if paths == [B] and origin == c.CACHE else {p: root if p == A else ENTRY for p in paths}
        with patch.object(c, 'info', side_effect=info), patch.object(c, 'run', return_value='') as run:
            self.assertRegex(c.verify([A], {A: root, B: ENTRY}, {}), r'^[a-f0-9]{64}$')
            self.assertTrue(any(origin == c.UPSTREAM for _, origin in calls))
            for call in run.call_args_list:
                self.assertIn('verify', call.args)
                self.assertIn('--sigs-needed', call.args)
                self.assertNotIn('--no-contents', call.args)

    def test_incomplete_transitive_closure_blocks(self):
        with self.assertRaises(ValueError): c.verify([A], {A: dict(ENTRY, references=[B])}, {})

    def test_no_outputs_cannot_be_green(self):
        with self.assertRaises(ValueError): c.verify([], {}, {})

    def test_missing_platform_proof_blocks_promotion(self):
        with patch.object(c, 'policy', return_value={'targets': {'aarch64-linux': []}}):
            with self.assertRaises(ValueError): c.promote('tested', 'a'*40, {})

    def test_build_environment_has_no_writer_credentials(self):
        with patch.dict(c.os.environ, {'SOURCE_TOKEN': 'fixture', 'CHANNEL_TOKEN': 'fixture'}):
            with c.build_environment({'PATH': '/bin'}):
                self.assertNotIn('SOURCE_TOKEN', c.os.environ)
                self.assertNotIn('CHANNEL_TOKEN', c.os.environ)
            self.assertEqual(c.os.environ['SOURCE_TOKEN'], 'fixture')

    def test_unreviewed_forge_is_rejected(self):
        rules = {'targets': {'aarch64-linux': []}, 'repository': 'd/example', 'remote': 'https://other.invalid/a.git'}
        with patch.object(c, 'policy', return_value=rules):
            with self.assertRaises(ValueError): c.promote('tested', 'a'*40, {'aarch64-linux': 'a'*64})

    def test_native_mismatch_cannot_build(self):
        with patch.object(c, 'policy', return_value={}), patch.object(c, 'source', return_value='a'*40), patch.object(c, 'run', return_value='x86_64-linux'):
            with self.assertRaises(ValueError): c.build('aarch64-linux')

    def test_cache_audit_requires_original_build_proof(self):
        rules = {'targets': {'aarch64-linux': []}}
        record = {'commit':'a'*40, 'policy':c.digest(rules), 'activationAuthorized':False,
                  'proofs':{'aarch64-linux':'b'*64}}
        output = io.StringIO()
        with patch.object(c, 'evaluated_roots', return_value=[A]), patch.object(c, 'remote_closure', return_value={A:ENTRY}), patch.object(c, 'verify', return_value='c'*64), contextlib.redirect_stdout(output):
            with self.assertRaises(ValueError): c.audit(rules,'a'*40,'aarch64-linux',record,{})
        line = next(line for line in output.getvalue().splitlines() if line.startswith('Retained proof mismatch: '))
        report = json.loads(line.split(': ', 1)[1])
        self.assertEqual(report['commit'], 'a'*40)
        self.assertEqual(report['system'], 'aarch64-linux')
        self.assertEqual(report['expectedProof'], 'b'*64)
        self.assertNotEqual(report['expectedProof'], report['actualProof'])
        self.assertEqual(report['rootCount'], 1)
        self.assertEqual(report['closurePathCount'], 1)
        self.assertEqual(report['rootsDigest'], c.digest([A]))
        self.assertNotIn('/nix/store', output.getvalue())

    def test_cache_audit_evaluation_disables_builders(self):
        rules = {'targets': {'aarch64-linux':[{'attribute':'packages.aarch64-linux.example'}]}}
        with patch.object(c, 'run', return_value=json.dumps([A])) as run:
            c.evaluated_roots(rules,'aarch64-linux',flake='git+file:///fixture')
            args = run.call_args.args
            self.assertEqual(args[:2], ('nix','eval'))
            self.assertIn('max-jobs',args)
            self.assertIn('0',args)
            self.assertIn('builders',args)
            self.assertNotIn('build',args)

    def test_missing_remote_root_cannot_trigger_source_build(self):
        with patch.object(c, 'info', return_value={}), patch.object(c, 'run') as run:
            with self.assertRaises(ValueError): c.remote_closure([A], {})
            run.assert_not_called()


class InventoryPolicy(unittest.TestCase):
    def policy(self, build_only=None):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root/'ci').mkdir(); (root/'nix').mkdir()
            targets = {'x86_64-linux': [{'attribute': 'packages.x86_64-linux.app', 'visibility': 'public'}]}
            (root/'ci/channels.json').write_text(json.dumps({'version': 1, 'forge': 'github', 'repository': 'o/r',
                                                             'remote': 'https://github.com/o/r.git', 'targets': targets}))
            (root/'nix/platforms.json').write_text(json.dumps({'x86_64-linux': ['app', 'setup']}))
            if build_only is not None:
                (root/'nix/build-only-packages.json').write_text(json.dumps(build_only))
            with patch.object(c, 'ROOT', root):
                return c.policy()

    def test_build_only_packages_are_left_out_of_the_release_inventory(self):
        with self.assertRaisesRegex(ValueError, 'does not cover'):
            self.policy()
        self.assertEqual(self.policy({'x86_64-linux': ['setup']})['repository'], 'o/r')
        with self.assertRaisesRegex(ValueError, 'Build-only packages must belong'):
            self.policy({'x86_64-linux': ['missing']})

    def test_paused_packages_and_checks_are_validated_and_excluded_from_inventory(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root/'ci').mkdir()
            targets = {'x86_64-linux': [{'attribute': 'packages.x86_64-linux.app', 'visibility': 'public'}]}
            base = {'version': 1, 'forge': 'github', 'repository': 'o/r',
                    'remote': 'https://github.com/o/r.git', 'targets': targets}
            with patch.object(c, 'ROOT', root):
                (root/'ci/channels.json').write_text(json.dumps(base | {'pausedPackages': ['setup']}))
                with self.assertRaisesRegex(ValueError, 'require a package inventory'):
                    c.policy()
                (root/'nix').mkdir()
                (root/'nix/platforms.json').write_text(json.dumps({'x86_64-linux': ['app', 'setup']}))
                (root/'ci/channels.json').write_text(json.dumps(base | {'pausedPackages': ['setup'], 'pausedChecks': ['setup-module']}))
                self.assertEqual(c.policy()['pausedPackages'], ['setup'])
                (root/'ci/channels.json').write_text(json.dumps(base | {'pausedPackages': ['setup', 'unknown']}))
                with self.assertRaisesRegex(ValueError, 'catalog native inventory'):
                    c.policy()
                for bad_field in ('pausedPackages', 'pausedChecks'):
                    for bad_val in ('setup', ['bad/name'], ['']):
                        (root/'ci/channels.json').write_text(json.dumps(base | {bad_field: bad_val}))
                        with self.subTest(field=bad_field, value=bad_val), self.assertRaisesRegex(ValueError, 'Invalid paused'):
                            c.policy()

    def test_tool_hash_manifest_rejects_modified_or_missing_helpers(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root/'ci').mkdir()
            targets = {'x86_64-linux': [{'attribute': 'packages.x86_64-linux.app', 'visibility': 'public'}]}
            (root/'ci/channels.json').write_text(json.dumps({'version': 1, 'forge': 'github', 'repository': 'o/r',
                                                             'remote': 'https://github.com/o/r.git', 'targets': targets}))
            hashes = {}
            for name in c.CORE_TOOL_HASHES:
                path = root / 'ci' / name
                path.write_bytes(b'# clean helper\n')
                hashes[name] = hashlib.sha256(path.read_bytes()).hexdigest()
            helper = root / 'ci/release-channel.py'
            digest = hashes['release-channel.py']
            manifest = root / 'ci/channel-tool-hashes.json'
            with patch.object(c, 'ROOT', root):
                # Absent manifest remains allowed for older consumers and fixtures.
                self.assertEqual(c.policy()['repository'], 'o/r')
                manifest.write_text(json.dumps(hashes))
                self.assertEqual(c.policy()['repository'], 'o/r')
                helper.write_bytes(b'# tampered helper\n')
                with self.assertRaisesRegex(ValueError, 'do not match'):
                    c.policy()
                helper.unlink()
                with self.assertRaisesRegex(ValueError, 'do not match'):
                    c.policy()
                helper.write_bytes(b'# clean helper\n')
                outside = Path(directory) / 'outside.py'
                outside.write_bytes(b'# clean helper\n')
                helper.unlink()
                helper.symlink_to(outside)
                with self.assertRaisesRegex(ValueError, 'do not match'):
                    c.policy()
                helper.unlink()
                helper.write_bytes(b'# clean helper\n')
                for bad_manifest in (json.dumps({}), json.dumps(['release-channel.py'])):
                    manifest.write_text(bad_manifest)
                    with self.assertRaisesRegex(ValueError, 'Invalid'):
                        c.policy()
                manifest.write_text(json.dumps({k: v for k, v in hashes.items() if k != 'automation-forge.py'}))
                with self.assertRaisesRegex(ValueError, 'Incomplete'):
                    c.policy()
                for bad_entry in (hashes | {'../escape.py': digest},
                                  hashes | {'.': digest},
                                  hashes | {'..': digest},
                                  hashes | {'release-channel.py': 'not-hex'}):
                    manifest.write_text(json.dumps(bad_entry))
                    with self.assertRaisesRegex(ValueError, 'Malformed'):
                        c.policy()
                real_manifest = Path(directory) / 'real-manifest.json'
                real_manifest.write_text(json.dumps(hashes))
                manifest.unlink()
                manifest.symlink_to(real_manifest)
                with self.assertRaisesRegex(ValueError, 'Invalid'):
                    c.policy()
                real_manifest.unlink()
                with self.assertRaisesRegex(ValueError, 'Invalid'):
                    c.policy()


class CacheIdentity(unittest.TestCase):
    def load(self, forge):
        with patch.object(Path, 'read_text', return_value='{"forge":"%s"}' % forge):
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
        return module

    def test_forgejo_uses_niks3_and_its_own_key(self):
        module = self.load('forgejo')
        self.assertEqual(module.CACHE, 'https://niks3.monke.fail')
        self.assertEqual(module.KEY, 'niks3.monke.fail-1:q13GqiZgAxx7SyoLZInXoJjviZMOdNpfG03xs0VUD2M=')

    def test_github_reads_through_the_oidc_route(self):
        module = self.load('github')
        self.assertEqual(module.CACHE, 'https://niks3.monke.fail/oidc')
        self.assertEqual(module.PUBLIC_CACHE, 'https://niks3.monke.fail')

    def audit_proof(self, cache):
        rules = {'targets': {'aarch64-linux': []}}
        with patch.object(c, 'CACHE', cache), patch.object(c, 'info', return_value={A: ENTRY}) as info, \
                patch.object(c, 'run', return_value='') as run, patch.object(c, 'evaluated_roots', return_value=[A]), \
                patch.object(c, 'remote_closure', return_value={A: ENTRY}):
            closure = c.verify([A], {A: ENTRY}, {})
            proof = c.digest({'commit': 'a'*40, 'policy': c.digest(rules), 'system': 'aarch64-linux', 'closure': closure})
            record = {'commit': 'a'*40, 'policy': c.digest(rules), 'activationAuthorized': False,
                      'proofs': {'aarch64-linux': proof}}
            audited = c.audit(rules, 'a'*40, 'aarch64-linux', record, {})
        self.assertEqual(run.call_args.args[run.call_args.args.index('--store') + 1], cache)
        self.assertEqual({call.args[2] for call in info.call_args_list}, {cache})
        return closure, proof, audited

    def test_proofs_are_identical_whichever_transport_read_the_cache(self):
        public = self.audit_proof('https://niks3.monke.fail')
        # A record written through one transport is accepted through the others.
        for server in ['https://niks3.monke.fail/oidc']:
            other = self.audit_proof(server)
            self.assertEqual(public[:2], other[:2])
            self.assertEqual(public[2], other[2])
            self.assertNotIn('/oidc', json.dumps(other[2]))

    def test_diagnostics_never_carry_the_transport(self):
        cached = dict(ENTRY, narSize=99)
        for cache in ['https://niks3.monke.fail', 'https://niks3.monke.fail/oidc']:
            output = io.StringIO()
            with patch.object(c, 'CACHE', cache), patch.object(c, 'info', return_value={A: cached}), \
                    patch.object(c, 'run', return_value=''), contextlib.redirect_stdout(output):
                c.verify([A], {A: ENTRY}, {})
            self.assertNotIn('monke.fail', output.getvalue())
            self.assertEqual(json.loads(output.getvalue().splitlines()[0].split(': ', 1)[1])['origin'], 'niks3')


@unittest.skipUnless(shutil.which('nix'), 'Nix required for signed cache fixture')
class RealCache(unittest.TestCase):
    def test_local_output_cannot_hide_corrupt_missing_or_unsigned_cache(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            artifact = root/'artifact'
            artifact.write_text('Release channel NAR fixture; no compiler or production credential\n')
            path = c.run('nix', 'store', 'add-path', str(artifact))
            c.run('nix-store', '--generate-binary-cache-key', 'channel-fixture', str(root/'secret'), str(root/'public'))
            c.run('nix', 'store', 'sign', '--key-file', str(root/'secret'), path)
            cache = (root/'cache').as_uri()
            c.run('nix', 'copy', '--to', cache, path)
            narinfo = next((root/'cache').glob('*.narinfo'))
            signed = '\n'.join(line for line in narinfo.read_text().splitlines() if not line.startswith('CA:'))+'\n'
            narinfo.write_text(signed)
            expected = c.info([path], dict(c.os.environ))
            with patch.object(c, 'CACHE', cache), patch.object(c, 'KEY', (root/'public').read_text().strip()):
                closure = c.verify([path], expected, dict(c.os.environ))
                self.assertRegex(closure, r'^[a-f0-9]{64}$')
                rules = {'targets': {'aarch64-linux': []}}
                record = {'commit':'a'*40, 'policy':c.digest(rules), 'activationAuthorized':False,
                          'proofs': {'aarch64-linux':c.digest({'commit':'a'*40,'policy':c.digest(rules),'system':'aarch64-linux','closure':closure})}}
                with patch.object(c,'evaluated_roots',return_value=[path]):
                    c.audit(rules,'a'*40,'aarch64-linux',record,dict(c.os.environ))
                narinfo.write_text('\n'.join(line for line in signed.splitlines() if not line.startswith('Sig:'))+'\n')
                with self.assertRaises(RuntimeError): c.verify([path], expected, dict(c.os.environ))
                narinfo.write_text(signed)
                nar = next((root/'cache/nar').iterdir())
                nar.write_bytes(b'truncated NAR')
                with self.assertRaises(RuntimeError): c.verify([path], expected, dict(c.os.environ))
                nar.unlink()
                with self.assertRaises(RuntimeError): c.verify([path], expected, dict(c.os.environ))
                self.assertIn(path, c.info([path], dict(c.os.environ)))

    def test_promotion_gate_reads_signed_metadata_and_leaves_nar_bytes_to_the_audit(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            artifact = root/'artifact'
            artifact.write_text('Release channel metadata fixture; no compiler or production credential\n')
            path = c.run('nix', 'store', 'add-path', str(artifact))
            c.run('nix-store', '--generate-binary-cache-key', 'channel-fixture', str(root/'secret'), str(root/'public'))
            c.run('nix', 'store', 'sign', '--key-file', str(root/'secret'), path)
            cache = (root/'cache').as_uri()
            c.run('nix', 'copy', '--to', cache, path)
            narinfo = next((root/'cache').glob('*.narinfo'))
            signed = '\n'.join(line for line in narinfo.read_text().splitlines() if not line.startswith('CA:'))+'\n'
            narinfo.write_text(signed)
            expected = c.info([path], dict(c.os.environ))
            with patch.object(c, 'CACHE', cache), patch.object(c, 'KEY', (root/'public').read_text().strip()):
                full = c.verify([path], expected, dict(c.os.environ))
                self.assertEqual(c.verify_published([path], expected, dict(c.os.environ)), full)
                narinfo.write_text('\n'.join(line for line in signed.splitlines() if not line.startswith('Sig:'))+'\n')
                with self.assertRaises(RuntimeError): c.verify_published([path], expected, dict(c.os.environ))
                narinfo.write_text(signed)
                nar = next((root/'cache/nar').iterdir())
                nar.write_bytes(b'truncated NAR')
                # Honest scope: a corrupt NAR behind valid signed metadata passes
                # promotion; the scheduled content audit (verify) rejects it.
                self.assertEqual(c.verify_published([path], expected, dict(c.os.environ)), full)
                with self.assertRaises(RuntimeError): c.verify([path], expected, dict(c.os.environ))
                narinfo.unlink()
                with self.assertRaises(ValueError): c.verify_published([path], expected, dict(c.os.environ))
            with contextlib.redirect_stdout(io.StringIO()):
                manifest = c.release_manifest([path], dict(c.os.environ))
            self.assertRegex(manifest, c.MANIFEST.pattern)
            self.assertEqual(c.run('nix-store', '--query', '--references', manifest).split(), [path])


class RetentionDiagnostics(unittest.TestCase):
    def test_ledger_fetch_failure_reports_retention_phase(self):
        output = io.StringIO()
        with patch.object(sys, 'argv', ['release-channel.py', 'retain', '--system', 'x86_64-linux']), \
             patch.object(c, 'policy', return_value={}), \
             patch.object(c, 'release_ledger', side_effect=c.CommandFailure('transport (exit 128)')), \
             contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            self.assertEqual(c.main(), 1)
        self.assertIn('failed during read-release-ledgers: transport (exit 128)', output.getvalue())
        self.assertIn('the previous channel is retained', output.getvalue())

    def test_retained_audit_failures_report_the_operation_without_private_values(self):
        rules = {'targets': {'x86_64-linux': []}}
        sha = 'a'*40
        record = {'commit': sha, 'policy': c.digest(rules), 'activationAuthorized': False,
                  'proofs': {'x86_64-linux': 'b'*64}}
        failures = [('evaluated_roots', 'evaluate-retained-roots'),
                    ('remote_closure', 'discover-retained-closure'),
                    ('verify', 'verify-retained-cache')]
        for operation, expected_phase in failures:
            with self.subTest(operation=operation):
                output = io.StringIO()
                with patch.object(sys, 'argv', ['release-channel.py', 'retain', '--system', 'x86_64-linux']), \
                     patch.object(c, 'retain', side_effect=lambda system: c.audit(rules, sha, system, record, {})), \
                     patch.object(c, 'evaluated_roots', return_value=[A]), \
                     patch.object(c, 'remote_closure', return_value={A: ENTRY}), \
                     patch.object(c, 'verify', return_value='c'*64), \
                     patch.object(c, operation, side_effect=c.CommandFailure('command-failed (exit 4)')), \
                     contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
                    self.assertEqual(c.main(), 1)
                self.assertIn('failed during '+expected_phase+': command-failed (exit 4)', output.getvalue())
                self.assertIn('the previous channel is retained', output.getvalue())
                self.assertNotIn('/nix/store', output.getvalue())
                self.assertNotIn(sha, output.getvalue())


class ExpiredRetainedReleases(unittest.TestCase):
    """Niks3 collects unpinned closures; retention must tell that apart from a lost pin."""
    RULES = {'forge': 'github', 'remote': 'https://example.invalid/r.git', 'repository': 'dweee/fixture',
             'targets': {'x86_64-linux': [{'attribute': 'packages.x86_64-linux.x'}]}}
    MANIFEST = '/nix/store/' + 'c'*32 + '-release-roots'
    OLD, NEW = 'a'*40, 'b'*40

    def retain(self, records, roles, audit):
        def fake_run(*args, env=None):
            if args[:2] == ('git', 'init'):
                (Path(args[2]) / 'ci').mkdir(parents=True)
                (Path(args[2]) / 'ci/channels.json').write_text(json.dumps(self.RULES))
            return ''
        output = io.StringIO()
        with patch.object(c, 'policy', return_value=self.RULES), patch.object(c, 'release_ledger', return_value=(records, roles)), \
                patch.object(c, 'run', side_effect=fake_run), patch.object(c, 'audit', side_effect=audit), \
                patch.object(c, 'git_env', return_value={}), contextlib.redirect_stdout(output):
            try:
                c.retain('x86_64-linux')
            finally:
                self.output = output.getvalue()

    NOT_VALID = c.CommandFailure("missing-input-or-output (exit 1): error: path '<store-path> is not valid", 'missing-input-or-output')

    def test_root_missing_from_the_cache_is_a_precise_cache_miss_not_a_local_store_error(self):
        with patch.object(c, 'info', side_effect=self.NOT_VALID) as info, patch.object(c, 'narinfo_status', return_value=404) as status, \
                patch.object(c, 'run') as run:
            with self.assertRaises(c.CacheMissing) as raised: c.remote_closure([A], {})
        self.assertEqual(raised.exception.category, 'cache-missing-output')
        self.assertIn('release root is not in the cache', str(raised.exception))
        self.assertEqual({call.args[2] for call in info.call_args_list}, {c.CACHE})  # never asked a local store
        self.assertEqual(status.call_args.args[0], c.CACHE)
        run.assert_not_called()

    def test_not_valid_is_a_miss_only_when_a_direct_request_confirms_404(self):
        for status, category in [(403, 'authorization'), (401, 'authorization'), (500, 'transport'), (503, 'transport'),
                                 (429, 'transport'), (200, 'cache-metadata-mismatch')]:
            with self.subTest(status=status), patch.object(c, 'info', side_effect=self.NOT_VALID), \
                    patch.object(c, 'narinfo_status', return_value=status):
                with self.assertRaises(c.CommandFailure) as raised: c.remote_closure([A], {})
                self.assertNotIsInstance(raised.exception, c.CacheMissing)
                self.assertEqual(raised.exception.category, category)
        with patch.object(c, 'info', side_effect=self.NOT_VALID), \
                patch.object(c, 'narinfo_status', side_effect=c.CommandFailure('transport: timed out', 'transport')):
            with self.assertRaises(c.CommandFailure) as raised: c.remote_closure([A], {})
        self.assertEqual(raised.exception.category, 'transport')

    def test_a_member_timeout_or_server_error_is_not_discarded_before_the_upstream_lookup(self):
        for category in ['transport', 'authorization', 'daemon-unavailable', 'command-failed']:
            asked = []
            def info(paths, env, origin):
                asked.append((paths[0], origin))
                if paths[0] == A:
                    return {A: dict(ENTRY, references=[B])}
                raise c.CommandFailure(category + ' (exit 1)', category)
            with self.subTest(category=category), patch.object(c, 'info', side_effect=info), \
                    patch.object(c, 'narinfo_status') as status:
                with self.assertRaises(c.CommandFailure) as raised: c.remote_closure([A], {})
                self.assertEqual(raised.exception.category, category)
                self.assertNotIsInstance(raised.exception, c.CacheMissing)
                self.assertNotIn((B, c.UPSTREAM), asked)
                status.assert_not_called()

    def test_a_confirmed_member_miss_falls_through_to_the_upstream_cache(self):
        def info(paths, env, origin):
            if paths[0] == A: return {A: dict(ENTRY, references=[B])}
            if origin == c.CACHE: raise self.NOT_VALID
            return {B: ENTRY}
        with patch.object(c, 'info', side_effect=info), patch.object(c, 'narinfo_status', return_value=404) as status:
            self.assertEqual(set(c.remote_closure([A], {})), {A, B})
        self.assertEqual(status.call_count, 1)

    def test_narinfo_status_reads_the_http_status_with_netrc_basic_auth_and_no_redirects(self):
        import base64, http.server, threading
        seen = {}
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                seen['auth'] = self.headers.get('Authorization')
                code = {'a'*32: 404, 'b'*32: 403, 'c'*32: 302}.get(self.path.rsplit('/', 1)[1][:32], 200)
                self.send_response(code)
                if code == 302: self.send_header('Location', 'http://127.0.0.1:1/x')
                self.end_headers()
            def log_message(self, *args): pass
        server = http.server.HTTPServer(('127.0.0.1', 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            origin = 'http://127.0.0.1:' + str(server.server_port) + '/oidc'
            with tempfile.TemporaryDirectory() as directory:
                netrc = Path(directory) / 'netrc'
                netrc.write_text('machine 127.0.0.1 login user password fixture-pass\n')
                netrc.chmod(0o600)
                env = {'NIKS3_NETRC_FILE': str(netrc)}
                for letter, code in [('a', 404), ('b', 403), ('c', 302), ('d', 200)]:
                    with self.subTest(code=code):
                        self.assertEqual(REAL_NARINFO_STATUS(origin, '/nix/store/' + letter*32 + '-x', env), code)
                self.assertEqual(seen['auth'], 'Basic ' + base64.b64encode(b'user:fixture-pass').decode())
        finally:
            server.shutdown()
        with self.assertRaises(c.CommandFailure) as raised:
            REAL_NARINFO_STATUS('http://127.0.0.1:1', '/nix/store/' + 'a'*32 + '-x', {})
        self.assertEqual(raised.exception.category, 'transport')

    def test_expired_unpinned_release_warns_and_the_remaining_releases_are_still_verified(self):
        records = {self.OLD: {'proofs': {}}, self.NEW: {'retention': {'x86_64-linux': self.MANIFEST}}}
        roles = {'stable': self.NEW, 'stable-recent-1': self.OLD, 'tested': self.NEW}
        audited = []
        def audit(rules, sha, system, record, env, flake=None):
            audited.append(sha)
            if sha == self.OLD: raise c.CacheMissing('cache-missing-output: a release root is not in the cache')
        self.retain(records, roles, audit)
        self.assertEqual(audited, [self.OLD, self.NEW])
        self.assertIn('::warning::Unpinned stable-recent-1 release ' + self.OLD[:12], self.output)
        self.assertIn('1 of 2', self.output)
        self.assertIn('1 unpinned pre-manifest release(s) had already expired', self.output)

    def test_advertised_release_without_a_manifest_still_fails_when_its_closure_is_missing(self):
        # Current Darwin releases built through the shared daemon also lack a manifest.
        for roles in [{'stable': self.OLD}, {'tested': self.OLD, 'tested-recent-1': self.OLD}, {'beta': self.OLD}]:
            with self.subTest(roles=roles):
                def audit(*args, **kwargs): raise c.CacheMissing('cache-missing-output: a release root is not in the cache')
                with self.assertRaises(c.CacheMissing) as raised:
                    self.retain({self.OLD: {'proofs': {}}}, roles, audit)
                self.assertIn('advertised ' + ', '.join(sorted(r for r in roles if '-recent-' not in r)) + ' release ' + self.OLD[:12],
                              str(raised.exception))
                self.assertNotIn('::warning::', self.output)

    def test_an_expired_extra_release_does_not_hide_a_missing_advertised_one(self):
        records = {self.OLD: {'proofs': {}}, self.NEW: {'proofs': {}}}
        def audit(rules, sha, *args, **kwargs): raise c.CacheMissing('cache-missing-output: a release root is not in the cache')
        with self.assertRaises(c.CacheMissing) as raised:
            self.retain(records, {'stable-recent-1': self.OLD, 'stable': self.NEW}, audit)
        self.assertIn('advertised stable release ' + self.NEW[:12], str(raised.exception))
        self.assertIn('::warning::Unpinned stable-recent-1', self.output)

    def test_missing_pinned_release_fails_and_names_the_role(self):
        records = {self.NEW: {'retention': {'x86_64-linux': self.MANIFEST}}}
        def audit(*args, **kwargs): raise c.CacheMissing('cache-missing-output: a release root is not in the cache')
        with self.assertRaises(c.CacheMissing) as raised:
            self.retain(records, {'tested-recent-1': self.NEW, 'stable-recent-2': self.NEW}, audit)
        self.assertIn('pinned stable-recent-2, tested-recent-1 release ' + self.NEW[:12], str(raised.exception))

    def test_other_audit_failures_are_never_downgraded(self):
        def audit(*args, **kwargs): raise ValueError('Cached closure differs from the original build proof')
        with self.assertRaises(ValueError):
            self.retain({self.OLD: {'proofs': {}}}, {'stable': self.OLD}, audit)


class RedactionForms(unittest.TestCase):
    def test_credentials_in_urls_and_key_value_forms_are_removed(self):
        secrets = ['s3cr3tvalue', 'abc123opaque', 'Zm9vOmJhcg==', 'hunter2', 'sig9999', 'AKIAEXAMPLE']
        diagnostic = '\n'.join([
            "error: unable to download 'https://cache.example/x.narinfo?token=s3cr3tvalue&Signature=sig9999&ok=1'",
            "error: failed with api_key=abc123opaque password=hunter2 AWS_SECRET_ACCESS_KEY=AKIAEXAMPLE",
            "error: header Authorization: Basic Zm9vOmJhcg== rejected"])
        text = c.safe_detail(diagnostic)
        for secret in secrets:
            self.assertNotIn(secret, text)
        self.assertIn('ok=1', text)
        self.assertIn('token=***', text)

    def test_bearer_and_jwt_values_are_removed(self):
        jwt = 'eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJl'
        text = c.safe_detail('error: Bearer abcdef0123456789 and ' + jwt + ' and authorization=opaquetoken123')
        for secret in ['abcdef0123456789', jwt, 'opaquetoken123']:
            self.assertNotIn(secret, text)


class QuotedCredentials(unittest.TestCase):
    def test_full_quoted_values_are_redacted_in_every_common_form(self):
        cases = [
            ('{"password": "pa ss\\"word tail", "user": "bob"}', ['pa ss', 'word tail'], '"user": "bob"'),
            ("password: 'it''s a secret' user: bob", ["it''s", 'a secret'], 'user: bob'),
            ("export API_TOKEN='sp ace'\\''more words' next=ok", ['sp ace', 'more words'], 'next=ok'),
            ('client_secret="unterminated pass word', ['unterminated', 'pass word'], ''),
            ('{"api_key":"x y z","n":1}', ['x y z'], '"n":1'),
            ("access_token: 'abc def' rest", ['abc def'], 'rest'),
            ('url?sig=abc%20def&ok=1', ['abc%20def'], 'ok=1'),
        ]
        for text, secrets, kept in cases:
            with self.subTest(text=text):
                out = c.safe_detail('fatal: ' + text)
                for secret in secrets:
                    self.assertNotIn(secret, out)
                self.assertIn(kept, out)

    def test_unterminated_quote_does_not_leak_onto_later_text_of_its_line(self):
        self.assertNotIn('tail', c.safe_detail('error: password="oops tail'))


class MemberErrorsDuringVerification(unittest.TestCase):
    def test_a_server_error_during_verification_is_final_even_if_upstream_would_match(self):
        entry = dict(ENTRY)
        calls = []
        def info(paths, env, origin):
            calls.append(origin)
            if paths[0] == A: return {A: dict(ENTRY, references=[B])}
            if origin == c.CACHE: raise c.CommandFailure('transport (exit 1)', 'transport')
            return {B: entry}
        with patch.object(c, 'info', side_effect=info), patch.object(c, 'run', return_value=''):
            with self.assertRaises(c.CommandFailure) as raised:
                c.verify([A], {A: dict(ENTRY, references=[B]), B: entry}, {})
        self.assertEqual(raised.exception.category, 'transport')
        self.assertNotIn(c.UPSTREAM, calls)

    def test_authorization_failure_is_final_and_confirmed_miss_falls_through(self):
        def info(paths, env, origin):
            if paths[0] == A: return {A: dict(ENTRY, references=[B])}
            if origin == c.CACHE: raise c.CommandFailure('missing-input-or-output (exit 1)', 'missing-input-or-output')
            return {B: ENTRY}
        expected = {A: dict(ENTRY, references=[B]), B: ENTRY}
        with patch.object(c, 'info', side_effect=info), patch.object(c, 'run', return_value=''), \
                patch.object(c, 'narinfo_status', return_value=403):
            with self.assertRaises(c.CommandFailure) as raised: c.verify([A], dict(expected), {})
        self.assertEqual(raised.exception.category, 'authorization')
        with patch.object(c, 'info', side_effect=info), patch.object(c, 'run', return_value=''), \
                patch.object(c, 'narinfo_status', return_value=404), contextlib.redirect_stdout(io.StringIO()):
            self.assertRegex(c.verify([A], dict(expected), {}), '^[a-f0-9]{64}$')


class MergedReleaseTags(unittest.TestCase):
    def test_manifest_survives_whichever_tag_of_the_commit_is_processed_last(self):
        manifest = '/nix/store/' + 'c'*32 + '-release-roots'
        old = {'commit': 'x', 'proofs': {'x86_64-linux': 'p'}}
        new = {'commit': 'x', 'proofs': {'x86_64-linux': 'p'}, 'retention': {'x86_64-linux': manifest}}
        for first, second in [(old, new), (new, old)]:
            merged = c.merge_records(first, second)
            self.assertEqual(merged['retention'], {'x86_64-linux': manifest})
        conflicting = c.merge_records(old, dict(old, proofs={'x86_64-linux': 'q'}))  # never raises
        self.assertEqual(len(c.record_variants(conflicting)), 2)

    def test_ledger_keeps_the_manifest_when_stable_and_tested_tags_share_a_commit(self):
        manifest = '/nix/store/' + 'c'*32 + '-release-roots'
        with tempfile.TemporaryDirectory() as directory:
            repo = Path(directory)/'source'
            def git(*args, env=None):
                return c.subprocess.check_output(['git','-C',str(repo),*args], env=env, stderr=c.subprocess.PIPE, text=True).strip()
            c.subprocess.run(['git','init','-q','-b','main',str(repo)],check=True)
            git('config','user.name','Fixture'); git('config','user.email','fixture@example.invalid')
            (repo/'f').write_text('1'); git('add','f'); git('commit','-qm','one')
            sha = git('rev-parse','HEAD')
            base = {'commit': sha, 'proofs': {'x86_64-linux': 'p'}}
            git('tag','-a','tested-'+sha,'-m',json.dumps(base),env=dict(c.os.environ,GIT_COMMITTER_DATE='2020-01-01T00:00:00Z'))
            git('tag','-a','stable-'+sha,'-m',json.dumps(dict(base, retention={'x86_64-linux': manifest})),
                env=dict(c.os.environ,GIT_COMMITTER_DATE='2020-01-02T00:00:00Z'))
            git('branch','tested',sha)
            git('branch','stable',sha)
            records, roles = c.release_ledger({'forge':'github','remote':repo.as_uri()})
        self.assertEqual(records[sha]['retention'], {'x86_64-linux': manifest})
        self.assertEqual(roles, {'tested': sha, 'stable': sha})

    def test_a_merged_manifest_makes_an_extra_release_fatal_when_missing(self):
        t = ExpiredRetainedReleases
        manifest = t.MANIFEST
        records = {t.OLD: c.merge_records({'proofs': {}}, {'retention': {'x86_64-linux': manifest}})}
        probe = ExpiredRetainedReleases('test_other_audit_failures_are_never_downgraded')
        def audit(*args, **kwargs): raise c.CacheMissing('cache-missing-output: a release root is not in the cache')
        with self.assertRaises(c.CacheMissing) as raised:
            probe.retain(records, {'tested-recent-1': t.OLD, 'stable-recent-1': t.OLD}, audit)
        self.assertIn('pinned', str(raised.exception))


class NetrcHostMatching(unittest.TestCase):
    def test_default_netrc_credentials_are_never_sent(self):
        import http.server, threading
        seen = []
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append(self.headers.get('Authorization'))
                self.send_response(404); self.end_headers()
            def log_message(self, *args): pass
        server = http.server.HTTPServer(('127.0.0.1', 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as directory:
                netrc = Path(directory)/'netrc'
                netrc.write_text('machine other.example login a password b\ndefault login d password fallback\n')
                netrc.chmod(0o600)
                status = REAL_NARINFO_STATUS('http://127.0.0.1:' + str(server.server_port), '/nix/store/' + 'a'*32 + '-x',
                                          {'NIKS3_NETRC_FILE': str(netrc)})
        finally:
            server.shutdown(); server.server_close()
        self.assertEqual(status, 404)
        self.assertEqual(seen, [None])


class VerificationMissAndAuthorization(unittest.TestCase):
    def test_a_root_confirmed_missing_during_verification_is_cache_missing(self):
        def info(paths, env, origin):
            raise c.CommandFailure('missing-input-or-output (exit 1)', 'missing-input-or-output')
        with patch.object(c, 'info', side_effect=info), patch.object(c, 'narinfo_status', return_value=404):
            with self.assertRaises(c.CacheMissing) as raised: c.verify([A], {A: ENTRY}, {})
        self.assertEqual(raised.exception.category, 'cache-missing-output')

    def test_an_unconfirmed_empty_answer_is_not_cache_missing(self):
        with patch.object(c, 'info', return_value={}), patch.object(c, 'narinfo_status', return_value=200):
            with self.assertRaises(c.CommandFailure) as raised: c.verify([A], {A: ENTRY}, {})
        self.assertNotIsInstance(raised.exception, c.CacheMissing)

    def test_retain_audits_later_releases_after_an_expired_extra_vanishes_during_verification(self):
        t = ExpiredRetainedReleases
        records = {t.OLD: {'proofs': {}}, t.NEW: {'proofs': {}}}
        audited = []
        def audit(rules, sha, *args, **kwargs):
            audited.append(sha)
            if sha == t.OLD:
                with patch.object(c, 'info', side_effect=c.CommandFailure('x (exit 1)', 'missing-input-or-output')), \
                        patch.object(c, 'narinfo_status', return_value=404):
                    c.verify([A], {A: ENTRY}, {})
        probe = t('test_other_audit_failures_are_never_downgraded')
        probe.retain(records, {'stable-recent-1': t.OLD, 'stable': t.NEW}, audit)
        self.assertEqual(audited, [t.OLD, t.NEW])
        self.assertIn('::warning::Unpinned stable-recent-1', probe.output)

    def test_authorization_headers_are_fully_redacted_with_either_separator(self):
        token = 'opaqueTOKEN123'
        cases = ['Authorization=Bearer ' + token, 'Authorization: Bearer ' + token, 'Proxy-Authorization=Basic ' + token,
                 'authorization: token ' + token, 'Authorization=' + token, 'Authorization="Bearer ' + token + '"',
                 "Authorization: 'Basic " + token + "'", '"Authorization": "Bearer ' + token + '"',
                 'Proxy-Authorization: "Bearer ' + token + '"', 'Authorization=Bearer ' + token + ' next=ok']
        for case in cases:
            with self.subTest(case=case):
                out = c.safe_detail('error: ' + case)
                self.assertNotIn(token, out)
        self.assertIn('next=ok', c.safe_detail('error: Authorization=Bearer ' + token + ' next=ok'))


class EveryMissPathIsConfirmed(unittest.TestCase):
    NULL = {A: None}

    def test_null_metadata_with_403_is_a_hard_error_in_discovery(self):
        for info_result in [self.NULL, {}]:
            with self.subTest(result=info_result), patch.object(c, 'info', return_value=info_result), \
                    patch.object(c, 'narinfo_status', return_value=403) as status:
                with self.assertRaises(c.CommandFailure) as raised: c.remote_closure([A], {})
                self.assertNotIsInstance(raised.exception, c.CacheMissing)
                self.assertEqual(raised.exception.category, 'authorization')
                self.assertEqual(status.call_count, 1)

    def test_null_metadata_with_404_is_cache_missing_in_discovery(self):
        with patch.object(c, 'info', return_value=self.NULL), patch.object(c, 'narinfo_status', return_value=404) as status:
            with self.assertRaises(c.CacheMissing): c.remote_closure([A], {})
        self.assertEqual(status.call_count, 1)

    def test_null_metadata_at_the_initial_verification_lookup(self):
        with patch.object(c, 'info', return_value=self.NULL), patch.object(c, 'narinfo_status', return_value=404):
            with self.assertRaises(c.CacheMissing): c.verify([A], {A: ENTRY}, {})
        for status, category in [(403, 'authorization'), (503, 'transport')]:
            with self.subTest(status=status), patch.object(c, 'info', return_value=self.NULL), \
                    patch.object(c, 'narinfo_status', return_value=status):
                with self.assertRaises(c.CommandFailure) as raised: c.verify([A], {A: ENTRY}, {})
                self.assertEqual(raised.exception.category, category)

    def test_a_release_vanishing_in_the_final_recheck(self):
        answers = iter([{A: ENTRY}, self.NULL])
        with patch.object(c, 'info', side_effect=lambda *a, **k: next(answers)), patch.object(c, 'run', return_value=''), \
                patch.object(c, 'narinfo_status', return_value=404):
            with self.assertRaises(c.CacheMissing) as raised: c.verify([A], {A: ENTRY}, {})
        self.assertIn('during verification', str(raised.exception))
        for status in (403, 500):
            answers = iter([{A: ENTRY}, self.NULL])
            with self.subTest(status=status), patch.object(c, 'info', side_effect=lambda *a, **k: next(answers)), \
                    patch.object(c, 'run', return_value=''), patch.object(c, 'narinfo_status', return_value=status):
                with self.assertRaises(c.CommandFailure) as raised: c.verify([A], {A: ENTRY}, {})
                self.assertNotIsInstance(raised.exception, c.CacheMissing)

    def test_unpinned_extra_warns_on_a_confirmed_null_but_not_on_a_forbidden_one(self):
        t = ExpiredRetainedReleases
        def audit(rules, sha, system, record, env, flake=None):
            c.remote_closure([A], env)
        probe = t('test_other_audit_failures_are_never_downgraded')
        with patch.object(c, 'info', return_value=self.NULL), patch.object(c, 'narinfo_status', return_value=404):
            probe.retain({t.OLD: {'proofs': {}}}, {'stable-recent-1': t.OLD}, audit)
        self.assertIn('::warning::', probe.output)
        with patch.object(c, 'info', return_value=self.NULL), patch.object(c, 'narinfo_status', return_value=403):
            with self.assertRaises(c.CommandFailure) as raised:
                probe.retain({t.OLD: {'proofs': {}}}, {'stable-recent-1': t.OLD}, audit)
        self.assertNotIn('::warning::', probe.output)
        self.assertEqual(raised.exception.category, 'authorization')


class ConflictingProofsOnOneCommit(unittest.TestCase):
    """A stable promotion can republish a commit under a different proof."""
    MANIFEST = ExpiredRetainedReleases.MANIFEST
    RULES = ExpiredRetainedReleases.RULES

    def ledger(self, tested_extra=None, stable_extra=None):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        repo = Path(directory.name)/'source'
        def git(*args, env=None):
            return c.subprocess.check_output(['git','-C',str(repo),*args], env=env, stderr=c.subprocess.PIPE, text=True).strip()
        c.subprocess.run(['git','init','-q','-b','main',str(repo)],check=True)
        git('config','user.name','Fixture'); git('config','user.email','fixture@example.invalid')
        (repo/'f').write_text('1'); git('add','f'); git('commit','-qm','one')
        sha = git('rev-parse','HEAD')
        tested = dict({'commit': sha, 'proofs': {'x86_64-linux': 'p'*64}}, **(tested_extra or {}))
        stable = dict({'commit': sha, 'proofs': {'x86_64-linux': 'q'*64}}, **(stable_extra or {}))
        git('tag','-a','tested-'+sha,'-m',json.dumps(tested),env=dict(c.os.environ,GIT_COMMITTER_DATE='2020-01-01T00:00:00Z'))
        git('tag','-a','stable-'+sha,'-m',json.dumps(stable),env=dict(c.os.environ,GIT_COMMITTER_DATE='2020-01-02T00:00:00Z'))
        git('branch','tested',sha); git('branch','stable',sha)
        rules = {'forge': 'github', 'remote': repo.as_uri(), 'repository': 'dweee/fixture'}
        return sha, rules

    def test_ledger_reads_two_tags_with_different_proofs_and_keeps_both(self):
        sha, rules = self.ledger(stable_extra={'retention': {'x86_64-linux': self.MANIFEST}})
        records, roles = c.release_ledger(rules)
        variants = c.record_variants(records[sha])
        self.assertEqual({v['tagChannel']: v['proofs']['x86_64-linux'] for v in variants}, {'tested': 'p'*64, 'stable': 'q'*64})
        self.assertEqual(records[sha]['retention'], {'x86_64-linux': self.MANIFEST})
        self.assertEqual(set(roles), {'tested', 'stable'})

    def test_pin_release_succeeds_for_a_new_candidate_and_uses_each_roles_own_manifest(self):
        other = '/nix/store/' + 'd'*32 + '-release-roots'
        sha, rules = self.ledger(tested_extra={'retention': {'x86_64-linux': other}},
                                 stable_extra={'retention': {'x86_64-linux': self.MANIFEST}})
        records, roles = c.release_ledger(rules)
        pins = c.retention_pins(rules, 'x86_64-linux', records, roles)
        self.assertEqual(pins['dweee-fixture.x86_64-linux.tested'], other)
        self.assertEqual(pins['dweee-fixture.x86_64-linux.stable'], self.MANIFEST)
        pushes = []
        with tempfile.TemporaryDirectory() as directory, patch.object(c, 'release_ledger', return_value=(records, roles)), \
                patch.object(c, 'release_manifest', return_value=self.MANIFEST), \
                patch.object(c, 'run', side_effect=lambda *a, env=None: pushes.append(a) or ''), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(c.pin_release(rules, 'x86_64-linux', [A], {}, {}, directory), self.MANIFEST)
        self.assertTrue(any('--pins' in call for call in pushes))
        self.assertEqual([call[call.index('--pin')+1] for call in pushes if '--pin' in call],
                         ['dweee-fixture.x86_64-linux.candidate'])

    def test_a_manifest_on_either_tag_still_pins_the_other_role(self):
        sha, rules = self.ledger(stable_extra={'retention': {'x86_64-linux': self.MANIFEST}})
        records, roles = c.release_ledger(rules)
        pins = c.retention_pins(rules, 'x86_64-linux', records, roles)
        self.assertEqual(set(pins.values()), {self.MANIFEST})
        self.assertIn('dweee-fixture.x86_64-linux.tested', pins)

    def retain(self, roles, outcomes):
        sha, rules = self.ledger()
        records, _ = c.release_ledger(rules)
        checked = []
        def audit(rules_, sha_, system, record, env, flake=None):
            checked.append(record['proofs'][system])
            outcome = outcomes.get(record['tagChannel'])
            if outcome: raise outcome
        probe = ExpiredRetainedReleases('test_other_audit_failures_are_never_downgraded')
        try:
            probe.retain({sha: records[sha]}, {r: sha for r in roles}, audit)
        finally:
            self.checked, self.output = checked, probe.output
        return sha

    def test_audit_checks_every_proof_of_the_commit(self):
        self.retain(['tested', 'stable'], {})
        self.assertEqual(sorted(self.checked), ['p'*64, 'q'*64])

    def test_a_superseded_proof_of_a_non_advertised_tag_is_only_a_warning_when_another_verifies(self):
        self.retain(['stable'], {'tested': c.ProofMismatch('Cached closure differs from the original build proof')})
        self.assertEqual(len(self.checked), 2)
        self.assertIn('::warning::The tested tag', self.output)

    def test_an_advertised_proof_mismatch_or_a_lone_mismatch_still_fails(self):
        with self.assertRaises(c.ProofMismatch):
            self.retain(['tested', 'stable'], {'stable': c.ProofMismatch('Cached closure differs from the original build proof')})
        with self.assertRaises(c.ProofMismatch):
            self.retain(['stable-recent-1'], {t: c.ProofMismatch('x') for t in ('tested', 'stable')})

    def test_a_missing_live_closure_for_one_proof_does_not_skip_the_other_proof(self):
        miss = c.CacheMissing('cache-missing-output: a release root is not in the cache')
        # stable: live 404; tested: archive proof that does not reproduce -> nothing verified
        with self.assertRaises(c.ProofMismatch):
            self.retain(['stable-recent-1'], {'stable': miss, 'tested': c.ProofMismatch('differs')})
        self.assertEqual(len(self.checked), 2)
        self.assertNotIn('::warning::Unpinned', self.output)
        # tested verifies (for example from its archive): the miss is only a warning
        self.retain(['stable-recent-1'], {'stable': miss})
        self.assertEqual(len(self.checked), 2)
        self.assertIn('::warning::Unpinned', self.output)

    def test_a_hard_error_on_one_proof_fails_the_release(self):
        with self.assertRaises(c.CommandFailure) as raised:
            self.retain(['stable-recent-1'], {'tested': c.CommandFailure('transport (exit 1)', 'transport'),
                                              'stable': c.CacheMissing('cache-missing-output: x')})
        self.assertEqual(raised.exception.category, 'transport')

    def test_a_miss_on_an_advertised_commit_still_fails_after_all_proofs_are_checked(self):
        with self.assertRaises(c.CacheMissing):
            self.retain(['stable'], {'stable': c.CacheMissing('cache-missing-output: x')})
        self.assertEqual(len(self.checked), 2)

    def test_missing_closure_rules_apply_once_to_the_commit(self):
        miss = c.CacheMissing('cache-missing-output: a release root is not in the cache')
        self.retain(['stable-recent-1'], {'tested': miss})
        self.assertIn('::warning::Unpinned', self.output)
        with self.assertRaises(c.CacheMissing):
            self.retain(['stable'], {'tested': miss})


class HardErrorsBeatCacheMisses(unittest.TestCase):
    def verify_with(self, member_status):
        import time
        started = Event()
        def info(paths, env, origin):
            if paths[0] == A:
                started.wait(5)                   # the other lookup is in flight
                return {A: None}                  # confirmed miss, finishing first
            started.set()
            time.sleep(0.3)
            return {B: None}                      # a slower lookup that fails differently
        def status(origin, path, env):
            return 404 if path == A else member_status
        expected = {A: dict(ENTRY, references=[B]), B: ENTRY}
        with patch.object(c, 'info', side_effect=info), patch.object(c, 'narinfo_status', side_effect=status):
            c.verify([A], expected, {})

    def test_a_concurrent_503_or_403_wins_over_a_root_miss(self):
        for status, category in [(503, 'transport'), (403, 'authorization')]:
            with self.subTest(status=status), self.assertRaises(c.CommandFailure) as raised:
                self.verify_with(status)
            self.assertNotIsInstance(raised.exception, c.CacheMissing)
            self.assertEqual(raised.exception.category, category)

    def test_only_misses_raise_cache_missing(self):
        with self.assertRaises(c.CacheMissing):
            self.verify_with(404)

    def test_parallel_map_raises_the_hard_error_even_when_it_finishes_last(self):
        started = Event()
        def work(item):
            if item == 0:
                started.wait(5)
                raise c.CacheMissing('cache-missing-output: a release root is not in the cache')
            started.set()
            __import__('time').sleep(0.2)
            raise c.CommandFailure('transport (exit 1)', 'transport')
        with self.assertRaises(c.CommandFailure) as raised:
            c.parallel_map(work, [0, 1], 2)
        self.assertEqual(raised.exception.category, 'transport')


class ArchiveIsEvidenceNotAGate(unittest.TestCase):
    RULES = {'targets': {'x86_64-linux': []}}
    SHA = 'a'*40

    def proof(self, closure):
        return c.digest({'commit': self.SHA, 'policy': c.digest(self.RULES), 'system': 'x86_64-linux', 'closure': closure})

    def record(self, closure):
        return {'commit': self.SHA, 'policy': c.digest(self.RULES), 'activationAuthorized': False,
                'proofs': {'x86_64-linux': self.proof(closure)}}

    def audit(self, record, archive_error=None, live='c'*64):
        archive = (patch.object(c, 'retained_archive', side_effect=archive_error) if archive_error
                   else patch.object(c, 'retained_archive', return_value=None))
        with patch.object(c, 'evaluated_roots', return_value=[A]), archive, \
                patch.object(c, 'remote_closure', return_value={A: ENTRY}), patch.object(c, 'verify', return_value=live), \
                contextlib.redirect_stdout(io.StringIO()):
            return c.audit(self.RULES, self.SHA, 'x86_64-linux', record, {})

    def test_a_proof_the_archive_does_not_preserve_verifies_against_the_live_cache(self):
        result = self.audit(self.record('c'*64), archive_error=c.ArchiveProofMismatch('differs'))
        self.assertEqual(result['proof'], self.proof('c'*64))

    def test_when_the_live_cache_does_not_match_either_the_audit_still_fails(self):
        with self.assertRaises(c.ProofMismatch):
            self.audit(self.record('d'*64), archive_error=c.ArchiveProofMismatch('differs'))

    def test_other_archive_errors_stay_fatal(self):
        with self.assertRaises(ValueError) as raised:
            self.audit(self.record('c'*64), archive_error=ValueError('Invalid retained archive payload'))
        self.assertNotIsInstance(raised.exception, c.ArchiveProofMismatch)

    def test_the_archive_check_raises_the_dedicated_mismatch_type(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(c, 'archived_manifest', side_effect=c.ArchiveProofMismatch('x')), \
                patch.object(c, 'run', return_value=''), patch.object(c, 'ROOT', Path(directory)), \
                patch.dict(os.environ, {'NIX_SHARED_DAEMON': '0'}):
            (Path(directory)/'ci').mkdir()
            (Path(directory)/'ci/retained-archives.json').write_text(json.dumps(
                {'version': 1, 'releases': {self.SHA: {'x86_64-linux': '/nix/store/' + 'z'*0 + '0'*32 + '-retained-release'}}}))
            with self.assertRaises(c.ArchiveProofMismatch):
                c.retained_archive({}, self.SHA, 'x86_64-linux', {}, [A], {})


class CommandLabels(unittest.TestCase):
    def test_label_is_program_and_subcommand_without_arguments(self):
        self.assertEqual(c.command_label(('git', '-C', '/tmp/x', 'fetch', 'https://u:secret@h/r.git', 'abc')), 'git fetch')
        self.assertEqual(c.command_label(('git', '--git-dir', '/tmp/l.git', '-c', 'a=b', 'for-each-ref')), 'git for-each-ref')
        self.assertEqual(c.command_label(('nix', 'path-info', '--json', 'x')), 'nix path-info')
        self.assertEqual(c.command_label(('/usr/bin/python3',)), 'python3')

    def test_git_exit_128_reports_the_command_and_fatal_line_without_credentials(self):
        stderr = ("Cloning\nfatal: unable to access 'https://x-access-token:ghs_secret123@github.com/o/r.git/': "
                  "The requested URL returned error: 403\n")
        result = subprocess.CompletedProcess(['git'], 128, stdout='', stderr=stderr)
        with patch.object(c.subprocess, 'run', return_value=result):
            with self.assertRaises(c.CommandFailure) as raised:
                c.run('git', '-c', 'credential.helper=', 'ls-remote', 'https://x-access-token:ghs_secret123@github.com/o/r.git')
        text = str(raised.exception)
        self.assertIn('(exit 128) [git ls-remote]: fatal: unable to access', text)
        self.assertNotIn('ghs_secret123', text)
        self.assertNotIn('x-access-token:', text.replace('x-access-token:***', ''))


class PublishedMetadataGate(unittest.TestCase):
    """The promotion gate reads signed narinfo metadata only, in batches."""

    def commands(self, present, signatures_ok=True, calls=None):
        calls = [] if calls is None else calls
        def info(paths, env, store):
            calls.append(('info', tuple(paths), store))
            if any(p not in present.get(store, {}) for p in paths):
                raise c.CommandFailure("missing-input-or-output (exit 1): error: path '<store-path>' is not valid",
                                       'missing-input-or-output')
            return {p: present[store][p] for p in paths}
        def run(*args, env=None):
            calls.append(('run', args, env))
            if not signatures_ok:
                raise c.CommandFailure('cache-signature (exit 2)', 'cache-signature')
            return ''
        return info, run, calls

    def test_signed_metadata_passes_without_reading_nars_and_matches_the_full_proof(self):
        info, run, calls = self.commands({c.CACHE: {A: ENTRY}})
        with patch.object(c, 'info', side_effect=info), patch.object(c, 'run', side_effect=run):
            proof = c.verify_published([A], {A: ENTRY}, {})
        self.assertEqual(proof, c.digest({'roots': [A], 'metadata': {A: ENTRY}}))
        verifies = [args for kind, args, _ in calls if kind == 'run']
        self.assertEqual(len(verifies), 1)
        self.assertIn('--no-contents', verifies[0])
        self.assertIn('--sigs-needed', verifies[0])
        self.assertNotIn('copy', verifies[0])

    def test_niks3_paths_need_the_niks3_key_and_upstream_paths_the_upstream_key(self):
        root = dict(ENTRY, references=[B])
        info, run, calls = self.commands({c.CACHE: {A: root}, c.UPSTREAM: {B: ENTRY}})
        with patch.object(c, 'info', side_effect=info), patch.object(c, 'run', side_effect=run):
            c.verify_published([A], {A: root, B: ENTRY}, {})
        verifies = {args[args.index('--store')+1]: (args, env) for kind, args, env in calls if kind == 'run'}
        self.assertEqual(set(verifies), {c.CACHE, c.UPSTREAM})
        cache_config = verifies[c.CACHE][1]['NIX_CONFIG'].splitlines()[-1]
        upstream_config = verifies[c.UPSTREAM][1]['NIX_CONFIG'].splitlines()[-1]
        self.assertEqual(cache_config, 'trusted-public-keys = ' + c.KEY)
        self.assertEqual(upstream_config, 'trusted-public-keys = ' + c.UPSTREAM_KEY)
        self.assertIn(A, verifies[c.CACHE][0]); self.assertNotIn(B, verifies[c.CACHE][0])
        self.assertIn(B, verifies[c.UPSTREAM][0])

    def test_missing_root_fails_and_never_falls_back_to_upstream(self):
        info, run, calls = self.commands({c.CACHE: {}, c.UPSTREAM: {A: ENTRY}})
        with patch.object(c, 'info', side_effect=info), patch.object(c, 'run', side_effect=run):
            with self.assertRaises(ValueError): c.verify_published([A], {A: ENTRY}, {})
        self.assertFalse(any(store == c.UPSTREAM for kind, _, store in calls if kind == 'info'))

    def test_path_missing_everywhere_fails(self):
        root = dict(ENTRY, references=[B])
        info, run, _ = self.commands({c.CACHE: {A: root}, c.UPSTREAM: {}})
        with patch.object(c, 'info', side_effect=info), patch.object(c, 'run', side_effect=run):
            with self.assertRaises(ValueError): c.verify_published([A], {A: root, B: ENTRY}, {})

    def test_bad_signature_fails(self):
        info, run, _ = self.commands({c.CACHE: {A: ENTRY}}, signatures_ok=False)
        with patch.object(c, 'info', side_effect=info), patch.object(c, 'run', side_effect=run):
            with self.assertRaises(c.CommandFailure) as raised: c.verify_published([A], {A: ENTRY}, {})
        self.assertEqual(raised.exception.category, 'cache-signature')

    def test_lookup_failures_other_than_missing_are_not_masked(self):
        def info(paths, env, store):
            raise c.CommandFailure('authorization (exit 1)', 'authorization')
        with patch.object(c, 'info', side_effect=info), patch.object(c, 'run', return_value=''):
            with self.assertRaises(c.CommandFailure): c.verify_published([A], {A: ENTRY}, {})

    def test_missing_dependency_is_isolated_within_a_large_batch(self):
        names = ['/nix/store/' + format(n, '032d').translate(str.maketrans('0123456789', 'abcdfghijk')) + '-dep' for n in range(200)]
        lost = names[137]
        expected = {p: ENTRY for p in names}
        expected[A] = dict(ENTRY, references=names)
        cache = {p: e for p, e in expected.items() if p != lost}
        info, run, calls = self.commands({c.CACHE: cache, c.UPSTREAM: {lost: ENTRY}})
        with patch.object(c, 'info', side_effect=info), patch.object(c, 'run', side_effect=run):
            c.verify_published([A], expected, {})
        upstream = [paths for kind, paths, store in calls if kind == 'info' and store == c.UPSTREAM]
        self.assertEqual(upstream, [(lost,)])
        lookups = [paths for kind, paths, store in calls if kind == 'info' and store == c.CACHE]
        self.assertLess(len(lookups), 40)

    def test_reference_or_size_mismatch_is_rejected_and_same_reference_rebuild_adopted(self):
        cached = dict(ENTRY, narHash='sha256-'+'B'*43+'=')
        info, run, _ = self.commands({c.CACHE: {A: cached}})
        with patch.object(c, 'info', side_effect=info), patch.object(c, 'run', side_effect=run), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(c.verify_published([A], {A: ENTRY}, {}), c.digest({'roots': [A], 'metadata': {A: cached}}))
        info, run, _ = self.commands({c.CACHE: {A: dict(ENTRY, references=[A])}})
        with patch.object(c, 'info', side_effect=info), patch.object(c, 'run', side_effect=run), \
                contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(ValueError): c.verify_published([A], {A: ENTRY}, {})
        root = dict(ENTRY, references=[B])
        info, run, _ = self.commands({c.CACHE: {A: root}, c.UPSTREAM: {B: dict(ENTRY, narSize=99)}})
        with patch.object(c, 'info', side_effect=info), patch.object(c, 'run', side_effect=run), \
                contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(ValueError): c.verify_published([A], {A: root, B: ENTRY}, {})

    def test_incomplete_or_empty_closures_cannot_be_green(self):
        with self.assertRaises(ValueError): c.verify_published([A], {A: dict(ENTRY, references=[B])}, {})
        with self.assertRaises(ValueError): c.verify_published([], {}, {})

    def test_missing_path_diagnostics_are_classified(self):
        self.assertEqual(c.failure_category("error: path '/nix/store/x' is not valid"), 'missing-input-or-output')
        self.assertEqual(c.failure_category("path '/nix/store/x' is untrusted"), 'cache-signature')


class NativeCheckSelection(unittest.TestCase):
    def test_paused_native_checks_include_paused_packages_and_checks(self):
        rules = {'pausedPackages': ['horizon', 'horizon-server'], 'pausedChecks': ['horizon-server-module']}
        checks = ['horizon', 'horizon-server', 'horizon-server-module', 'horizon-darwin-module', 'real-test']
        self.assertEqual(c.paused_native_checks(rules, checks),
                         {'horizon', 'horizon-server', 'horizon-server-module'})
        self.assertEqual(c.paused_native_checks({}, checks), set())

    def test_checks_reusing_inventory_outputs_are_skipped(self):
        outputs = {'hello': [A], 'multi': [A, B], 'real-test': ['/nix/store/' + 'c'*32 + '-test']}
        self.assertEqual(c.distinct_checks(outputs, [A]), ['multi', 'real-test'])
        self.assertEqual(c.distinct_checks(outputs, [A, B]), ['real-test'])
        self.assertEqual(c.distinct_checks({}, [A]), [])

    def test_check_outputs_are_validated(self):
        for value in [[], {'x': []}, {'x': ['/tmp/x']}, {'x': [A + '.drv']}]:
            with self.subTest(value=value), patch.object(c, 'run', return_value=json.dumps(value)):
                with self.assertRaises(ValueError): c.native_check_outputs('git+file:///x', 'x86_64-linux', {})
        with patch.object(c, 'run', return_value=json.dumps({'x': [A]})) as run:
            self.assertEqual(c.native_check_outputs('git+file:///x', 'x86_64-linux', {}), {'x': [A]})
        self.assertIn('max-jobs', run.call_args.args)


class LiveProgress(unittest.TestCase):
    ENV = {'STATUS_TOKEN': 'synthetic', 'GITHUB_SERVER_URL': 'https://github.com',
           'GITHUB_REPOSITORY': 'dweee/fixture', 'GITHUB_RUN_ID': '42'}

    def setUp(self):
        saved = dict(c.PROGRESS)
        self.addCleanup(lambda: (c.PROGRESS.clear(), c.PROGRESS.update(saved)))
        c.PROGRESS.update(system='x86_64-linux', sha='a'*40, id=None, last=0.0, disabled=False)

    def test_one_check_run_is_created_then_updated_and_completed(self):
        calls = []
        def request(method, path, body):
            calls.append((method, path, body))
            return {'id': 7} if method == 'POST' else {}
        with patch.dict(c.os.environ, self.ENV, clear=True), patch.object(c, 'progress_request', side_effect=request):
            self.assertTrue(c.progress('target 1/3 alpha', force=True))
            self.assertFalse(c.progress('target 2/3 beta'))
            self.assertTrue(c.progress('target 3/3 gamma', force=True))
            self.assertTrue(c.progress('passed', state='success'))
        self.assertEqual([m for m, _, _ in calls], ['POST', 'PATCH', 'PATCH'])
        self.assertEqual(calls[0][2]['name'], 'release progress / x86_64-linux')
        self.assertEqual(calls[0][2]['head_sha'], 'a'*40)
        self.assertEqual(calls[0][2]['details_url'], 'https://github.com/dweee/fixture/actions/runs/42')
        self.assertEqual(calls[1][1], '/check-runs/7')
        self.assertEqual(calls[1][2]['output']['title'], 'x86_64-linux target 3/3 gamma')
        self.assertEqual((calls[2][2]['status'], calls[2][2]['conclusion']), ('completed', 'success'))

    def test_progress_is_inert_without_a_trusted_github_token(self):
        for env in [{}, dict(self.ENV, STATUS_TOKEN=''), dict(self.ENV, GITHUB_SERVER_URL='https://git.monke.fail')]:
            with self.subTest(env=env), patch.dict(c.os.environ, env, clear=True), \
                    patch.object(c, 'progress_request') as request:
                self.assertFalse(c.progress('target 1/1 alpha', force=True))
                request.assert_not_called()

    def test_progress_failure_never_fails_the_gate_and_stops_further_calls(self):
        with patch.dict(c.os.environ, self.ENV, clear=True), \
                patch.object(c, 'progress_request', side_effect=OSError('offline')) as request, \
                contextlib.redirect_stderr(io.StringIO()):
            self.assertFalse(c.progress('target 1/1 alpha', force=True))
            self.assertFalse(c.progress('failed', state='failure'))
        self.assertEqual(request.call_count, 1)

    def test_status_token_never_reaches_nix_or_the_publisher(self):
        captured = {}
        def stop(rules, system, env):
            captured['env'] = env
            raise ValueError('stop')
        with patch.dict(c.os.environ, dict(self.ENV, PATH='/bin'), clear=True), \
                patch.object(c, 'policy', return_value={'forge': 'github', 'targets': {'x86_64-linux': []}}), \
                patch.object(c, 'source', return_value='a'*40), patch.object(c, 'progress', return_value=False), \
                patch.object(c, 'native_platform_ready', side_effect=stop):
            with self.assertRaises(ValueError): c.build('x86_64-linux')
        self.assertNotIn('STATUS_TOKEN', captured['env'])


class RetentionPins(unittest.TestCase):
    RULES = {'repository': 'dweee/fixture', 'forge': 'github', 'remote': 'https://github.com/dweee/fixture.git'}
    MANIFEST = '/nix/store/' + 'm'*32 + '-release-roots'

    def test_pin_names_are_fixed_roles_per_repository_and_system(self):
        self.assertEqual(c.pin_name(self.RULES, 'x86_64-linux', 'tested'), 'dweee-fixture.x86_64-linux.tested')
        self.assertEqual(c.pin_name(self.RULES, 'aarch64-darwin', 'stable'), 'dweee-fixture.aarch64-darwin.stable')
        for system, role in [('x86_64-linux', 'tested-recent-4'), ('x86_64-linux', 'arbitrary'), ('riscv64-linux', 'tested')]:
            with self.subTest(role=role), self.assertRaises(ValueError): c.pin_name(self.RULES, system, role)

    def test_recorded_manifests_become_role_pins_and_older_releases_are_reported(self):
        records = {'a'*40: {'retention': {'x86_64-linux': self.MANIFEST}}, 'b'*40: {'proofs': {}}}
        roles = {'tested': 'a'*40, 'stable': 'b'*40}
        with contextlib.redirect_stdout(io.StringIO()) as output:
            pins = c.retention_pins(self.RULES, 'x86_64-linux', records, roles)
        self.assertEqual(pins, {'dweee-fixture.x86_64-linux.tested': self.MANIFEST})
        self.assertIn('stable predates retention manifests', output.getvalue())
        self.assertEqual(c.retention_pins(self.RULES, 'aarch64-linux', records, {'tested': 'a'*40}), {})
        with self.assertRaises(ValueError):
            c.retention_pins(self.RULES, 'x86_64-linux', {'a'*40: {'retention': {'x86_64-linux': A}}}, {'tested': 'a'*40})

    def test_recovery_releases_are_pinned_before_the_candidate(self):
        calls = []
        def run(*args, env=None):
            calls.append(args)
            return ''
        records = {'a'*40: {'retention': {'x86_64-linux': self.MANIFEST}}}
        with tempfile.TemporaryDirectory() as directory, \
                patch.object(c, 'release_ledger', return_value=(records, {'tested': 'a'*40})), \
                patch.object(c, 'release_manifest', return_value=self.MANIFEST), \
                patch.object(c, 'run', side_effect=run), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(c.pin_release(self.RULES, 'x86_64-linux', [A], {}, {}, directory), self.MANIFEST)
        self.assertIn('--pins', calls[0])
        self.assertIn('--pin', calls[1])
        self.assertEqual(calls[1][calls[1].index('--pin')+1], 'dweee-fixture.x86_64-linux.candidate')

    def pin_with_report(self, report):
        records = {'a'*40: {'retention': {'x86_64-linux': self.MANIFEST}}}
        calls = []
        def run(*args, env=None):
            calls.append(args)
            return report if '--pins' in args else ''
        with tempfile.TemporaryDirectory() as directory, \
                patch.object(c, 'release_ledger', return_value=(records, {'stable': 'a'*40, 'tested': 'a'*40})), \
                patch.object(c, 'release_manifest', return_value=self.MANIFEST), \
                patch.object(c, 'run', side_effect=run), contextlib.redirect_stdout(io.StringIO()) as output:
            manifest = c.pin_release(self.RULES, 'x86_64-linux', [A], {}, {}, directory)
        return manifest, calls, output.getvalue()

    def test_a_collected_advertised_release_does_not_block_its_replacement(self):
        manifest, calls, output = self.pin_with_report('["dweee-fixture.x86_64-linux.stable"]')
        self.assertEqual(manifest, self.MANIFEST)
        self.assertIn('--allow-missing', calls[0])
        self.assertIn('--pin', calls[1])
        self.assertIn('::warning::The advertised release behind pin dweee-fixture.x86_64-linux.stable', output)
        self.assertNotIn('/nix/store', output)

    def test_an_unexpected_pin_report_is_an_error(self):
        for report in ['["someone-else.x86_64-linux.stable"]', '{"a": 1}', 'not json']:
            with self.subTest(report=report), self.assertRaises(ValueError): self.pin_with_report(report)

    def pin_advertised(self, channel, report, **policy):
        other = '/nix/store/' + 'n'*32 + '-release-roots'
        records = {'a'*40: {'retention': {'x86_64-linux': self.MANIFEST, 'aarch64-linux': other}},
                   'b'*40: {'retention': {'x86_64-linux': other}}}
        self.selected = []
        def run(*args, env=None):
            self.selected.append(json.loads(Path(args[args.index('--pins')+1]).read_text()))
            return report
        with patch.object(c, 'policy', return_value={**self.RULES, 'targets': {'x86_64-linux': [], 'aarch64-linux': []}, **policy}), \
                patch.object(c, 'release_ledger', return_value=(records, {'tested': 'a'*40, 'stable': 'b'*40})), \
                patch.object(c, 'run', side_effect=run), contextlib.redirect_stdout(io.StringIO()) as output:
            c.pin_advertised(channel)
        return output.getvalue()

    def test_promotion_pins_every_advertised_release_from_the_ledger(self):
        self.assertIn('Pinned 3 of 3', self.pin_advertised('tested', '[]'))
        self.assertEqual(set(self.selected[0]), {'dweee-fixture.x86_64-linux.tested', 'dweee-fixture.aarch64-linux.tested',
                                                 'dweee-fixture.x86_64-linux.stable'})

    def test_promotion_pins_systems_outside_the_current_targets(self):
        # A cache-only system, and a release whose system the policy has since dropped.
        for policy in [{'cacheOnlySystems': ['aarch64-linux']}, {}]:
            with self.subTest(policy=policy):
                self.assertIn('Pinned 3 of 3', self.pin_advertised('tested', '[]', targets={'x86_64-linux': []}, **policy))
                self.assertIn('dweee-fixture.aarch64-linux.tested', self.selected[0])

    def test_only_the_promoted_channel_must_still_be_cached(self):
        stable = '["dweee-fixture.x86_64-linux.stable"]'
        self.assertIn('::warning::', self.pin_advertised('tested', stable))
        with self.assertRaises(c.CacheMissing): self.pin_advertised('stable', stable)

    def test_promotion_records_validated_retention_manifests(self):
        rules = {'targets': {'x86_64-linux': []}, 'remote': 'https://github.com/dweee/fixture.git',
                 'repository': 'dweee/fixture', 'branch': 'main'}
        with patch.object(c, 'policy', return_value=rules):
            for retention in [{'x86_64-linux': A}, {'aarch64-linux': self.MANIFEST}]:
                with self.subTest(retention=retention), self.assertRaises(ValueError):
                    c.promote('tested', 'a'*40, {'x86_64-linux': 'b'*64}, retention)
        messages = []
        def run(*args, env=None):
            if args[:2] == ('git', 'rev-parse'): return 'a'*40
            if 'tag' in args and '-m' in args: messages.append(json.loads(args[args.index('-m')+1]))
            return ''
        with patch.object(c, 'policy', return_value=rules), patch.object(c, 'run', side_effect=run), \
                patch.dict(c.os.environ, {'CHANNEL_TOKEN': 'fixture'}), contextlib.redirect_stdout(io.StringIO()):
            c.promote('tested', 'a'*40, {'x86_64-linux': 'b'*64}, {'x86_64-linux': self.MANIFEST})
        self.assertEqual(messages[0]['retention'], {'x86_64-linux': self.MANIFEST})
        self.assertIs(messages[0]['activationAuthorized'], False)


class RetentionSelection(unittest.TestCase):
    def test_advertised_old_stable_and_three_recent_releases_are_kept(self):
        with tempfile.TemporaryDirectory() as directory:
            repo = Path(directory)/'source'
            def git(*args, env=None):
                return c.subprocess.check_output(['git','-C',str(repo),*args], env=env, stderr=c.subprocess.PIPE, text=True).strip()
            c.subprocess.run(['git','init','-q','-b','main',str(repo)],check=True)
            git('config','user.name','Fixture')
            git('config','user.email','fixture@example.invalid')
            revisions=[]
            for number in range(5):
                (repo/'file').write_text(str(number))
                git('add','file')
                git('commit','-qm','Fixture '+str(number))
                sha=git('rev-parse','HEAD')
                revisions.append(sha)
                env=dict(c.os.environ,GIT_COMMITTER_DATE='2020-01-0'+str(number+1)+'T00:00:00Z')
                git('tag','-a','tested-'+sha,'-m',json.dumps({'commit':sha}),env=env)
            git('tag','-a','stable-'+revisions[0],revisions[0],'-m',json.dumps({'commit':revisions[0]}))
            git('branch','tested',revisions[-1])
            git('branch','stable',revisions[0])
            git('config','uploadpack.allowFilter','true')
            with patch.object(c,'run',side_effect=c.run) as run:
                records=c.release_refs({'forge':'github','remote':repo.as_uri()})
            fetch=next(call.args for call in run.call_args_list if 'fetch' in call.args)
            self.assertIn('--depth=1',fetch); self.assertIn('--filter=tree:0',fetch)
            self.assertEqual(set(records),{revisions[-1],revisions[0]})
            records,roles=c.release_ledger({'forge':'github','remote':repo.as_uri()})
            self.assertEqual(roles,{'tested':revisions[-1],'stable':revisions[0]})
            self.assertTrue(set(roles.values())<=set(records))


@unittest.skipUnless(shutil.which('nix'), 'Nix required for whole-flake evaluation fixture')
class WholeFlakeEvaluation(unittest.TestCase):
    def test_cache_roots_and_checks_are_selected_from_the_complete_flake(self):
        with tempfile.TemporaryDirectory() as directory:
            repo = Path(directory)/'source'
            repo.mkdir()
            def git(*args):
                return subprocess.check_output(['git','-C',str(repo),*args],stderr=subprocess.PIPE,text=True).strip()
            git('init','-q','-b','main')
            git('config','user.name','Fixture')
            git('config','user.email','fixture@example.invalid')
            (repo/'flake.nix').write_text('''{ outputs = { self }: {
              packages.x86_64-linux.default = { wrongDefault = true; };
              packages.x86_64-linux.fixture = {
                outputs = [ "out" ]; out.outPath = "'''+A+'''";
              };
              checks.x86_64-linux.smoke = 1;
            }; }''')
            git('add','flake.nix')
            git('commit','-qm','Fixture whole flake')
            flake = 'git+'+repo.as_uri()+'?rev='+git('rev-parse','HEAD')
            rules = {'targets':{'x86_64-linux':[{'attribute':'packages.x86_64-linux.fixture'}]}}
            self.assertEqual(c.evaluated_roots(rules,'x86_64-linux',flake=flake),[A])
            self.assertEqual(c.native_check_names(flake,'x86_64-linux',dict(os.environ)),['smoke'])
            self.assertEqual(c.native_check_names(flake,'aarch64-linux',dict(os.environ)),[])


class BuildDependencies(unittest.TestCase):
    def test_recursive_graph_tracks_all_outputs_in_both_json_formats(self):
        graph = {'/nix/store/' + 'c'*32 + '-root.drv': {'outputs': {'out': {'path': A}, 'dev': {'path': B}}}}
        relative = {key.removeprefix('/nix/store/'): {'outputs': {name: {'path': value['path'].removeprefix('/nix/store/')} for name, value in entry['outputs'].items()}} for key, entry in graph.items()}
        for document in (graph, {'version': 3, 'derivations': graph}, {'version': 4, 'derivations': relative}):
            with patch.object(c, 'run', return_value=json.dumps(document)) as run:
                self.assertEqual(c.derivation_output_paths('fixture#package', {}), {A, B})
                self.assertIn('--recursive', run.call_args.args)
                self.assertNotIn('build', run.call_args.args)

    def test_json4_fixed_output_identities_are_resolved_by_nix_without_building(self):
        drv = '/nix/store/' + 'c'*32 + '-fetch.drv'
        graph = {'version': 4, 'derivations': {drv.removeprefix('/nix/store/'): {
            'outputs': {'out': {'hash': 'sha256-fixture', 'method': 'flat'}}}}}
        with patch.object(c, 'run', side_effect=[json.dumps(graph), B]) as run:
            self.assertEqual(c.derivation_output_paths('fixture#package', {}), {B})
            self.assertEqual(run.call_args.args, ('nix-store', '--query', '--outputs', drv))

    def test_unresolved_or_invalid_graph_outputs_fail_before_build(self):
        for output in ({}, {'path': None}, {'path': '/tmp/arbitrary'}, {'path': A + '.drv'}):
            graph = {'/nix/store/' + 'c'*32 + '-root.drv': {'outputs': {'out': output}}}
            with patch.object(c, 'run', return_value=json.dumps(graph)) as run:
                with self.assertRaises(ValueError): c.derivation_output_paths('fixture#package', {})
                self.assertEqual(run.call_count, 1)

    def test_only_valid_graph_outputs_are_selected_without_substitution(self):
        for document in ({A: None, B: dict(ENTRY, signatures=[])},
                         [None, dict(ENTRY, path=B, signatures=[])]):
            with patch.object(c, 'run', return_value=json.dumps(document)) as run:
                self.assertEqual(c.completed_build_outputs({A, B}, {}), [B])
                args = run.call_args.args
                self.assertEqual(args[:3], ('nix', 'path-info', '--json'))
                self.assertEqual(args[args.index('substituters')+1], '')
                self.assertEqual(args[args.index('extra-substituters')+1], '')
                self.assertNotIn('--all', args)
                self.assertNotIn('build', args)

    def test_unrelated_store_outputs_cannot_enter_dependency_publication(self):
        unrelated = '/nix/store/' + 'd'*32 + '-unrelated-private-output'
        with patch.object(c, 'run', return_value=json.dumps({unrelated: ENTRY})):
            with self.assertRaises(ValueError): c.completed_build_outputs({A, B}, {})

    def test_public_cache_pairs_match_the_reviewed_substituters(self):
        config = c.module('cache-config.py')
        expected = {
            'https://install.determinate.systems': 'cache.flakehub.com-3',
            'https://cache.lix.systems': 'cache.lix.systems',
            'https://nix-community.cachix.org': 'nix-community.cachix.org-1',
            'https://cache.nixos.org/': 'cache.nixos.org-1',
            'https://ai.cachix.org': 'ai.cachix.org-1',
            'https://cache.numtide.com': 'niks3.numtide.com-1',
            'https://codex-desktop-linux.cachix.org': 'codex-desktop-linux.cachix.org-1',
            'https://nix-on-droid.cachix.org': 'nix-on-droid.cachix.org-1',
            'https://virby-nix-darwin.cachix.org': 'virby-nix-darwin.cachix.org-1',
            'https://cache.nixos-cuda.org': 'cache.nixos-cuda.org',
            'https://cache.flox.dev': 'flox-cache-public-1',
        }
        self.assertEqual(set(config.PUBLIC), set(expected))
        self.assertEqual({url: key.split(':', 1)[0] for url, key in config.PUBLIC_CACHES.items()}, expected)

    @staticmethod
    def public_response(url, body=b'', *, status=200, headers=None):
        response = contextlib.closing(io.BytesIO(body))
        response.thing.status = status
        response.thing.url = url
        response.thing.headers = headers or {}
        return response

    def public_nar_response(self, url, size):
        return self.public_response(url, b'x', status=206, headers={'Content-Range': f'bytes 0-0/{size}'})

    def test_path_with_both_niks3_and_public_signatures_uses_live_public_proof(self):
        local = dict(ENTRY, signatures=['niks3.monke.fail-1:fixture', 'niks3.numtide.com-1:fixture'])
        origin = 'https://cache.numtide.com'
        narinfo = (f'StorePath: {A}\nURL: nar/example.nar.zst\nFileSize: 160\n'
                   'Sig: niks3.numtide.com-1:fixture\nSig: niks3.monke.fail-1:fixture\n')
        calls = []

        def request(req, timeout):
            byte_range = req.get_header('Range')
            calls.append((req.get_method(), req.full_url, byte_range))
            if byte_range is not None:
                return self.public_nar_response(req.full_url, 160)
            return self.public_response(req.full_url, narinfo.encode())

        def verify(paths, cache, reader, *, deadline):
            self.assertEqual(paths, [A])
            file = next(Path(cache.removeprefix('file://')).glob('*.narinfo'))
            self.assertEqual(file.read_bytes(), narinfo.encode())
            self.assertTrue(reader['NIX_CONFIG'].splitlines()[-1].startswith('trusted-public-keys = niks3.numtide.com-1:'))

        with patch.object(c, 'run', return_value=json.dumps({A: local})), \
                patch.object(c, 'build_opener', return_value=SimpleNamespace(open=request)), \
                patch.object(c, 'info', return_value={A: ENTRY}), \
                patch.object(c, 'verify_signatures', side_effect=verify) as check:
            self.assertEqual(c.completed_build_outputs({A}, {}), [])
            check.assert_called_once()
        self.assertEqual(calls, [('GET', origin + '/' + 'a'*32 + '.narinfo', None),
                                 ('GET', origin + '/nar/example.nar.zst', 'bytes=0-0')])

    def test_unauthorized_or_missing_public_narinfo_is_retained(self):
        local = dict(ENTRY, signatures=['cache.flakehub.com-3:fixture'])
        for status in (401, 403, 404):
            with self.subTest(status=status), patch.object(c, 'run', return_value=json.dumps({A: local})), \
                    patch.object(c, 'build_opener') as opener, patch.object(c, 'verify_signatures') as verify:
                url = 'https://install.determinate.systems/' + 'a'*32 + '.narinfo'
                opener.return_value.open.side_effect = HTTPError(url, status, 'fixture', {}, None)
                self.assertEqual(c.completed_build_outputs({A}, {}), [A])
                self.assertEqual(opener.return_value.open.call_args.args[0].full_url, url)
                verify.assert_not_called()

    def test_public_probe_rejections_keep_the_output(self):
        origin = 'https://cache.numtide.com'
        local = dict(ENTRY, signatures=['niks3.numtide.com-1:fixture'])
        wire = f'StorePath: {A}\nURL: nar/example.nar.zst\nFileSize: 160\nSig: niks3.numtide.com-1:fixture\n'.encode()
        cases = [
            (wire.replace(A.encode(), B.encode()), None, 1),
            (wire.replace(b'Sig:', b'Comment:'), None, 1),
            (wire + b'x' * 65536, None, 1),
            (wire.replace(b'nar/example.nar.zst', b'https://niks3.monke.fail/nar'), None, 1),
            (wire.replace(b'nar/example.nar.zst', b'https://cache.lantian.pub/nar'), None, 1),
            (wire.replace(b'nar/example.nar.zst', b'https://other.example/nar'), None, 1),
            (wire, 404, 2),
            (wire, TimeoutError(), 2),
        ]
        for body, nar_error, count in cases:
            def request(req, timeout):
                if req.full_url.endswith('.narinfo'):
                    return self.public_response(req.full_url, body)
                self.assertEqual(req.full_url, origin + '/nar/example.nar.zst')
                if isinstance(nar_error, Exception):
                    raise nar_error
                raise HTTPError(req.full_url, nar_error, 'fixture', {}, None)
            with self.subTest(nar_error=nar_error, calls=count), \
                    patch.object(c, 'run', return_value=json.dumps({A: local})), \
                    patch.object(c, 'build_opener') as opener, patch.object(c, 'info') as verify:
                opener.return_value.open.side_effect = request
                self.assertEqual(c.completed_build_outputs({A}, {}), [A])
                self.assertEqual(opener.return_value.open.call_count, count)
                verify.assert_not_called()

    def test_head_success_does_not_hide_a_forbidden_nar_get(self):
        local = dict(ENTRY, signatures=['niks3.numtide.com-1:fixture'])
        wire = f'StorePath: {A}\nURL: nar/example.nar.zst\nFileSize: 160\nSig: niks3.numtide.com-1:fixture\n'.encode()

        def request(req, timeout):
            if req.full_url.endswith('.narinfo'):
                return self.public_response(req.full_url, wire)
            if req.get_method() == 'HEAD':
                return self.public_response(req.full_url)
            self.assertEqual(req.get_header('Range'), 'bytes=0-0')
            raise HTTPError(req.full_url, 403, 'fixture', {}, None)

        with patch.object(c, 'run', return_value=json.dumps({A: local})), \
                patch.object(c, 'build_opener', return_value=SimpleNamespace(open=request)), \
                patch.object(c, 'info', return_value={A: ENTRY}), patch.object(c, 'verify_signatures') as verify:
            self.assertEqual(c.completed_build_outputs({A}, {}), [A])
            verify.assert_not_called()

    def test_nar_probe_validates_range_and_bounds_the_read(self):
        origin = 'https://cache.numtide.com'
        key = 'niks3.numtide.com-1:fixture'
        base = f'StorePath: {A}\nURL: nar/example.nar.zst\nSig: {key}\n'.encode()
        without_size = base + b'Compression: zstd\n'
        wire = without_size + b'FileSize: 160\n'
        for narinfo_body, status, headers, body, expected in (
            (wire, 206, {'Content-Range': 'bytes 0-0/160'}, b'x', wire),
            (wire, 206, {'Content-Range': 'bytes 0-0/1'}, b'x', None),
            (without_size, 206, {'Content-Range': 'bytes 0-0/160'}, b'\x28', without_size),
            (without_size, 206, {'Content-Range': 'bytes 0-0/71447'}, b'\x28', without_size),
            (without_size, 206, {'Content-Range': 'bytes 0-0/71447'}, b'<', None),
            (without_size, 206, {'Content-Range': 'bytes 0-0/0'}, b'\x28', None),
            (base + b'Compression: unknown\n', 206, {'Content-Range': 'bytes 0-0/71447'}, b'\x28', None),
            (base, 206, {'Content-Range': 'bytes 0-0/71447'}, b'\x28', None),
            (wire, 206, {'Content-Range': 'bytes 0-0/160'}, b'', None),
            (wire, 206, {'Content-Range': 'bytes 1-1/160'}, b'x', None),
            (wire, 206, {'Content-Range': 'bytes 0-0/160', 'Content-Length': '160'}, b'x', None),
            (wire, 206, {}, b'x', None),
            (wire, 200, {'Content-Type': 'text/html', 'Content-Length': '12'}, b'<p>error</p>', None),
        ):
            response = self.public_response(origin + '/nar/example.nar.zst', body, status=status, headers=headers)
            narinfo = self.public_response(origin + '/fixture.narinfo', narinfo_body)
            with self.subTest(status=status, headers=headers, body=body, narinfo=narinfo_body), \
                    patch.object(response.thing, 'read', wraps=response.thing.read) as read, \
                    patch.object(c, 'build_opener') as opener:
                opener.return_value.open.side_effect = [narinfo, response]
                item = (origin, key, A)
                results = list(c.probe_public_caches([item], c.time.monotonic() + 5))
                self.assertEqual(results, [(item, expected, 'nar-miss' if expected is None else None)])
                if expected is not None or body == b'<':
                    read.assert_called_once_with(1)
                if narinfo_body in (wire, without_size):
                    self.assertTrue(response.thing.closed)
                else:
                    opener.return_value.open.assert_called_once()
                    response.thing.close()

    def test_nar_probe_miss_logs_kept_paths_to_stderr(self):
        local = dict(ENTRY, signatures=['niks3.numtide.com-1:fixture'])
        stderr, stdout = io.StringIO(), io.StringIO()
        with contextlib.redirect_stderr(stderr), contextlib.redirect_stdout(stdout), \
                patch.object(c, 'public_narinfo', side_effect=c.NarProbeMiss):
            self.assertEqual(c.served_build_outputs({A: local}, {}), set())
        self.assertEqual(stderr.getvalue(), 'Public NAR probe failed; kept 1 paths.\n')
        self.assertEqual(stdout.getvalue(), '')

    def test_public_redirects_are_misses(self):
        handler = c.PublicCacheRedirect()
        origin = 'https://cache.numtide.com'
        request = c.Request(origin + '/input', headers={'Range': 'bytes=0-0'})
        for target in (origin + '/same', 'http://cache.numtide.com/input', 'https://other.example/input',
                       'https://niks3.monke.fail/input', 'https://cache.lantian.pub/input'):
            with self.subTest(target=target):
                self.assertIsNone(handler.redirect_request(request, None, 302, 'fixture', {}, target))

    def test_origin_cutoff_keeps_paths_and_allows_other_origins(self):
        bad = dict(ENTRY, signatures=['niks3.numtide.com-1:fixture'])
        good = dict(ENTRY, signatures=['cache.nixos.org-1:fixture'])
        entries = {A: bad, B: bad, A + '-third': bad, B + '-other': good}

        def probe(origin, key, path, deadline):
            if origin == 'https://cache.numtide.com':
                raise TimeoutError
            return b'wire'

        log = io.StringIO()
        with contextlib.redirect_stderr(log), patch.object(c, 'METADATA_WORKERS', 1), \
                patch.object(c, 'PUBLIC_ORIGIN_FAILURES', 2), patch.object(c, 'public_narinfo', side_effect=probe) as probe, \
                patch.object(c, 'info', return_value={B + '-other': ENTRY}), patch.object(c, 'verify_signatures'):
            self.assertEqual(c.served_build_outputs(entries, {}), {B + '-other'})
        self.assertEqual(probe.call_count, 3)
        self.assertIn('origin cutoff reached; kept 1 paths', log.getvalue())
        self.assertIn('probing unavailable or incomplete; kept 3 paths', log.getvalue())

    def test_failed_nix_parse_retains_every_path_in_the_batch(self):
        local = dict(ENTRY, signatures=['cache.nixos.org-1:fixture'])
        with patch.object(c, 'public_narinfo', return_value=b'wire'), \
                patch.object(c, 'run', return_value=json.dumps({A: local, B: local})), \
                patch.object(c, 'info', side_effect=c.CommandFailure('malformed narinfo')) as info, \
                patch.object(c, 'verify_signatures') as verify:
            self.assertEqual(c.completed_build_outputs({A, B}, {}), [A, B])
        self.assertEqual(set(info.call_args.args[0]), {A, B})
        verify.assert_not_called()

    def test_shared_deadline_does_not_wait_for_a_stalled_probe(self):
        blocked, release = Event(), Event()

        def stall(*args):
            blocked.set()
            release.wait(timeout=5)

        log = io.StringIO()
        local = dict(ENTRY, signatures=['cache.nixos.org-1:fixture'])
        try:
            with contextlib.redirect_stderr(log), patch.object(c, 'PUBLIC_PROBE_SECONDS', 0.2), \
                    patch.object(c, 'run', return_value=json.dumps({A: local, B: local})), \
                    patch.object(c, 'public_narinfo', side_effect=stall):
                self.assertEqual(c.completed_build_outputs({A, B}, {}), [A, B])
                self.assertTrue(blocked.is_set())
                self.assertIn('deadline or origin cutoff reached; kept 2 paths', log.getvalue())
                self.assertIn('probing unavailable or incomplete; kept 2 paths', log.getvalue())
        finally:
            release.set()

    def test_blocked_origin_leaves_probe_workers_for_healthy_origin(self):
        release = Event()
        bad_calls = c.SimpleQueue()
        bad_origin = 'https://cache.numtide.com'
        bad = [(bad_origin, 'bad-key', f'{A}-{index}') for index in range(c.METADATA_WORKERS)]
        good = ('https://cache.nixos.org', 'good-key', B)

        def probe(origin, key, path, deadline):
            if origin == bad_origin:
                bad_calls.put(path)
                release.wait(timeout=5)
            else:
                return b'wire'

        try:
            with patch.object(c, 'public_narinfo', side_effect=probe):
                results = list(c.probe_public_caches([*bad, good], c.time.monotonic() + 0.5))
            self.assertEqual(results, [(good, b'wire', None)])
            self.assertEqual(bad_calls.qsize(), c.PUBLIC_ORIGIN_WORKERS)
        finally:
            release.set()

    def test_public_lookup_skips_ineligible_outputs_and_preserves_uncovered_references(self):
        entries = (
            dict(ENTRY, signatures=['hydra.nixos.org-1:fixture', 'niks3.monke.fail-1:fixture', 'lantian:fixture']),
            dict(ENTRY, signatures=['cache.nixos.org-1:fixture'], ultimate=True),
            dict(ENTRY, signatures=['cache.nixos.org-1:fixture'], references=[B]),
        )
        for entry in entries:
            with self.subTest(entry=entry), patch.object(c, 'run', return_value=json.dumps({A: entry})), \
                    patch.object(c, 'build_opener') as opener:
                self.assertEqual(c.completed_build_outputs({A}, {}), [A])
                opener.assert_not_called()

    @unittest.skipUnless(shutil.which('nix'), 'Nix required for signed cache fixture')
    def test_public_proof_cryptographically_binds_local_metadata(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            env = dict(os.environ, NIX_REMOTE=f'local?root={root / "store"}',
                       NIX_CONFIG='experimental-features = nix-command flakes\n')
            artifact = root / 'fixture'
            artifact.write_text('Signed public build output fixture\n')
            path = c.run('nix', 'store', 'add-path', str(artifact), env=env)
            c.run('nix-store', '--generate-binary-cache-key', 'public-fixture',
                  str(root/'secret'), str(root/'public'), env=env)
            c.run('nix', 'store', 'sign', '--key-file', str(root/'secret'), path, env=env)
            c.run('nix', 'copy', '--to', (root/'cache').as_uri(), path, env=env)
            signed = next((root/'cache').glob('*.narinfo')).read_bytes()
            size = next(line.removeprefix(b'FileSize: ').decode() for line in signed.splitlines()
                        if line.startswith(b'FileSize: '))
            key = (root/'public').read_text().strip()
            entry = dict(c.info([path], env)[path], ultimate=False)
            # Signing this fixture does not require its content-address claim.
            plain = b'\n'.join(line for line in signed.split(b'\n') if not line.startswith(b'CA:'))
            other_secret = root / 'other-secret'
            c.run('nix-store', '--generate-binary-cache-key', 'other-fixture',
                  str(other_secret), str(root/'other-public'), env=env)
            c.run('nix', 'store', 'sign', '--key-file', str(other_secret), path, env=env)
            c.run('nix', 'copy', '--to', (root/'other-cache').as_uri(), path, env=env)
            other_sig = next(line for line in next((root/'other-cache').glob('*.narinfo')).read_bytes().splitlines()
                             if line.startswith(b'Sig: other-fixture:'))
            wrong_signer = b'\n'.join(line for line in plain.splitlines() if not line.startswith(b'Sig:'))
            wrong_signer += b'\n' + other_sig + b'\nSig: public-fixture:' + b'A'*86 + b'==\n'
            env['NIX_CONFIG'] += f'secret-key-files = {other_secret}\n'
            for narinfo, expected, actual in (
                (plain, {path}, entry),
                (plain.rstrip(b'\n'), set(), entry),
                (plain.replace(b'\n', b'\r\n'), set(), entry),
                (plain + b'CA: invalid\n', set(), entry),
                (plain + b'Sig: invalid\n', set(), entry),
                (signed, set() if signed != plain else {path}, entry),
                (plain.replace(b'Sig: public-fixture:', b'Sig: public-fixture:A'), set(), entry),
                (plain, set(), dict(entry, narSize=entry['narSize'] + 1)),
                (wrong_signer, set(), entry),
            ):
                def request(req, timeout):
                    if req.get_header('Range') is not None:
                        return self.public_nar_response(req.full_url, size)
                    return self.public_response(req.full_url, narinfo)
                with patch.object(c, 'module', return_value=SimpleNamespace(PUBLIC_CACHES={'https://example.org': key})), \
                        patch.object(c, 'build_opener', return_value=SimpleNamespace(open=request)):
                    self.assertEqual(c.served_build_outputs({path: actual}, env), expected)

    def test_later_build_failure_still_publishes_completed_dependencies_and_propagates(self):
        graph = {'/nix/store/' + 'c'*32 + '-root.drv': {'outputs': {'out': {'path': A}, 'dev': {'path': B}}}}
        original = c.CommandFailure('fixture build failed')
        build_env = {'PATH': '/fixture/bin'}
        publisher_env = dict(build_env, NIKS3_WRITE_TOKEN='synthetic-writer')
        with tempfile.TemporaryDirectory() as temporary:
            outputs = Path(temporary) / 'outputs'
            def run(*args, **kwargs):
                if args[:3] == ('nix', 'derivation', 'show'):
                    self.assertEqual(kwargs['env'], build_env)
                    return json.dumps(graph)
                if args[:2] == ('nix', 'build'):
                    self.assertEqual(kwargs['env'], build_env)
                    raise original
                if args[:3] == ('nix', 'path-info', '--json'):
                    self.assertEqual(kwargs['env'], build_env)
                    return json.dumps({B: dict(ENTRY, signatures=[])})
                self.assertEqual(kwargs['env'], publisher_env)
                self.assertEqual(args[1], str(c.ROOT / 'ci/push-niks3.py'))
                self.assertEqual(outputs.read_text(), B + '\n')
                return ''
            with patch.object(c, 'run', side_effect=run) as commands, patch.object(c, 'info', return_value={B: ENTRY}):
                with self.assertRaises(c.CommandFailure) as raised:
                    c.build_with_dependencies('fixture#package', {'forge': 'forgejo'}, 'x86_64-linux',
                                              'private', build_env, publisher_env, outputs, 'build-required-output')
            self.assertIs(raised.exception, original)
            self.assertEqual(commands.call_count, 4)
            self.assertEqual(c.ACTIVE_PHASE, 'build-required-output')

    def test_publication_failure_blocks_a_successful_build(self):
        with tempfile.TemporaryDirectory() as temporary, patch.object(c, 'derivation_output_paths', return_value={A, B}), \
                patch.object(c, 'completed_build_outputs', return_value=[B]), patch.object(c, 'info', return_value={B: ENTRY}), \
                patch.object(c, 'run', side_effect=[A, c.CommandFailure('fixture upload failed')]):
            with self.assertRaises(c.CommandFailure):
                c.build_with_dependencies('fixture#package', {'forge': 'forgejo'}, 'x86_64-linux',
                                          'private', {}, {}, Path(temporary) / 'outputs', 'build-required-output')


class RetainedArchives(unittest.TestCase):
    def fixture(self, directory):
        root = Path(directory)
        cache = root / 'cache'
        (cache / 'nar').mkdir(parents=True)
        (cache / 'nix-cache-info').write_text('StoreDir: /nix/store\n')
        stem = A.removeprefix('/nix/store/').split('-', 1)[0]
        (cache / (stem + '.narinfo')).write_text('StorePath: ' + A + '\nURL: nar/' + stem + '.nar\n')
        (cache / 'nar' / (stem + '.nar')).write_bytes(b'fixture data')
        rules = {'forge': 'github'}
        value = {'version': 1, 'commit': 'c'*40, 'policy': c.digest(rules),
                 'system': 'x86_64-linux', 'roots': [A], 'metadata': {A: ENTRY}, 'archivedPaths': [A]}
        proof = c.digest({'commit': value['commit'], 'policy': value['policy'], 'system': value['system'],
                          'closure': c.digest({'roots': [A], 'metadata': {A: ENTRY}})})
        record = {'proofs': {'x86_64-linux': proof}}
        (root / 'manifest.json').write_text(json.dumps(value))
        return root, value, rules, record

    def validate(self, root, rules, record):
        return c.archived_manifest(root, rules, 'c'*40, 'x86_64-linux', record, [A])

    def test_archive_must_reproduce_original_source_and_complete_metadata_proof(self):
        with tempfile.TemporaryDirectory() as directory:
            root, value, rules, record = self.fixture(directory)
            expected, origin, paths = self.validate(root, rules, record)
            self.assertEqual(expected, {A: ENTRY})
            self.assertEqual(paths, {A})
            self.assertEqual(origin, (root / 'cache').as_uri())
            for change in [{'commit': 'd'*40}, {'policy': 'e'*64}, {'roots': [B]},
                           {'metadata': {A: dict(ENTRY, narSize=99)}},
                           {'metadata': {A: dict(ENTRY, references=[B])}}]:
                (root / 'manifest.json').write_text(json.dumps(dict(value, **change)))
                with self.subTest(change=change), self.assertRaises(ValueError):
                    self.validate(root, rules, record)

    def test_archive_cannot_redirect_to_network_or_escape_its_data_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            root, value, rules, record = self.fixture(directory)
            info = next((root / 'cache').glob('*.narinfo'))
            for url in ['https://example.invalid/private', '../outside.nar', '/absolute.nar']:
                info.write_text('URL: ' + url + '\n')
                with self.subTest(url=url), self.assertRaises(ValueError):
                    self.validate(root, rules, record)
            info.write_text('URL: nar/' + 'a'*32 + '.nar\n')
            nar = root / 'cache/nar' / ('a'*32 + '.nar')
            nar.unlink()
            nar.symlink_to('/etc/passwd')
            with self.assertRaises(ValueError):
                self.validate(root, rules, record)

    def test_archive_variants_still_read_nar_contents_and_require_the_legacy_signature(self):
        origin = 'file:///fixture/cache'
        with patch.object(c, 'info', return_value={A: ENTRY}) as info, \
                patch.object(c, 'run', return_value='') as run:
            proof = c.verify([A], {A: ENTRY}, {}, archived_cache=origin, archived_paths={A})
        self.assertEqual(proof, c.digest({'roots': [A], 'metadata': {A: ENTRY}}))
        self.assertTrue(all(call.args[2] == origin for call in info.call_args_list))
        self.assertIn('--sigs-needed', run.call_args.args)
        self.assertNotIn('--no-contents', run.call_args.args)
        self.assertIn(c.LEGACY_KEY, run.call_args.kwargs['env']['NIX_CONFIG'])
        # A signed alternate variant must still match the original metadata.
        with patch.object(c, 'info', return_value={A: dict(ENTRY, narSize=99)}), \
                patch.object(c, 'run', return_value=''):
            with self.assertRaises(ValueError):
                c.verify([A], {A: ENTRY}, {}, archived_cache=origin, archived_paths={A})

    def test_canonical_variants_cannot_be_adopted_during_archived_retention(self):
        with patch.object(c, 'info', return_value={A: dict(ENTRY, narSize=99)}), \
                patch.object(c, 'run', return_value=''):
            with self.assertRaises(ValueError):
                c.verify([A], {A: ENTRY}, {}, archived_cache='file:///fixture/cache', archived_paths={B})

    def test_original_signer_is_not_enabled_for_canonical_cache_reads(self):
        expected = {A: dict(ENTRY, references=[B]), B: ENTRY}
        def info(paths, env, origin):
            return {paths[0]: expected[paths[0]]}
        with patch.object(c, 'info', side_effect=info), patch.object(c, 'run', return_value='') as run:
            c.verify([A], expected, {}, archived_cache='file:///fixture/cache', archived_paths={A})
        settings = {call.args[-1]: call.kwargs['env']['NIX_CONFIG'] for call in run.call_args_list}
        self.assertIn(c.LEGACY_KEY, settings[A])
        self.assertNotIn(c.LEGACY_KEY, settings[B])

    def test_archive_nar_is_read_freshly_before_importing_and_validating_it(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(c, 'ROOT', Path(directory)):
            (Path(directory) / 'ci').mkdir()
            archive = A + '-archive'
            selection = {'version': 1, 'releases': {'c'*40: {'x86_64-linux': archive}}}
            (Path(directory) / 'ci/retained-archives.json').write_text(json.dumps(selection))
            with patch.object(c, 'run', return_value='') as run, \
                    patch.object(c, 'archived_manifest', return_value='validated'), \
                    patch.dict(os.environ, {'NIX_SHARED_DAEMON': '0'}):
                self.assertEqual(c.retained_archive({}, 'c'*40, 'x86_64-linux', {}, [A], {}), 'validated')
            self.assertEqual(run.call_args_list[0].args,
                             ('nix', 'store', 'verify', '--store', c.CACHE, '--sigs-needed', '1', archive))
            self.assertEqual(run.call_args_list[1].args, ('nix', 'copy', '--from', c.CACHE, archive))

    def test_archive_selection_is_absent_by_default_and_rejects_non_store_paths(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(c, 'ROOT', Path(directory)):
            self.assertIsNone(c.retained_archive({}, 'c'*40, 'x86_64-linux', {}, [A], {}))
            (Path(directory) / 'ci').mkdir()
            selection = {'version': 1, 'releases': {'c'*40: {'x86_64-linux': '/tmp/untrusted'}}}
            (Path(directory) / 'ci/retained-archives.json').write_text(json.dumps(selection))
            with self.assertRaises(ValueError):
                c.retained_archive({}, 'c'*40, 'x86_64-linux', {}, [A], {})


if __name__ == '__main__': unittest.main()
