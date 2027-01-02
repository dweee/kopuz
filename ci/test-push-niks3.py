#!/usr/bin/env python3
"""Credential-free Niks3 publication and OIDC isolation regression checks."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

CI=Path(__file__).parent

def load(name):
    spec=importlib.util.spec_from_file_location(name,CI/(name+'.py'))
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod);return mod

publisher=load('push-niks3')

class Publication(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name);self.manifest=self.root/'outputs'
        self.path='/nix/store/'+'a'*32+'-fixture';self.manifest.write_text(self.path+'\n')
        self.bin=self.root/'niks3';self.bin.write_text('#!/bin/sh\nexit 0\n');self.bin.chmod(0o700)
        self.env={'NIKS3_BIN':str(self.bin),'RUNNER_TEMP':str(self.root),'NIKS3_WRITE_TOKEN':'s'*64}
    def test_private_file_auth_integrity_and_cleanup(self):
        files=[]
        def inspect(args,**kw):
            self.assertIn('--verify-s3-integrity',args);self.assertEqual(args[-1],self.path)
            self.assertNotIn('NIKS3_WRITE_TOKEN',kw['env'])
            file=Path(args[args.index('--auth-token-path')+1]);files.append(file)
            self.assertEqual(file.read_text(),'s'*64);self.assertEqual(file.stat().st_mode&0o777,0o600)
            return subprocess.CompletedProcess(args,0,'','')
        with patch.dict(os.environ,self.env,clear=True),patch.object(publisher.subprocess,'run',side_effect=inspect):publisher.publish(self.manifest)
        self.assertTrue(files);self.assertTrue(all(not f.exists() for f in files))
    def test_oidc_without_static_secrets(self):
        env={k:v for k,v in self.env.items() if k!='NIKS3_WRITE_TOKEN'}
        env.update(GITHUB_SERVER_URL='https://github.com',GITHUB_EVENT_NAME='push')
        with patch.dict(os.environ,env,clear=True),patch.object(publisher.subprocess,'run',return_value=subprocess.CompletedProcess([],0,'','')) as run:
            publisher.publish(self.manifest)
        self.assertIn('--auth-token-script',run.call_args.args[0]);self.assertNotIn('--auth-token-path',run.call_args.args[0])

    def test_ci_alias_chain_preserves_the_store_output_leaf(self):
        alias=self.root/'result';middle=self.root/'intermediate'
        alias.symlink_to('intermediate');middle.symlink_to(self.path)
        self.manifest.write_text(str(alias)+'\n'+self.path+'\n')
        with patch.dict(os.environ,self.env,clear=True),patch.object(publisher.subprocess,'run',return_value=subprocess.CompletedProcess([],0,'','')) as call:
            publisher.publish(self.manifest)
        self.assertEqual(call.call_args.args[0][-1],self.path)
        self.assertEqual(call.call_args.args[0].count(self.path),1)

    def test_store_output_symlink_is_not_dereferenced(self):
        # Real store roots are immutable in tests. Fail if any attempt resolves
        # this leaf, while outer result aliases may still be resolved.
        with patch.object(Path,'resolve',side_effect=AssertionError('store leaf dereferenced')):
            self.assertEqual(publisher.store_output_path(self.path),self.path)

    def test_cycles_and_store_subpaths_are_rejected(self):
        alias=self.root/'cycle';alias.symlink_to('cycle')
        for path in [str(alias),self.path+'/bin/tool',self.path+'.drv','/nix/store',str(self.root/'missing')]:
            with self.subTest(path=path),self.assertRaises(ValueError):publisher.store_output_path(path)
    def test_github_pr_or_private_credentials_fail_closed(self):
        for extra in [{'GITHUB_EVENT_NAME':'pull_request'},{'GITHUB_EVENT_NAME':'push','NIKS3_READ_NETRC':'fixture'}]:
            env=self.env|{'GITHUB_SERVER_URL':'https://github.com'}|extra
            with patch.dict(os.environ,env,clear=True),patch.object(publisher.subprocess,'run') as run:
                with self.assertRaises(ValueError):publisher.publish(self.manifest)
                run.assert_not_called()
    def test_failure_never_succeeds(self):
        with patch.dict(os.environ,self.env,clear=True),patch.object(publisher.subprocess,'run',return_value=subprocess.CompletedProcess([],1,'','denied')):
            with self.assertRaises(publisher.PublicationFailure):publisher.publish(self.manifest)
    def test_bad_manifest_or_destination_never_runs(self):
        for text in ['',self.path+'.drv\n','/tmp/arbitrary\n']:
            self.manifest.write_text(text)
            with patch.dict(os.environ,self.env,clear=True),patch.object(publisher.subprocess,'run') as run:
                with self.assertRaises(ValueError):publisher.publish(self.manifest)
                run.assert_not_called()
    def test_diagnostics_classify_without_exposing_credentials(self):
        for message, category, retry in [
            ('Unauthorized bearer synthetic-secret', 'authentication-rejected', False),
            ('hash mismatch presigned-url', 'integrity-mismatch', False),
            ('HTTP 503 ServiceUnavailable', 'service-unavailable', True),
            ('connection reset token=synthetic-secret', 'transport', True),
            ('unknown error token=synthetic-secret', 'publisher-rejected', False),
        ]:
            self.assertEqual(publisher.failure_category(message), (category, retry))

    def test_repository_dispatch_uses_oidc_publisher_without_static_secret(self):
        env = {k: v for k, v in self.env.items() if k != 'NIKS3_WRITE_TOKEN'}
        env.update(GITHUB_SERVER_URL='https://github.com', GITHUB_EVENT_NAME='repository_dispatch')
        with patch.dict(os.environ, env, clear=True), patch.object(publisher.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, '', '')) as call:
            publisher.publish(self.manifest)
        self.assertIn('--auth-token-script', call.call_args.args[0])
        self.assertNotIn('--auth-token-path', call.call_args.args[0])

    def test_missing_optional_summary_does_not_relabel_success(self):
        env=self.env|{'GITHUB_STEP_SUMMARY':str(self.root/'absent/summary')}
        with patch.dict(os.environ,env,clear=True),patch.object(publisher.subprocess,'run',return_value=subprocess.CompletedProcess([],0,'','')):
            publisher.publish(self.manifest)

    def test_oidc_json_protocol_and_audience(self):
        mod=load('niks3-oidc-token'); import base64
        value='header.'+base64.urlsafe_b64encode(json.dumps({'exp':2000000000}).encode()).decode().rstrip('=')+'.signature'
        from unittest.mock import MagicMock
        response=MagicMock();response.__enter__.return_value.read.return_value=json.dumps({'value':value}).encode()
        env={'GITHUB_SERVER_URL':'https://github.com','GITHUB_EVENT_NAME':'push','ACTIONS_ID_TOKEN_REQUEST_URL':'https://run.actions.githubusercontent.com/token?api-version=2','ACTIONS_ID_TOKEN_REQUEST_TOKEN':'fixture'}
        with patch.dict(os.environ,env,clear=True),patch.object(mod,'urlopen',return_value=response) as fetch:
            result=mod.token()
        self.assertEqual(result['token'],value);self.assertIn('expires_at',result)
        self.assertIn('audience=https%3A%2F%2Fniks3.monke.fail',fetch.call_args.args[0].full_url)

    def test_pin_is_passed_to_the_single_pushed_closure(self):
        with patch.dict(os.environ,self.env,clear=True),patch.object(publisher.subprocess,'run',return_value=subprocess.CompletedProcess([],0,'','')) as run:
            publisher.publish(self.manifest,'dweee-fixture.x86_64-linux.candidate')
        args=run.call_args.args[0]
        self.assertEqual(args[1],'push');self.assertEqual(args[args.index('--pin')+1],'dweee-fixture.x86_64-linux.candidate')
        self.assertEqual(args[-1],self.path)
    def test_pin_requires_exactly_one_valid_closure(self):
        other='/nix/store/'+'b'*32+'-other'
        for text,name in [(self.path+'\n'+other+'\n','fixture.pin'),(self.path+'\n','bad/name'),(self.path+'\n','.hidden')]:
            self.manifest.write_text(text)
            with self.subTest(name=name),patch.dict(os.environ,self.env,clear=True),patch.object(publisher.subprocess,'run') as run:
                with self.assertRaises(ValueError):publisher.publish(self.manifest,name)
                run.assert_not_called()
    def test_pins_are_upserted_and_never_deleted(self):
        selection=self.root/'pins.json'
        pins={'dweee-fixture.x86_64-linux.tested':self.path,'dweee-fixture.x86_64-linux.stable':'/nix/store/'+'b'*32+'-release-roots'}
        selection.write_text(json.dumps(pins))
        with patch.dict(os.environ,self.env,clear=True),patch.object(publisher.subprocess,'run',return_value=subprocess.CompletedProcess([],0,'','')) as run:
            publisher.create_pins(selection)
        calls=[c.args[0] for c in run.call_args_list]
        self.assertEqual(len(calls),2)
        for args in calls:
            self.assertEqual(args[1:3],['pins','create']);self.assertNotIn('delete',args)
            self.assertIn('--auth-token-path',args)
            self.assertEqual(pins[args[-2]],args[-1])
    def test_invalid_pin_selection_never_runs(self):
        selection=self.root/'pins.json'
        for value in [{},[],{'bad name':self.path},{'fixture.pin':'/tmp/x'},{'fixture.pin':self.path+'.drv'}]:
            selection.write_text(json.dumps(value))
            with self.subTest(value=value),patch.dict(os.environ,self.env,clear=True),patch.object(publisher.subprocess,'run') as run:
                with self.assertRaises(ValueError):publisher.create_pins(selection)
                run.assert_not_called()
    def test_rejected_pin_fails(self):
        selection=self.root/'pins.json';selection.write_text(json.dumps({'fixture.pin':self.path}))
        with patch.dict(os.environ,self.env,clear=True),patch.object(publisher.subprocess,'run',return_value=subprocess.CompletedProcess([],1,'','closure not found')):
            with self.assertRaises(publisher.PublicationFailure):publisher.create_pins(selection)
    def pin_with_one_collected_closure(self,allow_missing,failure='failed: server returned 404: closure not found: store path must be pushed before pinning'):
        selection=self.root/'pins.json';selection.write_text(json.dumps({'a.stable':self.path,'b.tested':self.path}))
        def answer(args,**kw):
            return subprocess.CompletedProcess(args,*((1,'',failure) if 'a.stable' in args else (0,'','')))
        with patch.dict(os.environ,self.env,clear=True),patch.object(publisher.subprocess,'run',side_effect=answer) as run:
            try:return publisher.create_pins(selection,allow_missing)
            finally:self.attempted=[c.args[0][-2] for c in run.call_args_list]
    def test_a_collected_closure_does_not_keep_the_other_roles_unpinned(self):
        self.assertEqual(self.pin_with_one_collected_closure(True),['a.stable'])
        self.assertEqual(self.attempted,['a.stable','b.tested'])
        with self.assertRaises(publisher.PublicationFailure) as error:self.pin_with_one_collected_closure(False)
        self.assertEqual(error.exception.category,'missing-pin-closure')
        self.assertEqual(self.attempted,['a.stable','b.tested'])
    def test_only_the_missing_closure_answer_is_tolerated(self):
        for failure in ['server returned 401: Unauthorized','server returned 404: page not found','denied']:
            with self.subTest(failure=failure),self.assertRaises(publisher.PublicationFailure):
                self.pin_with_one_collected_closure(True,failure)

if __name__=='__main__':unittest.main()
