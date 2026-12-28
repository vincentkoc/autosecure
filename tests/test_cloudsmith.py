#!/usr/bin/env python3
"""No release credentials or network required."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch, MagicMock

spec = importlib.util.spec_from_file_location('publisher', Path(__file__).resolve().parents[1] / 'scripts/publish-cloudsmith.py')
p = importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)


class Publisher(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.out = self.root / 'out'
        self.out.mkdir()
        self.file = self.root / 'autosecure.nix'
        self.file.write_bytes(b'example')
        self.digest = hashlib.sha256(b'example').hexdigest()
        self.manifest = self.root / 'sha256sums.txt'
        self.manifest.write_text(f'{self.digest}  autosecure.nix\n')
        for ext in ('.sig', '.pem'):
            (self.root / ('sha256sums.txt' + ext)).touch()
        env = patch.dict(os.environ, {}, clear=True)
        env.start()
        self.addCleanup(env.stop)

    def test_exact_manifest_and_paths(self):
        with self.assertRaisesRegex(SystemExit, 'Wrong v3'):
            p.stage('v3.0.0', self.root, self.out)
        with patch.object(p, 'run') as run:
            self.assertEqual(p.stage('v3.0.1', self.root, self.out), {'autosecure.nix'})
            self.assertIn('https://github.com/vincentkoc/autosecure/.github/workflows/release.yml@refs/tags/v3.0.1', run.call_args.args)
            self.file.write_bytes(b'changed')
            with self.assertRaisesRegex(SystemExit, 'Checksum mismatch'):
                p.stage('v3.0.1', self.root, self.out)
            self.manifest.write_text(f'{self.digest}  ../other\n')
            with self.assertRaisesRegex(SystemExit, 'Malformed'):
                p.stage('v3.0.1', self.root, self.out)

    def test_unsigned_source_cannot_reach_publisher(self):
        with patch('sys.argv', ['publish', 'v3.0.1', str(self.root), 'raw', '--publish']), \
             patch.object(p, 'run', side_effect=subprocess.CalledProcessError(1, 'cosign')), \
             patch.object(p, 'upload') as upload:
            with self.assertRaises(subprocess.CalledProcessError):
                p.main()
            upload.assert_not_called()

    def test_channels(self):
        self.assertEqual(len(list(p.jobs('deb', 'v3.0.0'))), 4)
        self.assertEqual(len(list(p.jobs('rpm', 'v3.0.0'))), 2)
        self.assertEqual(list(p.jobs('alpine', 'v3.0.0')), [('alpine/any-version', 'autosecure-3.0.0-r0.apk')])
        self.assertIn(('', 'freebsd-port-v3.0.0.tar.gz'), list(p.jobs('raw', 'v3.0.0')))
        self.assertEqual(list(p.jobs('nix', 'v3.0.0')), [('', 'autosecure.nix')])
        os.environ.update(CLOUDSMITH_DISTRIBUTION='ubuntu', CLOUDSMITH_RELEASE='noble')
        self.assertEqual({t for t, _ in p.jobs('deb', 'v3.0.0')}, {'ubuntu/noble'})

    def test_receipt_and_no_republish(self):
        reply = MagicMock()
        reply.__enter__.return_value.read.return_value = json.dumps({'format':'raw', 'status_str':'Completed'})
        with patch.object(p, 'run', return_value='{"data":{"slug_perm":"receipt"}}') as run, \
             patch.object(p.urllib.request, 'urlopen', return_value=reply) as request:
            p.upload('raw', p.REPO, self.file, '--version', '3.0.0')
            self.assertIn('--no-republish', run.call_args.args)
            self.assertNotIn('--no-wait-for-sync', run.call_args.args)
            self.assertTrue(request.call_args.args[0].endswith('/receipt/'))
            with self.assertRaisesRegex(SystemExit, 'not synchronized'):
                p.upload('rpm', p.REPO, self.file)

    def test_native_signatures_required(self):
        def fetch(url, path):
            path.write_bytes(b'example')
        package = {'cdn_url':'url', 'checksum_sha256':self.digest, 'signature_url':'sig'}
        with patch.object(p, 'fetch', side_effect=fetch), patch.object(p, 'run', return_value='Payload digest: OK') as run:
            with self.assertRaisesRegex(SystemExit, 'Missing native'):
                p.verify('rpm', package, self.file, self.out)
            p.verify('alpine', package, self.file, self.out)
            self.assertEqual(run.call_args.args[:2], ('apk', 'verify'))
            p.verify('raw', package, self.file, self.out)
            self.assertEqual(run.call_args.args[0], 'gpgv')
            package['checksum_sha256'] = 'bad'
            with self.assertRaisesRegex(SystemExit, 'CDN checksum'):
                p.verify('deb', package, self.file, self.out)


if __name__ == '__main__':
    unittest.main()
