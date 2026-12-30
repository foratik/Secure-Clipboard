import base64
import concurrent.futures
from contextlib import closing
import io
import json
import os
from pathlib import Path
import re
import sqlite3
import tempfile
import unittest

from werkzeug.test import EnvironBuilder


class ClipboardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.directory.cleanup)
        cls.addClassCleanup(os.chdir, Path.cwd())
        os.chdir(cls.directory.name)
        import pastebin

        cls.clipboard = pastebin
        pastebin.init_db()

    def setUp(self):
        self.clipboard.RATE_LIMIT_BUCKETS.clear()
        self.client = self.clipboard.app.test_client()
        home = self.client.get('/')
        self.csrf = re.search(rb'name="csrf_token" value="([^"]+)', home.data)[1].decode()

    def upload(self, file, **fields):
        form = {
            'action': 'create',
            'csrf_token': self.csrf,
            'duration': '5m',
            'attachment': (io.BytesIO(file), 'sample.bin'),
            **fields,
        }
        with closing(EnvironBuilder(path='/', method='POST', data=form)) as builder:
            environment = builder.get_environ()
            with closing(environment['wsgi.input']):
                return self.client.open(environment)

    def test_attachment_size_and_encrypted_storage(self):
        payload = b'test-private-data' + bytes(self.clipboard.MAX_FILE_BYTES - len(b'test-private-data'))
        self.assertEqual(self.upload(payload + b'x').status_code, 413)
        response = self.upload(payload)
        self.assertEqual(response.status_code, 200)
        code = re.search(rb'id="copyCode" dir="ltr">([^<]+)', response.data)[1].decode()
        self.assertEqual(len(code), 32)
        with closing(sqlite3.connect(self.clipboard.DB_NAME)) as connection:
            encrypted = connection.execute(
                'SELECT attachment_encrypted FROM clips WHERE code = ?', (code,)
            ).fetchone()[0]
        self.assertNotIn(b'test-private-data', encrypted)
        view = self.client.get('/' + code)
        self.assertEqual(view.status_code, 200)
        self.assertEqual(view.headers['Cache-Control'], 'no-store')
        encoded = re.search(rb'const attachmentData = "([^"]+)"', view.data)[1]
        self.assertEqual(base64.b64decode(encoded), payload)

    def test_csrf_and_client_encrypted_upload_size(self):
        self.assertEqual(self.client.post('/', data={'action': 'create'}).status_code, 403)
        metadata = {
            'v': 2, 'alg': 'AES-GCM', 'kdf': 'PBKDF2', 'iter': 250000,
            'salt': base64.b64encode(bytes(16)).decode(),
            'iv': base64.b64encode(bytes(12)).decode(),
            'ct': base64.b64encode(bytes(17)).decode(),
        }
        response = self.upload(
            bytes(self.clipboard.MAX_FILE_BYTES + 17),
            is_client_encrypted='1',
            content=json.dumps(metadata),
        )
        self.assertEqual(response.status_code, 413)

    def test_clip_entry_modes(self):
        home = self.client.get('/').data
        self.assertIn(b'id="attachmentDropzone"', home)
        self.assertEqual(home.count(b'class="code-digit"'), 6)
        response = self.client.post('/', data={
            'action': 'view', 'view_mode': 'text', 'csrf_token': self.csrf,
            'code_digit': list('۰١۲٣۴۵'),
        })
        self.assertEqual(response.status_code, 303)
        self.assertEqual(response.location, '/012345')
        response = self.client.post('/', data={
            'action': 'view', 'view_mode': 'file', 'csrf_token': self.csrf,
            'code': '012345',
        })
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'id="fileCodeFields" ', response.data)

    def test_one_time_attachment_is_only_claimed_once(self):
        response = self.upload(b'one time', one_time='on')
        self.assertEqual(response.status_code, 200)
        url = '/' + re.search(rb'id="copyCode" dir="ltr">([^<]+)', response.data)[1].decode()
        self.assertIn(b'openOneTime', self.client.get(url).data)
        self.assertEqual(self.client.head(url).status_code, 404)

        def claim(_):
            client = self.clipboard.app.test_client()
            with client.session_transaction() as session:
                session['_csrf_token'] = self.csrf
            return client.post(url, data={'csrf_token': self.csrf}).status_code

        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as workers:
            statuses = sorted(workers.map(claim, range(4)))
        self.assertEqual(statuses, [200, 404, 404, 404])
