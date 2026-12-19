"""Work Super Agent — YouTube upload module (complete, standalone, working).

Uploads one of my own videos to my own YouTube channel with the YouTube Data API v3
(videos.insert, resumable upload), then reads its statistics (videos.list).

Usage (Windows, Python 3.10+, `pip install requests`):
    python youtube_upload.py --client client_secret.json --file clip.mp4 \
        --title "My title" --description "..." --privacy private \
        [--publish-at 2026-12-20T12:00:00+07:00] [--synthetic] [--tags a,b]

The first run opens Google's OAuth consent screen in the browser (loopback redirect).
The refresh token is stored encrypted with Windows DPAPI next to this script (token.bin),
readable only by the same Windows user. `--revoke` revokes it and deletes the file.

Scopes: youtube.upload (upload) and youtube.readonly (read own channel / statistics).
"""
import argparse
import base64
import ctypes
import ctypes.wintypes as wt
import hashlib
import http.server
import json
import os
import secrets
import sys
import threading
import time
import urllib.parse
import webbrowser

import requests

SCOPES = ['https://www.googleapis.com/auth/youtube.upload', 'https://www.googleapis.com/auth/youtube.readonly']
AUTH_URL = 'https://accounts.google.com/o/oauth2/v2/auth'
TOKEN_URL = 'https://oauth2.googleapis.com/token'
REVOKE_URL = 'https://oauth2.googleapis.com/revoke'
API = 'https://www.googleapis.com/youtube/v3'
UPLOAD = 'https://www.googleapis.com/upload/youtube/v3/videos'
TOKEN_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'token.bin')
CHUNK = 8 * 1024 * 1024


# ---- Windows DPAPI (token encrypted at rest) ----
class _Blob(ctypes.Structure):
    _fields_ = [('cbData', wt.DWORD), ('pbData', ctypes.POINTER(ctypes.c_char))]


def _dpapi(data: bytes, protect: bool) -> bytes:
    buf = ctypes.create_string_buffer(data, len(data))
    src, out = _Blob(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char))), _Blob()
    fn = ctypes.windll.crypt32.CryptProtectData if protect else ctypes.windll.crypt32.CryptUnprotectData
    if not fn(ctypes.byref(src), None, None, None, None, 0, ctypes.byref(out)):
        raise ctypes.WinError()
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        ctypes.windll.kernel32.LocalFree(out.pbData)


def save_token(tok: dict):
    with open(TOKEN_FILE, 'wb') as f:
        f.write(_dpapi(json.dumps(tok).encode(), True))


def load_token():
    if not os.path.exists(TOKEN_FILE):
        return None
    with open(TOKEN_FILE, 'rb') as f:
        return json.loads(_dpapi(f.read(), False))


# ---- OAuth 2.0 for installed apps: loopback redirect + PKCE ----
def oauth_login(client: dict) -> dict:
    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b'=').decode()
    state = secrets.token_urlsafe(16)
    got = {}

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            got.update({k: v[0] for k, v in q.items()})
            self.send_response(200)
            self.send_header('content-type', 'text/html; charset=utf-8')
            self.end_headers()
            self.wfile.write(b'<p>Signed in. You can close this tab.</p>')

        def log_message(self, *a):
            pass

    srv = http.server.HTTPServer(('127.0.0.1', 0), Handler)
    redirect = f'http://127.0.0.1:{srv.server_port}'
    url = AUTH_URL + '?' + urllib.parse.urlencode({
        'client_id': client['client_id'], 'redirect_uri': redirect, 'response_type': 'code',
        'scope': ' '.join(SCOPES), 'access_type': 'offline', 'prompt': 'consent',
        'state': state, 'code_challenge': challenge, 'code_challenge_method': 'S256',
    })
    print('Opening the Google sign-in page...\n' + url)
    webbrowser.open(url)
    t = threading.Thread(target=srv.handle_request)
    t.start()
    t.join(300)
    srv.server_close()
    if got.get('state') != state or 'code' not in got:
        sys.exit('Sign-in failed: ' + got.get('error', 'no code returned'))
    r = requests.post(TOKEN_URL, data={
        'code': got['code'], 'client_id': client['client_id'], 'client_secret': client['client_secret'],
        'redirect_uri': redirect, 'grant_type': 'authorization_code', 'code_verifier': verifier,
    }, timeout=30)
    r.raise_for_status()
    tok = r.json()
    tok['expires_at'] = time.time() + tok.get('expires_in', 3600) - 60
    save_token(tok)
    return tok


def access_token(client: dict) -> str:
    tok = load_token() or oauth_login(client)
    if time.time() < tok.get('expires_at', 0):
        return tok['access_token']
    r = requests.post(TOKEN_URL, data={
        'client_id': client['client_id'], 'client_secret': client['client_secret'],
        'refresh_token': tok['refresh_token'], 'grant_type': 'refresh_token',
    }, timeout=30)
    if r.status_code == 400 and r.json().get('error') == 'invalid_grant':
        os.remove(TOKEN_FILE)  # revoked or expired: sign in again
        return oauth_login(client)['access_token']
    r.raise_for_status()
    new = r.json()
    tok.update(access_token=new['access_token'], expires_at=time.time() + new.get('expires_in', 3600) - 60)
    save_token(tok)
    return tok['access_token']


def revoke():
    tok = load_token()
    if tok:
        requests.post(REVOKE_URL, params={'token': tok.get('refresh_token') or tok['access_token']}, timeout=30)
        os.remove(TOKEN_FILE)
    print('Access revoked and local token deleted.')


# ---- YouTube Data API ----
def my_channel(token: str) -> dict:
    r = requests.get(f'{API}/channels', params={'part': 'snippet', 'mine': 'true'},
                     headers={'Authorization': f'Bearer {token}'}, timeout=30)
    r.raise_for_status()
    items = r.json().get('items') or []
    if not items:
        sys.exit('This Google account has no YouTube channel.')
    return items[0]


def upload(token: str, path: str, meta: dict) -> str:
    size = os.path.getsize(path)
    start = requests.post(UPLOAD, params={'uploadType': 'resumable', 'part': 'snippet,status'},
                          headers={'Authorization': f'Bearer {token}', 'Content-Type': 'application/json; charset=UTF-8',
                                   'X-Upload-Content-Type': 'video/*', 'X-Upload-Content-Length': str(size)},
                          data=json.dumps(meta), timeout=60)
    start.raise_for_status()
    session = start.headers['Location']
    sent = 0
    with open(path, 'rb') as f:
        while sent < size:
            f.seek(sent)
            chunk = f.read(CHUNK)
            end = sent + len(chunk) - 1
            for attempt in range(5):
                try:
                    r = requests.put(session, data=chunk, timeout=300, headers={
                        'Authorization': f'Bearer {token}', 'Content-Length': str(len(chunk)),
                        'Content-Range': f'bytes {sent}-{end}/{size}'})
                except requests.RequestException:
                    time.sleep(2 ** attempt)
                    continue
                if r.status_code in (500, 502, 503, 504):
                    time.sleep(2 ** attempt)
                    continue
                break
            else:
                sys.exit('Upload failed after retries.')
            if r.status_code in (200, 201):
                return r.json()['id']
            if r.status_code != 308:
                sys.exit(f'Upload error {r.status_code}: {r.text}')
            rng = r.headers.get('Range')
            sent = int(rng.split('-')[1]) + 1 if rng else 0
            print(f'  {sent * 100 // size}% uploaded')
    sys.exit('Upload ended without a video id.')


def stats(token: str, video_id: str) -> dict:
    r = requests.get(f'{API}/videos', params={'part': 'status,statistics', 'id': video_id},
                     headers={'Authorization': f'Bearer {token}'}, timeout=30)
    r.raise_for_status()
    return (r.json().get('items') or [{}])[0]


def main():
    ap = argparse.ArgumentParser(description='Upload my own video to my own YouTube channel.')
    ap.add_argument('--client', default='client_secret.json', help='OAuth client file (Desktop app) from Google Cloud')
    ap.add_argument('--file')
    ap.add_argument('--title')
    ap.add_argument('--description', default='')
    ap.add_argument('--tags', default='')
    ap.add_argument('--privacy', choices=['private', 'unlisted', 'public'], default='private')
    ap.add_argument('--publish-at', help='RFC 3339 time; the video must be private until then')
    ap.add_argument('--synthetic', action='store_true', help='Disclose altered or synthetic content')
    ap.add_argument('--category', default='22')
    ap.add_argument('--revoke', action='store_true')
    a = ap.parse_args()
    if a.revoke:
        return revoke()
    if not a.file or not a.title:
        ap.error('--file and --title are required')
    with open(a.client, encoding='utf-8') as f:
        client = json.load(f).get('installed')
    token = access_token(client)
    ch = my_channel(token)
    print(f"Channel: {ch['snippet']['title']} ({ch['id']})")
    status = {'privacyStatus': 'private' if a.publish_at else a.privacy, 'selfDeclaredMadeForKids': False,
              'containsSyntheticMedia': a.synthetic}
    if a.publish_at:
        status['publishAt'] = a.publish_at
    meta = {'snippet': {'title': a.title[:100], 'description': a.description[:5000], 'categoryId': a.category,
                        'tags': [t.strip() for t in a.tags.split(',') if t.strip()]}, 'status': status}
    vid = upload(token, a.file, meta)
    print(f'Uploaded: https://www.youtube.com/watch?v={vid}')
    info = stats(token, vid)
    print('Status:', json.dumps(info.get('status', {}), ensure_ascii=False))
    print('Statistics:', json.dumps(info.get('statistics', {}), ensure_ascii=False))


if __name__ == '__main__':
    main()
