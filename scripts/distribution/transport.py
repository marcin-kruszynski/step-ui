"""Distribution v2 operations shared by loopback and the operator."""
import http.client
import json
from urllib.parse import urlsplit, urljoin, urlencode

from oci import blob, sha, MANIFEST, INDEX
from policy import require


class ResponseLost(Exception):
    """The client finished sending, then lost the response without a known HTTP rejection."""


class MutationResponse(http.client.HTTPResponse):
    def begin(self):
        try:
            super().begin()
        except (ConnectionResetError, TimeoutError, http.client.RemoteDisconnected) as exc:
            # HTTPResponse sets status before reading the rest of the headers.
            if isinstance(self.status, int) and self.status != 200:
                raise
            raise ResponseLost from exc


def request(method, url, data=None, headers=None, *, loopback=False):
    """Do not forward headers or replay a write on redirects or failures."""
    loc = urlsplit(url)
    if loopback:
        require(loc.scheme=='http' and loc.hostname=='127.0.0.1', 'loopback only')
        connection = http.client.HTTPConnection(loc.hostname, loc.port, timeout=180)
    else:
        require(loc.scheme=='https' and not loc.username and not loc.password and loc.port in (None,443),
                'HTTPS required')
        connection = http.client.HTTPSConnection(loc.hostname, timeout=180)
    try:
        connection.request(method, loc.path+('?'+loc.query if loc.query else ''), data,
                           {'User-Agent':'Step-UI-operator', **(headers or {})})
        mutation = method=='POST' and url=='https://api.github.com/graphql'
        if mutation:
            connection.response_class = MutationResponse
        response = connection.getresponse()
        try:
            body = response.read()
        except (ConnectionResetError, TimeoutError, http.client.IncompleteRead) as exc:
            if mutation and response.status==200:
                raise ResponseLost from exc
            raise
        return response.status, response.headers, body
    finally:
        connection.close()


class Registry:
    def __init__(self, base, send, *, single_post=False):
        self.single_post = single_post
        self.base = base
        self.send = send

    def get(self, ref, kind=MANIFEST, optional=False):
        section = 'manifests/' if kind in (MANIFEST,INDEX) else 'blobs/'
        url = self.base+section+ref
        status, headers, raw = self.send('GET',url,None,{'Accept':kind})
        if status==404 and optional:
            return None
        require(status==200, f'registry read {section}{ref} HTTP {status}')
        if ref.startswith('sha256:'):
            require(sha(raw)==ref, 'registry digest')
        if section=='manifests/':
            require(headers.get('Docker-Content-Digest')==sha(raw) and json.loads(raw)['mediaType']==kind,
                    'manifest digest/type')
        return raw

    def put(self, ref, kind, data, previous=None):
        require(self.get(ref,kind,True)==previous, 'registry changed since plan')
        if kind in (MANIFEST, INDEX):
            url = self.base+'manifests/'+ref
            content = kind
        else:
            require(sha(data)==ref, 'blob digest')
            if self.single_post:
                # A blob may be accepted but unreadable until its first manifest.
                # Never resend it across an interrupted transfer.
                code, head, _ = self.send('HEAD',self.base+'blobs/'+ref,None,{})
                if code==200:
                    require(head.get('Docker-Content-Digest')==ref and
                            head.get('Content-Length')==str(len(data)),'existing blob mismatch')
                    return
                require(code==404,'unknown blob state')
                url = self.base+'blobs/uploads/?'+urlencode({'digest':ref})
                status, headers, _ = self.send('POST',url,data,{'Content-Type':'application/octet-stream'})
                require(status==201 and headers.get('Docker-Content-Digest')==ref,'blob write')
                return
            status, headers, _ = self.send('POST',self.base+'blobs/uploads/',b'',{})
            require(status==202, 'start blob upload')
            url = urljoin(self.base, headers['Location'])
            require(url.startswith(self.base+'blobs/uploads/') and '#' not in url, 'upload destination')
            url += ('&' if '?' in url else '?')+urlencode({'digest':ref})
            content = 'application/octet-stream'
        conditions = {}
        if kind==INDEX and not ref.startswith('sha256:'):
            conditions = {'If-None-Match':'*'} if previous is None else {'If-Match':'"'+sha(previous)+'"'}
        status, headers, _ = self.send('PUT',url,data,{'Content-Type':content,**conditions})
        require(status==201 and headers.get('Docker-Content-Digest')==sha(data), 'registry write')
        require(self.get(ref,kind)==data, 'registry readback')


def objects(layout, index):
    """Blobs first, then the platform manifests and finally the index."""
    seen = set()
    for desc in json.loads(index)['manifests']:
        data = (layout/blob(desc['digest'])).read_bytes()
        manifest = json.loads(data)
        for obj in [manifest['config'], *manifest['layers']]:
            if obj['digest'] not in seen:
                yield obj['digest'], obj['mediaType'], (layout/blob(obj['digest'])).read_bytes()
                seen.add(obj['digest'])
        yield desc['digest'], MANIFEST, data
    yield sha(index), INDEX, index


def transfer(registry, layout):
    index = (layout/'index.json').read_bytes()
    for ref,kind,data in objects(layout,index):
        require(sha(data)==ref, 'changed source')
        if registry.get(ref,kind,True) is None:
            registry.put(ref,kind,data)
        require(registry.get(ref,kind)==data, 'changed destination')
    return index


if __name__=='__main__':
    from pathlib import Path
    local = Registry('http://127.0.0.1:5000/v2/ui/', lambda *a: request(*a,loopback=True))
    index = transfer(local, Path('/layout'))
    for entry in json.loads(index)['manifests']:
        Path(entry['platform']['architecture'], 'ui.manifest').write_bytes(local.get(entry['digest']))
    Path('ui.index').write_bytes(local.get(sha(index),INDEX))
