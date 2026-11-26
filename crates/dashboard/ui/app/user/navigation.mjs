export function navigation(hash, canAdmin) {
  const raw = hash.replace(/^#\/?/, '') || 'buckets';
  const route = raw.split('?')[0];
  const admin =
    route === 'admin' ||
    route.startsWith('admin/') ||
    ['overview', 'cluster', 'nodes', 'volumes', 'pool', 'operations', 'activity', 'access'].includes(route);
  if (admin)
    return {
      mode: canAdmin === true ? 'admin' : 'user',
      page: canAdmin === true ? route.replace(/^admin\/?/, '') || 'overview' : 'buckets',
      denied: canAdmin !== true,
    };
  return { mode: 'user', page: raw, denied: false };
}
export function bucketPath(bucket, prefix = '') {
  return `#/buckets/${encodeURIComponent(bucket)}${prefix ? `?prefix=${encodeURIComponent(prefix)}` : ''}`;
}
export function catalogRoute(page) {
  if (page === 'registry' || page.startsWith('registry?') || page.startsWith('registry/')) {
    try {
      const [path, query = ''] = page.split('?');
      const params = new URLSearchParams(query);
      const repository = path.startsWith('registry/') ? decodeURIComponent(path.slice(9)) : null;
      const reference = params.get('reference') || null;
      const prefix = params.get('prefix') || '';
      if (
        (repository && repository.length > 255) ||
        (reference && reference.length > 128) ||
        prefix.length > 255
      )
        return { kind: 'missing' };
      return {
        kind: 'registry',
        repository,
        reference,
        prefix,
        manifests: params.get('view') === 'manifests',
      };
    } catch {
      return { kind: 'missing' };
    }
  }
  if (page === 'files') return { kind: 'shares' };
  if (page.startsWith('files/')) {
    try {
      const [path, query = ''] = page.split('?');
      const share = decodeURIComponent(path.slice(6));
      const directory = new URLSearchParams(query).get('path') || '';
      if (!/^[a-zA-Z0-9._-]{1,128}$/.test(share) || directory.length > 4096)
        return { kind: 'missing' };
      return { kind: 'directory', share, path: directory };
    } catch {
      return { kind: 'missing' };
    }
  }
  if (page === 'buckets') return { kind: 'buckets' };
  if (page === 'account') return { kind: 'account' };
  const [path, query = ''] = page.split('?');
  if (!path.startsWith('buckets/')) return { kind: 'missing' };
  try {
    const bucket = decodeURIComponent(path.slice(8));
    const prefix = new URLSearchParams(query).get('prefix') || '';
    if (!/^[a-z0-9.-]{1,63}$/.test(bucket) || prefix.length > 4096) return { kind: 'missing' };
    return { kind: 'objects', bucket, prefix };
  } catch {
    return { kind: 'missing' };
  }
}

export function filePath(share, path = '') {
  return `#/files/${encodeURIComponent(share)}${path ? `?path=${encodeURIComponent(path.replace(/^\/+|\/+$/g, ''))}` : ''}`;
}

export function registryPath(repository = '', reference = null, manifests = false, prefix = '') {
  const params = new URLSearchParams();
  if (reference) params.set('reference', reference);
  if (manifests) params.set('view', 'manifests');
  if (!repository && prefix) params.set('prefix', prefix);
  const query = params.toString();
  return (
    '#/registry' +
    (repository ? '/' + encodeURIComponent(repository) : '') +
    (query ? '?' + query : '')
  );
}

export function pathSegments(path) {
  const segments = [];
  let end = path.length;
  while (end > 0 && segments.length < 5) {
    const last = end - (path[end - 1] === '/' ? 2 : 1);
    const slash = last < 0 ? -1 : path.lastIndexOf('/', last);
    segments.unshift({
      path: path.slice(0, end),
      label: path.slice(slash + 1, end).replace(/\/$/, '') || '/',
    });
    end = slash + 1;
  }
  return segments;
}
