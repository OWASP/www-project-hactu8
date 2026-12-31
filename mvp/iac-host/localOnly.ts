import type { IncomingMessage, ServerResponse } from 'node:http';
import type { Plugin } from 'vite';

const LOOPBACK_NAMES = new Set(['localhost', '127.0.0.1', '[::1]']);

/** True when the connection comes from this machine and the browser asked for a loopback name. */
export function isLocalRequest(remoteAddress: string | undefined, ...hosts: (string | undefined)[]): boolean {
  const address = (remoteAddress || '').toLowerCase().replace(/^::ffff:/, '');
  const names = hosts.filter(host => host !== undefined).map(host => host.toLowerCase().replace(/:\d+$/, ''));
  return (address === '::1' || /^127(\.\d{1,3}){3}$/.test(address))
    && names.length > 0 && names.every(name => LOOPBACK_NAMES.has(name));
}

/**
 * The dev server proxies /api to an API that trusts loopback callers, and the proxy rewrites Host.
 * Without this check, `vite --host` would hand every power of the API to the network, with no token.
 * It covers `vite preview` too, which uses the same proxy.
 */
export function localOnly(): Plugin {
  const guard = (req: IncomingMessage, res: ServerResponse, next: () => void) => {
    // The HTTPS dev server speaks HTTP/2, which names the host in :authority and may leave Host out.
    const authority = req.headers[':authority'] as string | undefined;
    if (isLocalRequest(req.socket.remoteAddress, authority, req.headers.host)) {
      next();
      return;
    }
    res.statusCode = 403;
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    res.end('The HACTU8 dev console answers this machine only. To share it, see docs/deploy.md.');
  };
  return {
    name: 'hactu8-local-only',
    // First, and in the hook body, so that it runs before the proxy.
    enforce: 'pre',
    configureServer(server) {
      server.middlewares.use(guard);
    },
    configurePreviewServer(server) {
      server.middlewares.use(guard);
    },
  };
}
