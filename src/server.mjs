import { openSync, readFileSync, writeFileSync, unlinkSync, closeSync } from 'node:fs';
import { resolve } from 'node:path';
import { settings } from './core.mjs';
import { Store } from './store.mjs';
import { Adapter } from './adapter.mjs';
import { createApp } from './http.mjs';

process.umask(0o077);
const config = settings(), lockPath = resolve(config.dataDir, 'server.lock');
// This release uses SQLite and exactly one server process per data directory.
function lock() {
  try { const fd = openSync(lockPath, 'wx', 0o600); writeFileSync(fd, String(process.pid)); closeSync(fd); }
  catch (e) {
    if (e.code !== 'EEXIST') throw e;
    const pid = Number(readFileSync(lockPath, 'utf8')); if (!Number.isInteger(pid) || pid < 1) throw new Error('无效 server.lock，请人工核对');
    try { process.kill(pid, 0); throw new Error('同一 DATA_DIR 已有进程运行，不支持多 worker'); }
    catch (error) { if (error.code !== 'ESRCH') throw error; }
    unlinkSync(lockPath); lock();
  }
}
lock();
process.on('exit', () => { try { unlinkSync(lockPath); } catch {} });
const store = new Store(resolve(config.dataDir, 'pool.sqlite'), config); store.recover();
const { server } = createApp(store, new Adapter(null, config), config);
server.listen(config.port, config.host, () => console.log(`Devin Pool Gateway 0.1.0 → http://${config.host}:${server.address().port} (secrets: ${config.dataDir}/secrets.json)`));
let closing = false;
for (const sig of ['SIGINT', 'SIGTERM']) process.on(sig, () => {
  if (closing) return; closing = true;
  server.close(() => { store.close(); process.exit(0); });
  setTimeout(() => { server.closeAllConnections(); process.exit(0); }, 15000).unref();
});
