import { mkdirSync, writeFileSync, existsSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import { resolve } from 'node:path';
import { secret } from '../src/core.mjs';
process.umask(0o077);
const dir = resolve(process.env.DATA_DIR || 'data'); mkdirSync(dir, { recursive: true, mode: 0o700 });
const path = resolve(dir, 'secrets.json');
if (existsSync(path)) { console.log(`已存在，未覆盖: ${path}`); }
else { writeFileSync(path, JSON.stringify({ adminToken: secret('admin_'), encryptionKey: randomBytes(32).toString('hex') }, null, 2) + '\n', { flag: 'wx', mode: 0o600 }); console.log(`已初始化: ${path}\n管理员密钥只保存在该文件，不写入日志。`); }
