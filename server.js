'use strict';

const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const TLSSigAPIv2 = require('tls-sig-api-v2');

function loadDotEnv() {
  const envPath = path.join(__dirname, '.env');
  if (!fs.existsSync(envPath)) return;
  const lines = fs.readFileSync(envPath, 'utf8').split(/\r?\n/);
  for (const line of lines) {
    const m = line.match(/^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$/);
    if (!m) continue;
    let value = m[2];
    if ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'"))) {
      value = value.slice(1, -1);
    }
    if (process.env[m[1]] === undefined) process.env[m[1]] = value;
  }
}
loadDotEnv();

const PORT = Number(process.env.PORT || 3000);
const SDK_APP_ID = Number(process.env.TENCENT_IM_SDKAPPID || 0);
const SDK_SECRET = process.env.TENCENT_IM_SECRET || '';
const QINIU_AK = process.env.QINIU_ACCESS_KEY || '';
const QINIU_SK = process.env.QINIU_SECRET_KEY || '';
const QINIU_BUCKET = process.env.QINIU_BUCKET || '';
const QINIU_DOMAIN = (process.env.QINIU_DOMAIN || '').replace(/^https?:\/\//, '').replace(/\/+$/, '');
const QINIU_SCHEME = (process.env.QINIU_SCHEME || (QINIU_DOMAIN.endsWith('.clouddn.com') ? 'http' : 'https')).replace(/:\/\//, '');
const QINIU_UPLOAD_HOST = process.env.QINIU_UPLOAD_HOST || 'upload-z1.qiniup.com';
const SESSION_SECRET = process.env.SESSION_SECRET || '';
const USER_SIG_EXPIRE_SEC = Number(process.env.USER_SIG_EXPIRE_SEC || 2592000); // 30 天
const SESSION_EXPIRE_SEC = Number(process.env.SESSION_EXPIRE_SEC || 15552000); // 180 天
const DOWNLOAD_URL_EXPIRE_SEC = Number(process.env.DOWNLOAD_URL_EXPIRE_SEC || 3600);
const CHAT_GROUP_ID = String(process.env.CHAT_GROUP_ID || 'miao_friends').trim();
const CHAT_GROUP_NAME = String(process.env.CHAT_GROUP_NAME || '朋友聊天').trim();

const sigApi = SDK_APP_ID && SDK_SECRET ? new TLSSigAPIv2.Api(SDK_APP_ID, SDK_SECRET) : null;

let INVITES = {};
try {
  INVITES = JSON.parse(process.env.INVITES_JSON || '{}');
} catch (error) {
  console.error('INVITES_JSON 格式错误，邀请码功能不可用');
}

function urlsafeBase64(input) {
  return Buffer.from(input).toString('base64').replace(/\+/g, '-').replace(/\//g, '_');
}

function b64urlJson(obj) {
  return Buffer.from(JSON.stringify(obj), 'utf8').toString('base64')
    .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function fromB64url(text) {
  return Buffer.from(text.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8');
}

function signSession(userId) {
  const now = Math.floor(Date.now() / 1000);
  const exp = now + SESSION_EXPIRE_SEC;
  const payload = b64urlJson({ uid: userId, iat: now, exp });
  const sig = urlsafeBase64(crypto.createHmac('sha256', SESSION_SECRET).update(payload).digest())
    .replace(/=+$/g, '');
  return { token: `${payload}.${sig}`, expireAt: exp };
}

function verifySession(req) {
  const header = req.headers['authorization'] || '';
  const match = /^Bearer\s+(.+)$/i.exec(header);
  if (!match) return null;
  const parts = match[1].split('.');
  if (parts.length !== 2) return null;
  const [payload, sig] = parts;
  const expected = urlsafeBase64(crypto.createHmac('sha256', SESSION_SECRET).update(payload).digest())
    .replace(/=+$/g, '');
  if (sig.length !== expected.length || !crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) {
    return null;
  }
  try {
    const data = JSON.parse(fromB64url(payload));
    if (!data || typeof data.uid !== 'string' || typeof data.exp !== 'number') return null;
    if (data.exp < Math.floor(Date.now() / 1000)) return null;
    return data;
  } catch (error) {
    return null;
  }
}

function genUserSig(userId) {
  if (!sigApi) throw new Error('腾讯 IM 配置不完整');
  const expireAt = Math.floor(Date.now() / 1000) + USER_SIG_EXPIRE_SEC;
  return { userSig: sigApi.genUserSig(userId, expireAt), expireAt };
}

async function ensureImAccount(userId, nickname) {
  if (!sigApi) return false;
  const adminSig = sigApi.genUserSig('administrator', Math.floor(Date.now() / 1000) + 3600);
  const random = Math.floor(Math.random() * 1e9);
  const url = `https://console.tim.qq.com/v4/im_open_login_svc/account_import?sdkappid=${SDK_APP_ID}&identifier=administrator&usersig=${encodeURIComponent(adminSig)}&random=${random}&contenttype=json`;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 5000);
  try {
    const resp = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ UserID: userId, Nick: nickname }),
      signal: controller.signal
    });
    const data = await resp.json();
    if (data.ErrorCode !== 0) throw new Error(`${data.ErrorCode} ${data.ErrorInfo || ''}`);
    return true;
  } finally {
    clearTimeout(timer);
  }
}

async function imRest(apiPath, body) {
  if (!sigApi) throw new Error('腾讯 IM 配置不完整');
  const adminSig = sigApi.genUserSig('administrator', Math.floor(Date.now() / 1000) + 3600);
  const random = Math.floor(Math.random() * 1e9);
  const url = `https://console.tim.qq.com/v4/${apiPath}?sdkappid=${SDK_APP_ID}&identifier=administrator&usersig=${encodeURIComponent(adminSig)}&random=${random}&contenttype=json`;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 8000);
  try {
    const resp = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
      signal: controller.signal
    });
    return await resp.json();
  } finally {
    clearTimeout(timer);
  }
}

function inviteMembers() {
  const seen = new Set();
  const list = [];
  for (const item of Object.values(INVITES)) {
    const userId = String(item && item.userId || '').trim();
    if (!userId || seen.has(userId)) continue;
    seen.add(userId);
    list.push({ userId, nickname: String(item.nickname || userId) });
  }
  return list;
}

let chatGroupPromise = null;
let chatGroupReady = false;

async function ensureChatGroup() {
  if (!sigApi || !SDK_APP_ID) return false;
  if (chatGroupReady) return true;
  if (chatGroupPromise) return chatGroupPromise;
  chatGroupPromise = (async () => {
    try {
      const members = inviteMembers();
      const memberIds = members.map((m) => m.userId);
      const owner = memberIds.includes('miao01') ? 'miao01' : (memberIds[0] || 'miao01');
      const createRes = await imRest('group_open_http_svc/create_group', {
        Owner_Account: owner,
        Type: 'Public',
        GroupId: CHAT_GROUP_ID,
        Name: CHAT_GROUP_NAME,
        Introduction: '视频下载喵喵酱邀请制朋友群',
        MemberList: memberIds.map((id) => ({ Member_Account: id }))
      });
      if (createRes.ErrorCode !== 0) {
        console.warn('create_group:', createRes.ErrorCode, createRes.ErrorInfo || '');
      } else {
        console.log(`chat group ready: ${CHAT_GROUP_ID}, members: ${memberIds.length}`);
      }
      for (const member of members) {
        try {
          await ensureImAccount(member.userId, member.nickname);
        } catch (error) {
          console.warn('ensureImAccount:', member.userId, error.message);
        }
        await ensureGroupMember(member.userId);
      }
      chatGroupReady = true;
      return true;
    } catch (error) {
      console.error('ensureChatGroup failed:', error.message);
      return false;
    } finally {
      chatGroupPromise = null;
    }
  })();
  return chatGroupPromise;
}

async function ensureGroupMember(userId) {
  if (!sigApi || !SDK_APP_ID || !userId) return false;
  try {
    const res = await imRest('group_open_http_svc/add_group_member', {
      GroupId: CHAT_GROUP_ID,
      MemberList: [{ Member_Account: userId }]
    });
    if (res.ErrorCode !== 0 && res.ErrorCode !== 10013) {
      // 10013 表示已经是群成员，属于正常情况
      console.warn('add_group_member:', userId, res.ErrorCode, res.ErrorInfo || '');
    }
    return res.ErrorCode === 0 || res.ErrorCode === 10013;
  } catch (error) {
    console.warn('add_group_member failed:', userId, error.message);
    return false;
  }
}

function makeUploadToken(key) {
  const deadline = Math.floor(Date.now() / 1000) + 1800;
  const policy = {
    scope: `${QINIU_BUCKET}:${key}`,
    deadline,
    fsizeLimit: 30 * 1024 * 1024,
    returnBody: '{"key":"$(key)","hash":"$(etag)","size":$(fsize)}'
  };
  const encodedPolicy = urlsafeBase64(JSON.stringify(policy));
  const encodedSign = urlsafeBase64(crypto.createHmac('sha1', QINIU_SK).update(encodedPolicy).digest());
  return {
    token: `${QINIU_AK}:${encodedSign}:${encodedPolicy}`,
    expireAt: deadline
  };
}

function makeDownloadUrl(key) {
  const deadline = Math.floor(Date.now() / 1000) + DOWNLOAD_URL_EXPIRE_SEC;
  const encodedKey = key.split('/').map(encodeURIComponent).join('/');
  const base = `${QINIU_SCHEME}://${QINIU_DOMAIN}/${encodedKey}`;
  const toSign = `${base}?e=${deadline}`;
  const sign = urlsafeBase64(crypto.createHmac('sha1', QINIU_SK).update(toSign).digest());
  return {
    url: `${toSign}&token=${QINIU_AK}:${sign}`,
    expireAt: deadline
  };
}

function sendJson(res, status, body) {
  const text = JSON.stringify(body);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(text),
    'Cache-Control': 'no-store',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization',
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS'
  });
  res.end(text);
}

function readJson(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > 32 * 1024) {
        reject(new Error('请求内容过大'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (!chunks.length) return resolve({});
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      } catch (error) {
        reject(new Error('请求格式不是有效 JSON'));
      }
    });
    req.on('error', reject);
  });
}

function missingConfig() {
  const missing = [];
  if (!SDK_APP_ID) missing.push('TENCENT_IM_SDKAPPID');
  if (!SDK_SECRET) missing.push('TENCENT_IM_SECRET');
  if (!QINIU_AK) missing.push('QINIU_ACCESS_KEY');
  if (!QINIU_SK) missing.push('QINIU_SECRET_KEY');
  if (!QINIU_BUCKET) missing.push('QINIU_BUCKET');
  if (!QINIU_DOMAIN) missing.push('QINIU_DOMAIN');
  if (!SESSION_SECRET) missing.push('SESSION_SECRET');
  return missing;
}

function positiveInt(value, fallback) {
  const n = Number(value);
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : fallback;
}

async function handle(req, res) {
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  const method = req.method || 'GET';

  if (method === 'OPTIONS') {
    res.writeHead(204, {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS'
    });
    res.end();
    return;
  }

  if (method === 'GET' && (url.pathname === '/' || url.pathname === '/health')) {
    sendJson(res, 200, {
      ok: true,
      service: 'miao-chat-server',
      time: new Date().toISOString(),
      configReady: missingConfig().length === 0
    });
    return;
  }

  const missing = missingConfig();
  if (missing.length) {
    sendJson(res, 500, { ok: false, message: `服务端缺少配置：${missing.join(', ')}` });
    return;
  }

  if (method === 'POST' && url.pathname === '/api/auth/invite-login') {
    const body = await readJson(req);
    const inviteCode = String(body.inviteCode || '').trim().toUpperCase();
    if (!inviteCode) {
      sendJson(res, 400, { ok: false, message: '请输入邀请码' });
      return;
    }
    const invite = INVITES[inviteCode];
    if (!invite || !invite.userId) {
      sendJson(res, 401, { ok: false, message: '邀请码无效或已停用' });
      return;
    }
    const userId = String(invite.userId);
    const nickname = String(invite.nickname || `朋友${userId.slice(-2)}`);
    const userSig = genUserSig(userId);
    const session = signSession(userId);
    try {
      await ensureImAccount(userId, nickname);
    } catch (error) {
      console.error('IM 账号导入失败', userId, error.message);
    }
    try {
      await ensureChatGroup();
      await ensureGroupMember(userId);
    } catch (error) {
      console.error('聊天群准备失败', userId, error.message);
    }
    sendJson(res, 200, {
      ok: true,
      sdkAppID: SDK_APP_ID,
      userId,
      nickname,
      userSig: userSig.userSig,
      userSigExpireAt: userSig.expireAt,
      token: session.token,
      tokenExpireAt: session.expireAt,
      chatGroupId: CHAT_GROUP_ID,
      chatGroupName: CHAT_GROUP_NAME,
      chatMembers: inviteMembers()
    });
    return;
  }

  if (method === 'POST' && url.pathname === '/api/chat/send') {
    const session = verifySession(req);
    if (!session) {
      sendJson(res, 401, { ok: false, message: '请先登录' });
      return;
    }
    const body = await readJson(req);
    const text = String(body.text || '').trim();
    if (!text) {
      sendJson(res, 400, { ok: false, message: '消息内容不能为空' });
      return;
    }
    if (Buffer.byteLength(text, 'utf8') > 4000) {
      sendJson(res, 400, { ok: false, message: '消息内容过长' });
      return;
    }
    const userId = String(session.uid);
    try {
      await ensureChatGroup();
      await ensureGroupMember(userId);
      const result = await imRest('group_open_http_svc/send_group_msg', {
        GroupId: CHAT_GROUP_ID,
        From_Account: userId,
        Random: Math.floor(Math.random() * 0x7fffffff),
        MsgBody: [{ MsgType: 'TIMTextElem', MsgContent: { Text: text } }]
      });
      if (result.ErrorCode !== 0) {
        sendJson(res, 502, { ok: false, code: result.ErrorCode, message: result.ErrorInfo || '消息发送失败' });
        return;
      }
      sendJson(res, 200, {
        ok: true,
        groupId: CHAT_GROUP_ID,
        seq: Number(result.MsgSeq || 0),
        msgTime: Number(result.MsgTime || 0) * 1000,
        requestId: result.RequestId || ''
      });
    } catch (error) {
      console.warn('chat send failed:', userId, error.message);
      sendJson(res, 502, { ok: false, message: error.message || '消息发送失败' });
    }
    return;
  }

  if (method === 'POST' && url.pathname === '/api/upload-token') {
    const session = verifySession(req);
    if (!session) {
      sendJson(res, 401, { ok: false, message: '请先登录' });
      return;
    }
    const body = await readJson(req);
    const ext = String(body.ext || 'jpg').toLowerCase().replace(/^\./, '');
    const allowed = new Set(['jpg', 'jpeg', 'png', 'webp', 'gif', 'mp4', 'mov']);
    if (!allowed.has(ext)) {
      sendJson(res, 400, { ok: false, message: '不支持的文件类型' });
      return;
    }
    const now = new Date();
    const y = now.getFullYear();
    const m = String(now.getMonth() + 1).padStart(2, '0');
    const d = String(now.getDate()).padStart(2, '0');
    const key = `chat/${y}/${m}/${d}/${crypto.randomBytes(12).toString('hex')}.${ext}`;
    const upload = makeUploadToken(key);
    sendJson(res, 200, {
      ok: true,
      key,
      token: upload.token,
      uploadUrl: `https://${QINIU_UPLOAD_HOST}`,
      expireAt: upload.expireAt,
      maxSize: 30 * 1024 * 1024
    });
    return;
  }

  if (method === 'POST' && url.pathname === '/api/download-url') {
    const session = verifySession(req);
    if (!session) {
      sendJson(res, 401, { ok: false, message: '请先登录' });
      return;
    }
    const body = await readJson(req);
    const key = String(body.key || '').trim();
    const keyPattern = /^chat\/\d{4}\/\d{2}\/\d{2}\/[a-f0-9]{24}\.(jpg|jpeg|png|webp|gif|mp4|mov)$/;
    if (!keyPattern.test(key)) {
      sendJson(res, 400, { ok: false, message: '文件 key 不合法' });
      return;
    }
    const signed = makeDownloadUrl(key);
    sendJson(res, 200, { ok: true, key, url: signed.url, expireAt: signed.expireAt });
    return;
  }

  sendJson(res, 404, { ok: false, message: '接口不存在' });
}

const server = http.createServer((req, res) => {
  const started = Date.now();
  handle(req, res)
    .catch((error) => {
      console.error('request error:', error.message);
      if (!res.headersSent) sendJson(res, 400, { ok: false, message: error.message || '请求失败' });
    })
    .finally(() => {
      const ms = Date.now() - started;
      if (ms > 500) console.log(`${req.method} ${req.url} ${ms}ms`);
    });
});

server.requestTimeout = 30000;
server.listen(PORT, '0.0.0.0', () => {
  console.log(`miao-chat-server listening on http://0.0.0.0:${PORT}`);
  const missing = missingConfig();
  if (missing.length) console.warn(`缺少环境变量：${missing.join(', ')}`);
  console.log(`invite count: ${Object.keys(INVITES).length}, userSig expire: ${positiveInt(USER_SIG_EXPIRE_SEC, 2592000)}s`);
  ensureChatGroup();
});