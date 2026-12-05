/*
 * 订阅健康检查 + 流量监控
 * ----------------------------------------------------------------
 * 用途：定时检查所有订阅是否还活着、余量还剩多少、什么时候到期
 * 解决的问题：订阅静默失效（比如域名过期、token 作废），
 *             在客户端里只会表现为「节点都连不上」，看不出是订阅本身死了
 *
 * 部署（Quantumult X → 配置文件 → [task_local]）：
 *   0 9 * * * https://<你的托管地址>/sub-health.js, tag=订阅健康, enabled=true
 *
 * 注意：SUBS 里的 url 要填 Quantumult X 格式的订阅链接
 *       （不是 Clash 的 YAML 链接，通常机场会有 &flag=quantumult 之类的变体）
 */

const SUBS = [
  // { name: '赔钱机场', url: 'https://...' },
  // { name: '魔戒.net',  url: 'https://...' },
];

const TIMEOUT_MS = 15000;
const GB = 1024 * 1024 * 1024;

function fmtBytes(n) {
  if (!n || isNaN(n)) return '-';
  if (n >= GB) return (n / GB).toFixed(2) + ' GB';
  return (n / 1024 / 1024).toFixed(1) + ' MB';
}

// subscription-userinfo: upload=123; download=456; total=789; expire=1700000000
function parseUserInfo(raw) {
  if (!raw) return null;
  const out = {};
  raw.split(';').forEach(function (part) {
    const kv = part.split('=');
    if (kv.length === 2) out[kv[0].trim().toLowerCase()] = kv[1].trim();
  });
  return out;
}

function headerOf(headers, name) {
  if (!headers) return null;
  const lower = name.toLowerCase();
  const keys = Object.keys(headers);
  for (let i = 0; i < keys.length; i++) {
    if (keys[i].toLowerCase() === lower) return headers[keys[i]];
  }
  return null;
}

function finish(lines) {
  const bad = lines.filter(function (l) { return l.indexOf('正常') < 0; });
  $notify(
    '订阅健康检查',
    bad.length > 0 ? bad.length + ' 个异常 / 共 ' + lines.length + ' 个' : '全部正常',
    lines.join('\n\n')
  );
  $done();
}

if (!SUBS || SUBS.length === 0) {
  $notify('订阅健康检查', '未配置订阅', '请在脚本顶部的 SUBS 数组里填入订阅链接');
  $done();
} else {
  const lines = [];
  let pending = SUBS.length;

  SUBS.forEach(function (sub) {
    $httpClient.get({ url: sub.url, timeout: TIMEOUT_MS }, function (err, resp, body) {
      let line;

      if (err) {
        line = sub.name + '：连接失败\n  ' + String(err).slice(0, 80);
      } else if (!resp || resp.status !== 200) {
        line = sub.name + '：HTTP ' + (resp ? resp.status : '无响应');
      } else if (!body || body.length < 100) {
        line = sub.name + '：返回内容异常（' + (body ? body.length : 0) + ' 字节）';
      } else {
        line = sub.name + '：正常（' + body.length + ' 字节）';
        const info = parseUserInfo(headerOf(resp.headers, 'subscription-userinfo'));
        if (info && info.total) {
          const total = parseInt(info.total, 10);
          const used = parseInt(info.upload || 0, 10) + parseInt(info.download || 0, 10);
          if (total > 0) {
            line += '\n  已用 ' + fmtBytes(used) + ' / ' + fmtBytes(total)
              + '（' + ((used / total) * 100).toFixed(1) + '%）';
          }
          const expire = parseInt(info.expire || 0, 10);
          if (expire > 0) {
            const left = Math.ceil((expire * 1000 - Date.now()) / 86400000);
            line += '\n  到期 ' + new Date(expire * 1000).toLocaleDateString('zh-CN')
              + '（剩 ' + left + ' 天）';
          }
        }
      }

      lines.push(line);
      if (--pending === 0) finish(lines);
    });
  });
}
