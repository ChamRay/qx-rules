/*
 * 访问提醒
 * 命中 jable.tv 时直接返回本页，不发起真实请求
 */

const html = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<title>人不可忘其志</title>
<style>
  * { box-sizing: border-box; }
  html, body { height: 100%; margin: 0; }
  body {
    display: flex; align-items: center; justify-content: center;
    background: #0e0e10; color: #f2f2f4;
    font-family: -apple-system, BlinkMacSystemFont, "PingFang SC", "Helvetica Neue", sans-serif;
    -webkit-font-smoothing: antialiased;
  }
  .wrap { text-align: center; padding: 32px; }
  .mark { font-size: 42px; font-weight: 500; letter-spacing: .18em; line-height: 1.5; }
  .rule { width: 48px; height: 1px; background: #6b6b70; margin: 28px auto 0; }
</style>
</head>
<body>
  <div class="wrap">
    <div class="mark">人不可忘其志</div>
    <div class="rule"></div>
  </div>
</body>
</html>`;

$done({
  status: 200,
  headers: {
    'Content-Type': 'text/html; charset=utf-8',
    'Cache-Control': 'no-store, no-cache, must-revalidate'
  },
  body: html
});
