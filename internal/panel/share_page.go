package panel

// sharePageHTML — страница выдачи конфигурации по временной ссылке.
// Плейсхолдеры: {{TOKEN}} и {{EXPIRES}}.
const sharePageHTML = `<!doctype html>
<html lang="ru">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>Конфигурация VPN</title>
<style>
  :root { color-scheme: light dark; --bg:#f6f7f9; --fg:#14171c; --card:#fff; --border:#dde1e8; --muted:#5b6472; --accent:#2f6feb; }
  @media (prefers-color-scheme: dark) { :root { --bg:#0f1216; --fg:#e6e9ee; --card:#161b22; --border:#2a323d; --muted:#98a2b3; --accent:#5b93ff; } }
  * { box-sizing: border-box; }
  body { margin:0; min-height:100vh; display:grid; place-items:center; padding:20px;
         background:var(--bg); color:var(--fg); font:15px/1.5 system-ui,-apple-system,'Segoe UI',Roboto,sans-serif; }
  .card { background:var(--card); border:1px solid var(--border); border-radius:14px; padding:22px; max-width:420px; width:100%; }
  h1 { font-size:20px; margin:0 0 6px; }
  p { margin:8px 0; }
  .muted { color:var(--muted); font-size:13px; }
  img { width:100%; height:auto; image-rendering:pixelated; border-radius:10px; background:#fff; padding:8px; margin:12px 0; }
  a.btn { display:block; text-align:center; text-decoration:none; background:var(--accent); color:#fff;
          font-weight:600; padding:12px; border-radius:10px; margin-top:8px; }
  ol { padding-left:20px; margin:10px 0; }
  li { margin:4px 0; }
  .warn { border-radius:10px; padding:10px 12px; font-size:13px; background:#fdf1d6; color:#8a5a00; margin-top:12px; }
  @media (prefers-color-scheme: dark) { .warn { background:#33280f; color:#f0b429; } }
</style>
</head>
<body>
  <div class="card">
    <h1>Конфигурация VPN</h1>
    <p class="muted">Ссылка действует до {{EXPIRES}}. После скачивания файл больше не показывается.</p>
    <img src="/s/{{TOKEN}}/qr.png" alt="QR-код конфигурации" width="640" height="640">
    <ol>
      <li>Откройте приложение Amnezia и выберите «Добавить сервер».</li>
      <li>Отсканируйте QR-код или скачайте файл ниже.</li>
      <li>Подключитесь и проверьте адрес выхода.</li>
    </ol>
    <a class="btn" href="/s/{{TOKEN}}/config.conf">Скачать файл .conf</a>
    <div class="warn">Этот файл — ключ доступа. Не публикуйте его и не передавайте посторонним.</div>
  </div>
</body>
</html>
`

// shareErrorHTML — страница ошибки ссылки.
func shareErrorHTML(message string) string {
	return `<!doctype html>
<html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Ссылка недействительна</title>
<style>
  body { margin:0; min-height:100vh; display:grid; place-items:center; padding:20px;
         font:15px/1.5 system-ui,sans-serif; background:#0f1216; color:#e6e9ee; }
  @media (prefers-color-scheme: light) { body { background:#f6f7f9; color:#14171c; } }
  .card { max-width:380px; border:1px solid currentColor; border-radius:14px; padding:22px; text-align:center; opacity:.9; }
</style></head>
<body><div class="card"><h1>Ссылка недействительна</h1><p>` + message + `</p></div></body></html>`
}
