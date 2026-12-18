<h1><img src="assets/icon_preview.png" alt="PfxToPem" width="96" height="96"> PfxToPem</h1>

[Русский](#русский) · [English](#english)

---

## Русский

**PfxToPem** — небольшая портативная утилита для Windows с графическим интерфейсом. Конвертирует контейнеры PKCS#12 (`.pfx` / `.p12`) в текстовый формат PEM: сертификат, цепочку CA и приватный ключ. Работает локально, без установки, OpenSSL, Python и интернета.

Версия утилиты — 1.2 (сборка `1.2.0.0` в свойствах файла и в заголовке окна). Первый публичный релиз на GitHub — `v1.0.0`.

### Возможности

Восемь режимов экспорта:

| № | Режим | Что попадает в PEM |
|---|-------|--------------------|
| 1 | Сертификат (PEM) | Только основной сертификат |
| 2 | Сертификат + цепочка (PEM) | Основной сертификат и сертификаты CA из контейнера |
| 3 | Приватный ключ (PKCS#8 PEM) | Только ключ, `BEGIN PRIVATE KEY` (RSA или ECDSA) |
| 4 | Сертификат + цепочка + ключ (PEM) | Сертификат, цепочка CA и ключ PKCS#8 |
| 5 | Только цепочка CA (PEM) | Сертификаты CA из контейнера |
| 6 | TLS: сертификат + RSA-ключ (PKCS#1, 2048+ бит) | Сертификат и `BEGIN RSA PRIVATE KEY` — режим по умолчанию |
| 7 | TLS: сертификат + цепочка + RSA-ключ (PKCS#1) | То же плюс промежуточные CA; самоподписанный корневой CA не добавляется |
| 8 | TLS: сертификат + RSA-ключ (PKCS#8, 2048+ бит) | Сертификат и ключ `BEGIN PRIVATE KEY` |

- Файл выбирается кнопкой «Обзор…» или перетаскиванием в окно.
- Пароль контейнера скрыт, его можно показать флажком «Показать».
- Результат — один PEM-файл в UTF-8 без BOM, с переводами строк LF и строками Base64 по 64 символа.
- В TLS-режимах проверяются наличие приватного ключа, длина RSA не менее 2048 бит и криптографическое соответствие ключа сертификату (подпись и проверка SHA-256).
- Перед сохранением незашифрованного ключа программа просит подтверждение.
- Импортированные ключи не сохраняются в хранилище Windows (используется ephemeral key set).
- Исходный PFX перезаписать нельзя.

### Интерфейс

Окно 1.2 — тёмная неоновая тема: фон `#0B0E14`, поля `#111622`, акценты янтарь `#F59E0B` / `#FFB020` и циан `#22D3EE`. Справа рисуется встроенный портрет героини (`assets/heroine_bg.jpg`, ресурс `PfxPem.heroine_bg.jpg`); к панели управления он уходит мягким градиентом, чтобы подписи, поля, список режимов, журнал и кнопки оставались контрастными. Значок программы — `assets/PfxToPem.ico` (16, 24, 32, 48, 64, 128 и 256 px), он же стоит в заголовке окна. На Windows 10/11 заголовок переключается в тёмный цвет через `DwmSetWindowAttribute` и `DWMWA_USE_IMMERSIVE_DARK_MODE`; если атрибут недоступен, остаётся системный заголовок, а клиентская область всё равно тёмная. Восемь режимов экспорта и проверки TLS не изменились.

<p align="center">
  <img src="assets/screenshot.png" alt="Главное окно PfxToPem: выбор PFX-контейнера, пароль, режим экспорта, журнал и кнопка «Конвертировать», справа — героиня" width="900">
  <br><sub>Главное окно PfxToPem 1.2</sub>
</p>

<img src="assets/heroine_bg.jpg" alt="Героиня на тёмном неоновом фоне окна PfxToPem" width="220">

### Требования

- Windows 10/11
- .NET Framework 4.7.2 или новее

### Как пользоваться

1. Скачайте `PfxToPem.exe` из [последнего релиза](https://github.com/freeon1989/PfxToPem/releases/latest) и запустите его.
2. Выберите PFX/P12 и введите пароль контейнера.
3. Оставьте режим по умолчанию «TLS: сертификат + RSA-ключ (PKCS#1, 2048+ бит)» или выберите другой.
4. Нажмите «Конвертировать», подтвердите экспорт ключа (если он входит в режим) и сохраните PEM.

TLS-вывод по умолчанию:

```
-----BEGIN CERTIFICATE-----
...
-----END CERTIFICATE-----
-----BEGIN RSA PRIVATE KEY-----
...
-----END RSA PRIVATE KEY-----
```

### Скачать

| Файл | Описание |
|------|----------|
| [PfxToPem.exe](https://github.com/freeon1989/PfxToPem/releases/download/v1.0.0/PfxToPem.exe) | Готовая программа для Windows |
| [PfxToPem.exe.sha256](https://github.com/freeon1989/PfxToPem/releases/download/v1.0.0/PfxToPem.exe.sha256) | Контрольная сумма SHA-256 |

Проверка SHA-256 в PowerShell:

```powershell
Get-FileHash .\PfxToPem.exe -Algorithm SHA256
Get-Content .\PfxToPem.exe.sha256
```

В Linux или macOS:

```bash
sha256sum -c PfxToPem.exe.sha256
```

Хеш скачанного файла должен совпасть со значением в `PfxToPem.exe.sha256`.

### Сборка из исходника

Компилятор `csc.exe` входит в .NET Framework, отдельно ничего ставить не нужно. Команда ниже запускается из корня репозитория (рядом должны лежать `PfxToPem.cs` и каталог `assets`):

```bat
%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe /nologo /target:winexe /optimize+ /out:PfxToPem.exe /win32icon:assets\PfxToPem.ico /resource:assets\heroine_bg.jpg,PfxPem.heroine_bg.jpg /r:System.dll /r:System.Core.dll /r:System.Drawing.dll /r:System.Windows.Forms.dll /r:System.Security.dll PfxToPem.cs
```

Тот же исходник собирается в GitHub Actions на `windows-latest` (см. [`.github/workflows/build.yml`](.github/workflows/build.yml)).

### Ограничения

- TLS-режимы рассчитаны на RSA: требуется ключ не короче 2048 бит. ECDSA поддерживается только в обычных (не TLS) режимах.
- Приватный ключ записывается без шифрования — ограничьте доступ к PEM-файлу.
- Цепочка CA и срок действия сертификата не проверяются на доверие.
- Если в PFX несколько разных приватных ключей, конвертация останавливается с ошибкой.
- EXE не подписан, поэтому Windows SmartScreen может показать предупреждение.

### Лицензия

[MIT](LICENSE) © 2026 freeon1989

---

## English

**PfxToPem** is a small portable Windows GUI utility that converts PKCS#12 containers (`.pfx` / `.p12`) to PEM: the certificate, the CA chain, and the private key. It runs locally and needs no installation, OpenSSL, Python, or internet access.

The utility version is 1.2 (assembly and file version `1.2.0.0`, also shown in the window title). The first public GitHub release is `v1.0.0`.

### Features

Eight export modes:

| # | Mode | Contents of the PEM |
|---|------|---------------------|
| 1 | Certificate (PEM) | Leaf certificate only |
| 2 | Certificate + chain (PEM) | Leaf certificate and CA certificates from the container |
| 3 | Private key (PKCS#8 PEM) | Key only, `BEGIN PRIVATE KEY` (RSA or ECDSA) |
| 4 | Certificate + chain + key (PEM) | Certificate, CA chain, and PKCS#8 key |
| 5 | CA chain only (PEM) | CA certificates from the container |
| 6 | TLS: certificate + RSA key (PKCS#1, 2048+ bits) | Certificate and `BEGIN RSA PRIVATE KEY` — the default mode |
| 7 | TLS: certificate + chain + RSA key (PKCS#1) | Same, plus intermediate CAs; a self-signed root CA is omitted |
| 8 | TLS: certificate + RSA key (PKCS#8, 2048+ bits) | Certificate and `BEGIN PRIVATE KEY` |

- Pick the file with “Обзор…” (Browse) or drag it onto the window.
- The container password is masked and can be revealed with “Показать” (Show).
- Output is a single PEM file: UTF-8 without BOM, LF line endings, Base64 wrapped at 64 characters.
- TLS modes check that a private key is present, that the RSA key is at least 2048 bits, and that the key matches the certificate (SHA-256 sign and verify).
- Saving an unencrypted private key requires confirmation.
- Imported private keys are not persisted to a Windows certificate store (ephemeral key set).
- The source PFX cannot be overwritten by the output file.

### Interface

Version 1.2 is a dark neon window: background `#0B0E14`, fields `#111622`, amber accents `#F59E0B` / `#FFB020`, and cyan `#22D3EE`. The heroine artwork is embedded (`assets/heroine_bg.jpg`, resource `PfxPem.heroine_bg.jpg`) and painted on the right, with a soft gradient toward the controls so labels, inputs, the mode list, the status log, and buttons stay readable. The program icon is `assets/PfxToPem.ico` at 16, 24, 32, 48, 64, 128, and 256 pixels, and the same icon is shown on the window. On Windows 10/11 the title bar is darkened with `DwmSetWindowAttribute` and `DWMWA_USE_IMMERSIVE_DARK_MODE`. If that attribute is unavailable, the system title bar is left as-is and the client area is still dark. The eight export modes and the TLS checks are unchanged.

<p align="center">
  <img src="assets/screenshot.png" alt="PfxToPem main window: PFX container picker, password, export mode, log, and the Convert button, with the heroine on the right" width="900">
  <br><sub>PfxToPem 1.2 main window</sub>
</p>

<img src="assets/heroine_bg.jpg" alt="Heroine artwork on the dark neon PfxToPem window background" width="220">

### Requirements

- Windows 10/11
- .NET Framework 4.7.2 or later

### Usage

1. Download `PfxToPem.exe` from the [latest release](https://github.com/freeon1989/PfxToPem/releases/latest) and run it.
2. Select a PFX/P12 file and enter the container password.
3. Keep the default mode “TLS: сертификат + RSA-ключ (PKCS#1, 2048+ бит)” or choose another one.
4. Click “Конвертировать” (Convert), confirm the key export if the mode includes the key, and save the PEM.

Default TLS output:

```
-----BEGIN CERTIFICATE-----
...
-----END CERTIFICATE-----
-----BEGIN RSA PRIVATE KEY-----
...
-----END RSA PRIVATE KEY-----
```

### Download

| File | Description |
|------|-------------|
| [PfxToPem.exe](https://github.com/freeon1989/PfxToPem/releases/download/v1.0.0/PfxToPem.exe) | Ready-to-run Windows program |
| [PfxToPem.exe.sha256](https://github.com/freeon1989/PfxToPem/releases/download/v1.0.0/PfxToPem.exe.sha256) | SHA-256 checksum |

Verify the checksum in PowerShell:

```powershell
Get-FileHash .\PfxToPem.exe -Algorithm SHA256
Get-Content .\PfxToPem.exe.sha256
```

On Linux or macOS:

```bash
sha256sum -c PfxToPem.exe.sha256
```

The hash of the downloaded file must match the value in `PfxToPem.exe.sha256`.

### Build from source

`csc.exe` ships with .NET Framework. Run this from the repository root, with `PfxToPem.cs` and the `assets` folder in place:

```bat
%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe /nologo /target:winexe /optimize+ /out:PfxToPem.exe /win32icon:assets\PfxToPem.ico /resource:assets\heroine_bg.jpg,PfxPem.heroine_bg.jpg /r:System.dll /r:System.Core.dll /r:System.Drawing.dll /r:System.Windows.Forms.dll /r:System.Security.dll PfxToPem.cs
```

The same source is built by GitHub Actions on `windows-latest` (see [`.github/workflows/build.yml`](.github/workflows/build.yml)).

### Limitations

- TLS modes are RSA-only and require a key of at least 2048 bits. ECDSA is supported only in the non-TLS modes.
- The private key is written unencrypted. Restrict access to the PEM file.
- CA chain trust and certificate validity dates are not checked.
- Conversion stops with an error if the PFX contains several different private keys.
- The EXE is unsigned, so Windows SmartScreen may show a warning.

### License

[MIT](LICENSE) © 2026 freeon1989
