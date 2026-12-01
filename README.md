# Защищённое удалённое соединение на X-UI + nginx + XHTTP
Техническая настройка защищённого канала для обеспечения защищенности от злоумышленников.

Данный мануал описывает настройку vless соединения (на базе x-ui) за web страницей на nginx.

**Схема:** `Клиент → example.com:443 (TLS) → nginx → 127.0.0.1:10101 (Xray, обычный HTTP)`. 
TLS завершается на nginx, Xray снаружи не виден. 
Для внешнего наблюдателя это сайт с одним «особым» путём.

> [!Note] Мануал написан в ноябре 2026 года для версий: Ubuntu 24.04.5, nginx 1.24.0, x-ui 3.11.0, Xray v26.10.21.

**Предусловия.** Предполагается, что выполнены первоначальные настройки безопансоти (создан пользователь, закрыт root, SSH по ключам, ufw с открытыми `SSH_PORT`, 80 и 443, fail2ban и т.д.).

**Обозначения.** В примерах стоят значения двух видов:
- реалистичные, которые остаются валидными в любом конфиге: `example.com` и `203.0.113.10`;
- ЗАГЛАВНЫЕ_СЛОВА для секретов, портов и путей: `SSH_PORT`, `PANEL_PORT`, `PANEL_BASE_PATH`, `SECRET_PATH` , `SUB_PATH`, `PAD_HEADER` и `PAD_KEY`, `CLIENT_UUID` --  генерируются через `openssl rand -hex 8` или читаемая строка `pwgen -s 10 1`.

Символы вроде `%`, `$`, `<>`, `{}` в конфигах значимы: `%` встречается в URL-кодировке (`%2F`), `$` в nginx и shell. Слова без спецсимволов нигде не ломают синтаксис, заметны при чтении и легко заменяются. Все значения в копии конфига можно заменить через поиск с заменой в редакторе или подставить одним `sed`:

```bash
sed -e 's/example\.com/mydomain.tld/g' -e 's/SECRET_PATH/a1b2c3d4e5f60718/g' -e 's/PAD_HEADER/X-My-Header/g' -e 's/PAD_KEY/mykey/g' template.conf > my.conf
```

> В каждом разделе есть строка «Альтернативы»: варианты без подробностей, чтобы знать, что искать.
# 1. VPS
Для схемы достаточно 1 ядра, 2 ГБ памяти и канала 1 Гбит/с. 
Покупка сервера, получение IP (`203.0.113.10` в примерах). 
Базовая настройка (SSH по ключам, ufw, fail2ban), проверки безопасности.

Правила ufw: `SSH_PORT/tcp`, `80/tcp`, `443/tcp`, больше ничего. `udp` может понадобиться на других транспортах/протоколах и т.д.
	Порты Xray (`10101`) и панели наружу не открываются: они слушают только `127.0.0.1`.

# 2. Домен и DNS
Домен покупается у регистратора. Для Cloudflare: DNS → Records:

| Name            | Type  | Content      | Proxy Status |
| --------------- | ----- | ------------ | ------------ |
| example.com     | A     | 203.0.113.10 | DNS only     |
| www.example.com | CNAME | example.com  | DNS only     |

Если у VPS есть IPv6, добавляется AAAA-запись; без IPv6 строка `listen [::]` в nginx просто не используется.

> **Альтернативы:** DNS у регистратора или другого провайдера; Cloudflare Proxy (оранжевое облако) скрывает IP, xhttp через CDN работает, но это другая схема со своими ограничениями; поддомен вместо корневого домена.

# 3. Nginx

```bash
apt update && apt install nginx
mkdir -p /var/www/example.com/html       # сюда html, css, js, favicon сайта
chown -R $USER:www-data /var/www/example.com
find /var/www/example.com -type d -exec chmod 755 {} +
find /var/www/example.com -type f -exec chmod 644 {} +

rm -f /etc/nginx/sites-enabled/default /etc/nginx/sites-available/default
# создать /etc/nginx/sites-available/example.com.conf (ниже) и включить:
ln -s /etc/nginx/sites-available/example.com.conf /etc/nginx/sites-enabled/
```

Конфиг `/etc/nginx/sites-available/example.com.conf` целиком, сразу в защищённом виде (туннель, заглушки для чужого Host и голого IP, скрытая версия, закрытые бэкапы и служебные файлы):

```nginx
upstream xhttp_backend {
    server 127.0.0.1:10101;
    keepalive 32;
}

# Всё, что не домен сайта (чужой Host, голый IP): без ответа
server {
    listen 80 default_server;
    listen [::]:80 default_server;
    server_name _;
    server_tokens off; 
    return 444;
}

server {
    listen 443 ssl default_server;
    listen [::]:443 ssl default_server;
    server_name _;
    server_tokens off; 
    ssl_reject_handshake on;
}

# HTTP -> HTTPS
server {
    listen 80;
    listen [::]:80;
    server_name example.com www.example.com;
    server_tokens off;
    return 301 https://example.com$request_uri;
}

# Сайт уннель
server {
    listen 443 ssl http2;
    listen [::]:443 ssl http2;
    server_name example.com www.example.com;
    server_tokens off; # чтобы curl -i example.com не давал информацию о версии nginx

    ssl_certificate     /etc/nginx/ssl/example.com.fullchain.pem;
    ssl_certificate_key /etc/nginx/ssl/example.com.key;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers HIGH:!aNULL:!MD5;
    ssl_prefer_server_ciphers off;
    ssl_session_cache shared:SSL:10m;
    ssl_session_timeout 1d;
    ssl_session_tickets off;

    root /var/www/example.com/html/;
    index index.html;

    add_header X-Content-Type-Options "nosniff" always;
    add_header X-Frame-Options "SAMEORIGIN" always;

    location ^~ /SECRET_PATH {
        proxy_pass http://xhttp_backend;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_set_header Host example.com;
        proxy_buffering off;
        proxy_request_buffering off;
        proxy_cache off;
        client_max_body_size 0;
        proxy_read_timeout 1h;
        proxy_send_timeout 1h;
        access_log off;    # если понадобится отладка -- временно access_log /var/log/nginx/acs.log;
    }

    location / {
        try_files $uri $uri/ =404;
    }

    # Бэкапы и служебные файлы никогда не отдавать (до блока статики: порядок regex-локаций важен)
    location ~* (~|\.(bak|old|orig|save|swp|swo|sql|log|conf|ini|tmp))$ {
        return 404;
    }

    # Скрытые файлы; закрывает и .well-known: при переходе на HTTP-01 добавить для него исключение
    location ~ /\. {
        deny all;
    }

    location ~* \.(css|js|jpg|jpeg|png|gif|ico|svg|woff2)$ {
        expires 30d;
        add_header Cache-Control "public, immutable";
        add_header X-Content-Type-Options "nosniff" always;    # add_header не наследуется в location, где есть свой
    }
}
```

```bash
nginx -t && systemctl reload nginx
```


- Заглушки `default_server` не отвечают на чужой `Host` и голый IP (порт 80 даёт пустой ответ `444`, на 443 обрывается рукопожатие): сканеры по IP не узнают домен по сертификату, а редирект не отражает произвольный `Host`. `server_tokens off` прячет версию nginx. Блок с `bak|old|...` закрывает случайные бэкапы в webroot, блок `location ~ /\.` скрытые файлы. После этого сайт открывается только по домену. 
- **`403` на главной.** Нельзя задавать `root` и `index` внутри `location /`: такой `root` перебивает `root` из `server`, в `/var/www/html` обычно нет `index.html` (есть `index.nginx-debian.html`), и nginx отвечает 403. Рабочий вариант: `location /` без своих `root` и `index`.
- `^~` защищает путь туннеля от перехвата regex-локациями (статика, бэкапы, скрытые файлы).
- `Connection ""` плюс `keepalive` в upstream: по умолчанию nginx шлёт бэкенду `Connection: close`, а так соединения переиспользуются. 
- `Host` должен совпадать с `host` в inbound x-ui.
- `proxy_read_timeout 1h`: по умолчанию 60 секунд, и nginx рвёт простаивающую загрузку xhttp.
- `X-Real-IP` и `X-Forwarded-For` в этой схеме не нужны: Xray их не читает.
- Не копировать декоративные эндпоинты из чужих туториалов: если их скопировали тысячи серверов, это просто сигнатура.
- Сайт должен выглядеть живым (реальные страницы), а не пустой заглушкой.
- Не отвечать браузерам кодом `444` и не фильтровать сайт по `User-Agent`: сайт на домене должен вести себя как обычный. Мёртвый на вид сайт с действующим сертификатом выглядит подозрительнее, а `User-Agent` проверяющий легко подделывает. `444` нужен только для чужого `Host` и голого IP (default-серверы).
- Вместо статического сайта на корне можно развернуть реальное приложение.

> [!question] **Нужна ли страница `/SECRET_PATH` на сайте?**
>
> Нет. Путь передаётся внутри TLS: пассивный наблюдатель видит только SNI, IP и объём трафика. Важен непредсказуемый путь: при активной проверке Xray отвечает пустым `404` на `/SECRET_PATH` и пустым `400` на `/SECRET_PATH/`, а сайт отдаёт HTML-страницу, и этим они различаются. Слабое место -- объём трафика на маленький статический сайт. Помогает живой сайт, но полной невидимости схема не даёт.

> **Альтернативы:** Caddy, Angie, HAProxy (если нужна SNI-маршрутизация).

# 4. X-UI и inbound с обфускацией

## 4.0 Установка панели

```bash
bash <(curl -Ls https://raw.githubusercontent.com/mhsanaei/3x-ui/master/install.sh)
```

## 4.1 Защита панели

- Сменить порт, логин и пароль (по умолчанию admin/admin), задать случайный base path -- текущая версия `x-ui` делает это по дефолту. 
- Включить 2FA. 
- Слушать панель только на `127.0.0.1`, подписки отключить, если не нужны.
- Ходить через SSH-туннель:

```bash
ssh -N -L 2053:127.0.0.1:PANEL_PORT -p SSH_PORT USERNAME@203.0.113.10
# затем в браузере: http://127.0.0.1:2053/PANEL_BASE_PATH/
```

Порт панели в ufw при этом не открывается вообще. Если открывать, то только для своего IP. Открытая наружу панель с её страницей входа лёгкая находка для сканеров и вероятный повод для блокировки IP.

## 4.2 Настроить проверку сертификатов через Cloudflare certificate manager 
```bash
sudo x-ui
# 21 пункт
# дальше заполняем согласно инструкции: токен, почта, айпи и т.д.
# токен выбирать лучше минимальный -- Cloudflare API Token, так как ключ будет лежать на сервере

```

## 4.3 Inbound

Inbounds → Add: xhttp с обфускацией паддинга и sniffing для правил маршрутизации.

```json
{
  "listen": "127.0.0.1",
  "port": 10101,
  "protocol": "vless",
  "tag": "in-xhttp-10101",
  "settings": { "decryption": "none", "encryption": "none" },
  "sniffing": { "enabled": true, "destOverride": ["http", "tls", "quic"], "routeOnly": true },
  "streamSettings": {
    "network": "xhttp",
    "xhttpSettings": {
      "path": "/SECRET_PATH",
      "host": "example.com",
      "mode": "packet-up",
      "xPaddingBytes": "100-1000",
      "xPaddingObfsMode": true,
      "xPaddingMethod": "tokenish",
      "xPaddingPlacement": "queryInHeader",
      "xPaddingHeader": "PAD_HEADER",
      "xPaddingKey": "PAD_KEY"
    },
    "security": "none"
  }
}
```

Примеры значений: `PAD_HEADER` = `my-unique-quantum-header`, `PAD_KEY` = `my-unique-quantum-key` (заменить на уникальные: чужие и публичные примеры сами становятся сигнатурой).

- `listen 127.0.0.1` и `security: none`: TLS уже завершён на nginx.
- `flow` у клиента пустой: Vision для xhttp не нужен.
- `sniffing` включён в режиме `routeOnly`: домен, определённый из трафика, используется только для маршрутизации, а соединение идёт на исходный адрес. Он нужен правилам маршрутизации по доменам в WARP. Без таких правил sniffing можно выключить.
- `fakedns` в `destOverride` не нужен, если fakedns не настроен (в конфиге `"fakedns": null`): достаточно `http`, `tls`, `quic`.
- `mode: packet-up` совпадает с клиентом и работает через `proxy_pass`.
- **Что даёт обфускация.** По умолчанию xhttp кладёт паддинг в `Referer?x_padding=...` и тем самым узнаваем для тех, кто видит расшифрованный HTTP: CDN, WAF хостера, активные пробы. Обфускация переносит паддинг в заголовок с заданным именем. Наблюдатель на проводе при TLS 1.3 эти поля и так не видит, поэтому обфускация не лечит блокировку по IP, подсети или объёму трафика.
- Параметры на сервере и в клиенте совпадают до буквы. Если включена только одна сторона или различается хотя бы имя заголовка, сервер отвечает `400` и пишет `invalid padding`. Чтобы понять, виновата ли обфускация (у меня это было из-за использования старой версии клиента на IOS), можно временно выключить с обеих сторон (убирают пять строк `xPadding...` из inbound, кроме `xPaddingBytes`, и `extra` из ссылки).
- Имя заголовка: латиница, цифры, дефис; подчёркивание нельзя.
- Остальные поля панели (`sessionID...`, `seq...`, `uplinkData...`, `scMax...`, `xmux` и т.д.) оставляются пустыми или по умолчанию. 
- Названия части полей зависят от версии Xray (`sessionPlacement` и `sessionIDPlacement`), поэтому править их лучше через интерфейс панели, а не вручную в JSON.
- Профиль для CDN (`uplinkHTTPMethod: GET`, `uplinkDataPlacement: header`, `scMaxEachPostBytes: 8192`, `xmux`) в этой схеме не реализован. Он работает и через nginx, но выгоды не даёт, а размеры заголовков придётся согласовывать (`serverMaxHeaderBytes` в Xray и `large_client_header_buffers` в nginx).
- Ядро Xray обновляется в панели, ядро клиента тоже: относительно старые ядра не знают относительно новые поля.
- **Имя и tag.** В панели поле Remark это имя профиля, оно может быть любым. Поле tag остаётся техническим (`in-xhttp-10101`, без пробелов и эмодзи): на него ссылаются правила маршрутизации (`inboundTag`).

> [!question] **Как nginx понимает, что трафик надо отдать Xray?**
>
> По пути запроса: `location ^~ /SECRET_PATH` уходит в Xray, всё остальное отдаёт сайт (уровень HTTP).

> [!question] **Шифрование: в ссылке `encryption=none`, значит трафик не шифруется?**
>
> Шифруется. Между клиентом и nginx идёт TLS 1.3: путь, заголовки и содержимое VLESS внутри него. `encryption=none` относится к уровню VLESS, у которого своего шифрования нет, и это нормально. Участок nginx → Xray идёт по `127.0.0.1`. Необязательное дополнительное шифрование VLESS (ML-KEM) не влияет на блокировки IP: сторонний наблюдатель видит только внешний TLS.

> [!question] **Нужен ли `flow=xtls-rprx-vision` для xhttp?**
>
> Нет, flow оставляется пустым. В 3x-ui flow для xhttp доступен только при включённом VLESS Encryption, а в этой схеме TLS завершается на nginx, так что у Vision нет предмета работы.

> [!question] **Что такое mux и зачем он нужен?**
>
> Mux (мультиплексирование) упаковывает несколько логических соединений в одно транспортное. Выигрыш: меньше рукопожатий и ниже задержка, когда приложение открывает много коротких соединений (страницы с десятками запросов). Цена: один тяжёлый поток может тормозить остальные (блокировка очереди), появляется узнаваемый шаблон трафика, возможны проблемы совместимости. У xhttp своё мультиплексирование (HTTP/2 и настройки `xmux`), поэтому клиентский Mux поверх него не нужен: он остаётся выключенным. С `flow: xtls-rprx-vision` Mux, как правило, не используется (они не совмещаются).

## 4.4 Маршрутизация: блокировка торрентов, рекламы и гео ресурсов

Правила на стороне сервера не дают использовать IP VPS для действий, которые приводят к жалобам и блокировкам:

- торренты (жалобы правообладателей и хостера);
- рекламные домены (лишний трафик и шум);
- гео гос. ресурсы (банки, госсервисы и сайты, помечающие иностранные IP) закрыты для обеспечения безопасности. Клиенты ходят на них напрямую, минуя проксирование, для этого в клиентском приложении добавляется правила маршрутизации «direct».

Правила по протоколу и домену требуют sniffing.

В панели: Xray Settings (Xray Configs) → Advanced (JSON). В шаблоне по умолчанию уже есть outbound `blocked` (blackhole) и правила для API, `geoip:private` и `bittorrent`: их оставляют. В `routing` добавляются правила ниже. Порядок важен: срабатывает первое совпавшее правило, поэтому блокирующие правила стоят перед правилами, отправляющими трафик в другие outbound (например, `warp`).

```json
"routing": {
  "domainStrategy": "IPIfNonMatch",
  "rules": [
    { "type": "field", "protocol": ["bittorrent"], "outboundTag": "blocked" },
    { "type": "field", "domain": ["geosite:category-ads-all"], "outboundTag": "blocked" },
    { "type": "field", "domain": ["domain:__", "domain:__", "domain:__--__"], "outboundTag": "blocked" },
    { "type": "field", "ip": ["geoip:__"], "outboundTag": "blocked" }
  ]
}
```

Если в конфиге нет outbound с тегом `blocked`, добавляется `{ "tag": "blocked", "protocol": "blackhole" }`.

Правило можно привязать к конкретному inbound через `inboundTag`.

- `domainStrategy: IPIfNonMatch`: если ни одно доменное правило не сработало, домен резолвится и проверяется по IP-правилам. Без этого `geoip:__` не применится к запросам по доменному имени.
- `domain:__`, `domain:__`, `domain:__--__` работают как суффиксы доменов. `geoip:__` проверяет IP и покрывает сервисы страны на других доменах.
- Для более полного охвата в `geosite.dat` могут быть отдельные списки. Код должен существовать в используемом файле: при несуществующем коде Xray не запустится. Проверка перед применением: `/usr/local/x-ui/bin/xray-linux-amd64 run -test -c /usr/local/x-ui/bin/config.json`.
- DNS-серверы страны тоже блокируются: клиентам указывается другой DNS.
- Сервисы страны через соединение становятся недоступны. Доступ к ним идёт напрямую правилом в клиенте.
- Сохранение: Save → Restart Xray, затем в панели статус Xray должен быть `running`. При ошибке возвращается прежний JSON из резервной копии.


> **Альтернативы:** блокировки на уровне клиентов (правила в приложении), xray-torrent-blocker, DNS-фильтрация (AdGuard Home, Pi-hole).
> **Альтернативы (панели и ядра):** Remnawave, Marzban, Hiddify Manager (панели с подписками и несколькими нодами), чистый Xray с `config.json` в git, sing-box.

# 5. Клиентские ссылки и клиенты

## 5.1 Почему ссылка из панели не работает как есть

Панель собирает ссылку из настроек inbound и не знает про nginx перед ним. В ссылке `security=none`, адрес и порт inbound (10101), пустой `host`, нет `sni`, `fp`, `alpn`. Если  вручную заменить только адрес и порт, клиент всё равно говорит открытым HTTP с портом, где ожидается TLS. Нужны сразу: адрес `example.com`, порт `443`, `security=tls`, `sni`, `fp`, `alpn`, `host`. Всё остальное, включая `extra` с параметрами обфускации, панель собирает сама.

## 5.2 Hosts: правильные ссылки без ручной сборки

Hosts (управляемые хосты) появились в ветке 3.x: для каждого хоста можно переопределить адрес, порт и TLS-параметры, с которыми панель отдаёт ссылки и подписки.

1. В разделе Hosts создаётся хост для xhttp-inbound.
2. Задаются: адрес `example.com`, порт `443`, TLS включён, fingerprint `firefox`, ALPN `h2,http/1.1`. Host и path остаются как у inbound.


- В старых версиях без Hosts есть External Proxy в настройках inbound (Force TLS = TLS, Dest, Port). Он даёт адрес, порт и `security=tls`, а `sni`, `fp`, `alpn` в ссылке могут отсутствовать.


**Имя профиля в ссылке.**  В 3.x имя в подписках формируется шаблоном с переменными вида `{{INBOUND}}` (имя inbound), `{{TRAFFIC_LEFT}}` и другими: в настройках подписок шаблон меняется так, чтобы осталась только нужная часть. В версиях 2.x это был «Remark Model» (какие части и с каким разделителем). Полный список переменных указан в подсказке у поля шаблона в интерфейсе. Если у хоста в Hosts есть своё поле имени, проверяется и оно. В крайнем случае имя можно поправить прямо в клиенте.

> **Альтернативы:** подписки и шаблоны хостов в Remnawave и Marzban, Hiddify.

## 5.3 Клиенты

| ОС | Часто используемые клиенты | Заметки |
| --- | --- | --- |
| iOS | V2Box, Streisand, FoXray, Shadowrocket (платный), Happ | V2Box регулярно обновляет ядро Xray (версии 26.x), в 10.x убран `allowInsecure` |
| Android | v2rayNG, Hiddify, NekoBox, Happ | v2rayNG на ядре Xray |
| Windows | v2rayN, Hiddify, Nekoray и его наследники | в v2rayN ядро для VLESS выбирается: Xray или sing-box |
| macOS | V2Box, FoXray, Hiddify | |
| Ubuntu и другой Linux | Hiddify, Nekoray и его наследники, v2rayN, либо Xray-core с JSON-конфигом | |

Перечень составлен по открытым спискам совместимости. Поддержка xhttp и новых параметров зависит от версии ядра Xray внутри клиента.

- **Ядро клиента должно соответствовать тому, что включено на сервере.** Клиент может понимать чистый xhttp, но не параметры обфускации. Если ссылка без `extra` работает, а с `extra` нет, клиент обновляется или заменяется. Чем новее протокол, транспорт или шифрование, тем важнее эта проверка.
- В новых ядрах Xray в клиентском JSON `allowInsecure: true` удалён (`false` принимается), клиент с `true` не запустится. Нужен нормальный сертификат публичного центра.
- Ссылка проверяется из сети, где `curl https://example.com/` работает. Из сети, где фильтруется порт 443, не пройдёт никакая конфигурация.

## 5.4 Подписка за nginx

Подписка публикуется на том же домене и порту 443: служба подписок слушает только `127.0.0.1:10000`, а `nginx` передаёт ей запросы по секретному пути. Новый порт в `ufw` не открывается.

**Панель (Panel Settings → Subscription):**

- подписки включены; Listen IP `127.0.0.1`, порт `10000`;
- домен `example.com`, URI Path `/SUB_PATH/` (случайный, не совпадает с `SECRET_PATH`);
- Reverse Proxy URI `https://example.com/SUB_PATH/` (со слэшем на конце): панель собирает ссылку на подписку и QR именно из него;
- поля сертификата и ключа либо пустые (служба слушает HTTP), либо заполнены (служба слушает HTTPS). От этого зависит строка `proxy_pass` ниже. Состояние видно в журнале: `Sub server running HTTP` или `Sub server running HTTPS on 127.0.0.1:10000`.

**nginx**, в серверный блок 443 (вариант под службу на HTTPS; для службы на HTTP строка `proxy_pass http://127.0.0.1:10000;`, а три строки `proxy_ssl_*` убираются):

```nginx
location ^~ /SUB_PATH/ {
    proxy_pass https://127.0.0.1:10000;
    proxy_ssl_server_name on;
    proxy_ssl_name example.com;
    proxy_ssl_verify off;        # адрес 127.0.0.1, а сертификат выдан на домен
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto https;
    access_log off;
}
```


Проверка (`SUB_ID` это поле Subscription ID клиента):
```bash
curl -i  http://127.0.0.1:10000/SUB_PATH/SUB_ID       # remote-server: ответ только если служба слушает HTTP
curl -ik https://127.0.0.1:10000/SUB_PATH/SUB_ID      # remote-server: ответ только если служба слушает HTTPS
curl -i  https://example.com/SUB_PATH/SUB_ID          # external-machine (local PC): 200 и длинный base64-текст
```


- Subscription ID должен быть длинным и случайным: он служит "паролем" к подписке. 
- Содержимое ссылок внутри подписки определяется Hosts.

# 6. Параметры: что фиксировать, что генерировать, ограничения, общепринятое

Если схема не работает, сначала сверяется группа A.

## A. Должны совпадать буква в букву

| Параметр | Где должен совпадать |
| --- | --- |
| `path` | inbound `path` = nginx `location ^~ /SECRET_PATH` = `path` в ссылке (там `%2FSECRET_PATH`) |
| `host` | inbound `host` = nginx `proxy_set_header Host` = `host` в ссылке |
| `sni` | `server_name` nginx = имя в сертификате = `sni` в ссылке |
| `mode` | сервер и ссылка: `packet-up` |
| Обфускация | inbound (`xPadding...`) = `extra` в ссылке: включённость, метод, placement, имя заголовка, ключ |
| Порт Xray | inbound `port` = `upstream` в nginx (10101) |
| UUID | клиент в панели = ссылка |
| `security` | на inbound `none`, в ссылке `tls` |

## B. Случайные и уникальные

`SECRET_PATH`, `SUB_PATH`, `PAD_HEADER`, `PAD_KEY`, base path панели, порт панели, порт SSH (по желанию), UUID (его генерирует панель), имя профиля `remark` (любое, но без секретов). Генерация: `openssl rand -hex 8`, `pwgen -s 10 1`, `xray uuid`. Значения из публичных примеров (`X-Cache`, `_dc`, `x-edge-data`) не копируются: их используют тысячи серверов, и они сами становятся сигнатурой.

## C. Ограничения

| Что                                        | Допустимо                                                                                           | Нельзя, и почему                                                                                                                                                      |
| ------------------------------------------ | --------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `SECRET_PATH`                              | латиница, цифры, `_` и `-`, 8–32 символа                                                            | точки (регулярки статики, расширения), кириллица, пробелы, `%`, `/` внутри                                                                                            |
| `PAD_HEADER`                               | латиница, цифры, дефис; регистр не важен                                                            | подчёркивание: nginx по умолчанию отбрасывает такие заголовки (`underscores_in_headers off`); стандартные имена (`Host`, `Content-Length`, `Cookie`, `Authorization`) |
| `PAD_KEY`                                  | латиница, цифры, `-`, `_`                                                                           | пробелы и символы `& = ? # %`                                                                                                                                         |
| Домен, `server_name`, `sni`                | латиница, цифры, дефис; IDN только в punycode                                                       | подчёркивание недопустимо в именах хостов                                                                                                                             |
| `xPaddingBytes`                            | формат `мин-макс`, по умолчанию `100-1000`                                                          | произвольные значения без причины: паддинг виден в размерах пакетов                                                                                                   |
| Порт Xray                                  | свободный, выше 1024, адрес только `127.0.0.1`                                                      | 80, 443, порт SSH, публичный `listen`                                                                                                                                 |
| `proxy_read_timeout`, `proxy_send_timeout` | от 10 минут (в конфиге 1h)                                                                          | значения по умолчанию (60 с): рвут простаивающую загрузку                                                                                                             |
| Профиль с данными в заголовках             | `serverMaxHeaderBytes` не меньше реального размера, `large_client_header_buffers` в nginx не меньше | оставлять размеры по умолчанию при включённом профиле                                                                                                                 |
| UUID                                       | формат RFC 4122, из панели или `xray uuid`                                                          | придуманные вручную                                                                                                                                                   |

## D. Общепринятое: лучше соблюдать

- TLS 1.2 и 1.3, сертификат публичного центра (не самоподписанный), HTTP/2 включён, ALPN `h2,http/1.1`.
- Порты 80 (только редирект) и 443; реалистичный сайт на корне.
- `encryption=none`, `flow` пустой, mux выключен; sniffing в режиме `routeOnly` для правил раздела 5.3 (без таких правил выключен).
- `fp` из массовых: `firefox`, `chrome`, `safari`.
- `^~` перед путём туннеля, `Connection ""` плюс `keepalive`, `proxy_http_version 1.1`, `access_log off` на туннеле.
- ufw: входящие по умолчанию закрыты, SSH только по ключам, панель только на `127.0.0.1`.

# 7. Возможные апгрейды на этой схеме

> [!question] **Можно ли несколько vless и сервисов на nginx?**
>
> Для HTTP-транспортов да (по путям), для остального нужен `stream` по SNI или отдельные порты.

Добавить можно, но не всё через тот же блок `http` в nginx. Nginx различает запросы по пути, а это работает только для HTTP-транспортов. Всё, что не HTTP, на тот же 443 без доработки не сядет.

## 7.1. Второй xhttp-inbound
Пример второго xhttp-inbound (отдельные пользователи или отдельные правила маршрутизации): свой порт, свой путь и свои значения паддинга.

```nginx
upstream xhttp_backend2 {
    server 127.0.0.1:10102;
    keepalive 32;
}

# в серверный блок 443:
location ^~ /SECRET_PATH2 {
    proxy_pass http://xhttp_backend2;
    # остальные директивы как у основного туннеля
}
```
В inbound меняются `port` (`10102`), `tag` (`in-xhttp-10102`), `path` (`/SECRET_PATH2`) и значения `xPaddingHeader` и `xPaddingKey`; `host` и остальное совпадают с основным. Правила маршрутизации привязываются к конкретному inbound через `inboundTag`:

```json
{ "type": "field", "inboundTag": ["in-xhttp-10102"], "domain": ["geosite:google-gemini"], "outboundTag": "ai" }
```
Здесь `ai` это отдельно созданный outbound (например, `warp` или прокси в другой стране).

## 7.2.  WebSocket
пример:

```nginx
location ^~ /WS_PATH {
    proxy_pass http://127.0.0.1:10102;
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
    proxy_set_header Host example.com;
    proxy_read_timeout 1h;
    access_log off;
}
```


## 7.3. stream по SNI
SNI-мультиплексор (для TCP + TLS/Vision или Reality). Блок `stream` в `nginx.conf` (вне `http`), на Debian/Ubuntu нужен модуль `libnginx-mod-stream`. Обычный сайт переезжает на `127.0.0.1:8443` (`listen 127.0.0.1:8443 ssl http2;`):

```nginx
stream {
    map $ssl_preread_server_name $backend {
        example.com      127.0.0.1:8443;   # nginx http
        www.example.com  127.0.0.1:8443;
        dmn.example.com  127.0.0.1:10103;  # Xray: tcp + tls (+vision) или reality
        default          127.0.0.1:8443;
    }
    server {
        listen 443;
        listen [::]:443;
        ssl_preread on;
        proxy_pass $backend;
    }
}
```

Цена: отдельный поддомен и сертификат (или Reality), перестройка конфига, а nginx в `http` видит клиентов как `127.0.0.1`, пока не включён `proxy_protocol`. 
Если TCP + Vision не нужен принципиально, проще добавить ещё один xhttp- или ws-inbound на другом пути.
