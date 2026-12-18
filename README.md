# auth_examples — лабораторні роботи і РГР з «Безпеки програмного забезпечення»

Форк репозиторію з лекціями (`basic_auth`, `forms_auth`, `token_auth` — оригінальний код без змін).
Усе виконане лежить у гілці `security-labs`: ЛР1–ЛР6 (методи авторизації, OAuth2 і Auth0) та РГР (імітація TLS-рукостискання в мережі з шести вузлів).

## Підготовка

```
make install
cp .env.example ../.env
chmod 600 ../.env
```

У `.env` (поруч із репозиторієм або на рівень вище; у git він не потрапляє) заповнюються:

| Змінна | Звідки |
|---|---|
| `KPI_CLIENT_SECRET` | з методички (тенант `kpi.eu.auth0.com`) |
| `AUTH0_DOMAIN`, `AUTH0_CLIENT_ID`, `AUTH0_CLIENT_SECRET` | власний тенант: Applications → застосунок → Settings |
| `LAB_USER_EMAIL`, `LAB_USER_PASSWORD`, `LAB_USER_NEW_PASSWORD` | користувач, якого створює ЛР2; паролі ніде більше не використовуються |

Власний тенант налаштовано так: застосунок типу Regular Web Application з callback і logout URL `http://localhost:3000`, grant types Authorization Code, Refresh Token, Client Credentials і Password; API `https://security-labs-api` (RS256, час життя токена 300 с, Allow Offline Access); доступ застосунку до Management API з правами на користувачів і ролі; у Tenant Settings → Default Directory — `Username-Password-Authentication`.

Скрипти ЛР2–ЛР3 працюють з обома тенантами: `TENANT=kpi` — виданий, без змінної — власний.

## Структура

| Каталог | Що там |
|---|---|
| `lab1/token_auth_jwt` | token_auth, де ідентифікатор сесії замінено на JWT з підписом HS256 |
| `lab2` | токен client credentials, створення користувача, 3 ролі, входи з різними ролями |
| `lab3` | user token (password grant), refresh token, зміна пароля через Management API |
| `lab4` | token_auth з входом через Auth0, реєстрацією і автоматичним оновленням токена |
| `lab5` | ЛР4 + локальна перевірка підпису ключем з `/pem` і шифрування токена в JWE |
| `lab6` | вхід через сторінку Auth0 (authorization code flow) з перевіркою `state` |
| `common` | завантаження `.env` і спільні запити до Auth0 |
| `rgr` | РГР: CA, вузли, канальний рівень з MTU, Docker |
| `tools.sh` | запуск застосунку у фоні (`.run/<name>.log`) і його зупинка |

## Команди

`make help` показує всі цілі. Основні:

```
make lab1-basic
make lab1-jwt
TENANT=kpi make lab2-token
make lab2-user
make lab2-roles
make lab2-login ROLE=lab-admin
make lab2-logins
TENANT=kpi make lab3-token
TENANT=kpi make lab3-refresh
make lab3-password
make lab3-password-restore
make lab4
make lab5
make lab5-inspect
make lab6
```

Застосунки ЛР1, ЛР4–ЛР6 слухають `http://localhost:3000` і працюють, доки не натиснути Ctrl+C.
Журнал входів ЛР2 пишеться в `results/lab2/logins.jsonl` (з `RESULTS_DIR=video` — у `video/lab2/`, щоб демонстраційні входи не змішувались із журналом звіту), токени — у `.tokens/` (права 600); обидва не комітяться.

## РГР

```
make rgr-pki
make rgr-basic
make rgr-basic-cert
make rgr-basic-rogue
make rgr-up
make rgr-status
make rgr-routes FROM=A
make rgr-handshake FROM=A TO=F
make rgr-send FROM=A TO=F TEXT='Hello'
make rgr-file FROM=A TO=F FILE=/tmp/report.txt
make rgr-broadcast FROM=B TEXT='Hello all'
make rgr-link-down X=C Y=E
make rgr-revoke TO=F
make rgr-down
```

Топологія — `rgr/topology.json`: вузли A–F, канали A–B, A–C, B–D, C–D, C–E, D–E, E–F, MTU 96 байтів, 19 200 біт/с, CA на `127.0.0.1:4000`.
`MTU=48 make rgr-up` змінює розмір пакета, `CERT_F=rogue make rgr-up` дає вузлу F самопідписаний сертифікат.
Логи вузлів — `rgr/logs/`, отримані файли — `rgr/received/node-X/`.
`make rgr-docker-up` запускає ту саму мережу в семи контейнерах.

## Postman

Колекції для всіх робіт — у `postman/` (генеруються командою `node postman/build.js`):

| Колекція | Що потрібно запустити |
|---|---|
| `Lab1_Basic_Forms_Token_JWT` | для кожної папки свій застосунок: `make lab1-basic`, `lab1-forms`, `lab1-token`, `lab1-jwt` |
| `Lab2_Client_credentials_users_roles` | нічого (запити до Auth0) |
| `Lab3_User_token_refresh_password` | нічого |
| `Lab4_Auth0_login_register_refresh` | `REFRESH_BEFORE=295 make lab4` |
| `Lab5_JWT_signature_and_JWE` | `make lab5` |
| `Lab6_Authorization_code_flow` | `make lab6` |
| `RGR_Secure_channel_over_the_network` | `make rgr-up` |

Імпорт: Postman → Import → тека `postman/`. Оточення `security-labs.postman_environment.json` — шаблон: домен і client id власного тенанта, пошту і чотири секрети (`kpi_client_secret`, `own_client_secret`, `user_password`, `user_new_password`) вписати в Postman у поле **Current value** — воно лишається на комп'ютері й не синхронізується. У самих колекціях лише змінні `{{…}}`. Кожен запит має тести (`pm.test`), тож Collection Runner показує результат усієї роботи.
