# Software security labs. Secrets are read from .env (this directory or its parent), see .env.example.
TENANT ?= own
FROM ?= A
TO ?= F
TEXT ?= Hello over the secure channel
FILE ?= README.md
export TENANT

.PHONY: help install lab1-basic lab1-forms lab1-token lab1-jwt lab2-token lab2-user lab2-roles lab2-login lab2-logins \
	lab3-token lab3-refresh lab3-password lab3-password-restore lab4 lab5 lab5-inspect lab6 \
	rgr-pki rgr-basic rgr-basic-cert rgr-basic-rogue rgr-up rgr-down rgr-status rgr-routes rgr-handshake rgr-send \
	rgr-file rgr-broadcast rgr-link-down rgr-link-up rgr-revoke rgr-unrevoke rgr-oversize rgr-docker-up rgr-docker-down

help:
	@grep -E '^[a-z0-9-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-24s %s\n", $$1, $$2}'

install: ## install pinned npm dependencies
	npm ci --no-audit --no-fund

lab1-basic: ## Lab 1: basic auth on :3000 (DateArt / 2408)
	node basic_auth/index.js
lab1-forms: ## Lab 1: form auth with a session cookie on :3000
	node forms_auth/index.js
lab1-token: ## Lab 1: token auth (opaque session id) on :3000
	node token_auth/index.js
lab1-jwt: ## Lab 1 (max): token auth with a signed JWT on :3000
	node lab1/token_auth_jwt/index.js

lab2-token: ## Lab 2.1: client_credentials token (TENANT=kpi|own)
	node lab2/client-credentials.js
lab2-user: ## Lab 2.2-2.3: create the user with LAB_USER_EMAIL
	node lab2/create-user.js
lab2-roles: ## Lab 2 (max): create 3 roles and assign them to the user
	node lab2/roles.js
lab2-login: ## Lab 2 (max): one login with ROLE=lab-viewer|lab-editor|lab-admin
	node lab2/login.js $(ROLE)
lab2-logins: ## Lab 2 (max): table of the recorded logins
	node lab2/logins-table.js

lab3-token: ## Lab 3.1: user token (password grant)
	node lab3/user-token.js
lab3-refresh: ## Lab 3.2: new token with the refresh_token grant
	node lab3/refresh.js
lab3-password: ## Lab 3 (max): set LAB_USER_NEW_PASSWORD with the client_credentials token
	node lab3/change-password.js
lab3-password-restore: ## Lab 3: set LAB_USER_PASSWORD back
	node lab3/change-password.js --restore

lab4: ## Lab 4: token_auth with Auth0 login, registration, auto refresh on :3000
	node lab4/index.js
lab5: ## Lab 5: lab 4 + RS256 check with /pem + JWE on :3000
	node lab5/index.js
lab5-inspect: ## Lab 5: JWS vs JWE and rejected tokens
	node lab5/inspect.js
lab6: ## Lab 6: Auth0 Universal Login + authorization code on :3000
	node lab6/index.js

rgr-pki: ## RGR: root CA, node certificates, rogue certificate
	rgr/pki.sh
rgr-basic: ## RGR basic: handshake with a generated key pair, 2 parties
	node rgr/basic.js
rgr-basic-cert: ## RGR basic: the same with an X.509 certificate
	node rgr/basic.js --cert
rgr-basic-rogue: ## RGR basic: self-signed certificate is rejected
	-node rgr/basic.js --cert --rogue
rgr-up: ## RGR: start CA + nodes A-F (CERT_F=rogue, MTU=, BITRATE= optional)
	rgr/net.sh up
rgr-down: ## RGR: stop CA and nodes
	rgr/net.sh down
rgr-status: ## RGR: neighbours, sessions, link counters
	node rgr/cli.js status
rgr-routes: ## RGR: routing table of FROM
	node rgr/cli.js routes $(FROM)
rgr-handshake: ## RGR: handshake FROM -> TO
	node rgr/cli.js handshake $(FROM) $(TO)
rgr-send: ## RGR: encrypted chat message FROM -> TO
	node rgr/cli.js send $(FROM) $(TO) "$(TEXT)"
rgr-file: ## RGR: encrypted file FROM -> TO
	node rgr/cli.js file $(FROM) $(TO) $(FILE)
rgr-broadcast: ## RGR: signed broadcast from FROM
	node rgr/cli.js broadcast $(FROM) "$(TEXT)"
rgr-link-down: ## RGR: cut link X-Y (default C-E)
	node rgr/cli.js link $(or $(X),C) $(or $(Y),E) down
rgr-link-up: ## RGR: restore link X-Y
	node rgr/cli.js link $(or $(X),C) $(or $(Y),E) up
rgr-revoke: ## RGR: CA revokes the certificate of TO
	node rgr/cli.js revoke $(TO)
rgr-unrevoke: ## RGR: CA restores the certificate of TO
	node rgr/cli.js unrevoke $(TO)
rgr-oversize: ## RGR: send a 200-byte datagram to node C (dropped by the MTU check)
	node rgr/oversize.js C 200
rgr-docker-up: ## RGR: the same network as 7 containers
	cd rgr && ([ -f pki/root.pem ] || ./pki.sh) && docker compose up -d --build
rgr-docker-down: ## RGR: stop the containers
	cd rgr && docker compose down
