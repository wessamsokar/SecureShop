# Libraries and Assets Used in SecureShop

All third-party libraries and fonts used in this project are listed below for citation.

## Python Libraries

| Name | Version | Purpose | Licence | Source |
|---|---|---|---|---|
| Flask | 3.1.3 | Web framework (routing, request/response, Jinja2 templates with auto-escaping) | BSD-3-Clause | https://flask.palletsprojects.com/ |
| Werkzeug | 3.1.9 | WSGI utility library (used by Flask, also provides adhoc self-signed TLS in dev) | BSD-3-Clause | https://werkzeug.palletsprojects.com/ |
| Jinja2 | 3.1.6 | HTML template engine with automatic HTML escaping | BSD-3-Clause | https://jinja.palletsprojects.com/ |
| argon2-cffi | 25.1.0 | Password hashing using Argon2id | MIT | https://argon2-cffi.readthedocs.io/ |
| cryptography | 50.0.2 | ECDSA P-256 signature verification for simulated passkeys | Apache-2.0 / BSD-3-Clause | https://cryptography.io/ |
| requests | 2.34.2 | HTTP client used by automated feature and attack test scripts | Apache-2.0 | https://requests.readthedocs.io/ |
| pytest | 9.2.0 | Test runner for functional and security tests | MIT | https://docs.pytest.org/ |

## Fonts (bundled locally in `secureshop/static/fonts/`)

| Name | Weights | Purpose | Licence | Source |
|---|---|---|---|---|
| Fraunces | 600, 800 | Display and heading font | SIL Open Font License 1.1 | https://fonts.google.com/specimen/Fraunces |
| IBM Plex Sans | 400, 600 | Body text font | SIL Open Font License 1.1 | https://fonts.google.com/specimen/IBM+Plex+Sans |
| IBM Plex Mono | 500 | Prices, order IDs, coupon codes | SIL Open Font License 1.1 | https://fonts.google.com/specimen/IBM+Plex+Mono |
