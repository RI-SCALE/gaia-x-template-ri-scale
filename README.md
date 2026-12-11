# GAIA-X Identity Hosting

To become a GAIA-X participant, an organisation publishes a few files on its own domain: a
`did:web` identity, the certificate behind it, and credentials signed with that certificate's
key. A GAIA-X Digital Clearing House (GXDCH) checks them and issues a **Compliance VC**, the
proof of participation. This project serves those files with nginx and contains the tooling to
produce them.

| Served at | Contents | Comes from |
|---|---|---|
| `/.well-known/did.json` | the `did:web` identity document | generated from the certificate |
| `/cert.pem` | the **identity** certificate chain | your certificate authority |
| `/gaia-x/lrn.jwt` | Legal Registration Number VC | issued by the GXDCH Notary |
| `/gaia-x/legal-person.jwt` | Legal Person VC | signed by you |
| `/gaia-x/tandc.jwt` | Terms & Conditions VC | signed by you |
| `/gaia-x/compliance-vc.jwt` | Compliance VC | issued by the GXDCH Compliance Service |

---

## Where to start

1. **[`gaia-x-dev-test.md`](gaia-x-dev-test.md)**: learn the GAIA-X Wizard against the free lab,
   and prepare and check the hosting. Start here.
2. **[`gaia-x-onboarding.md`](gaia-x-onboarding.md)**: obtain the production credentials with the
   Wizard and your own key, and publish them in `static/`. Also the reference for certificate
   rules, credential formats and GXDCH operators.
3. **[`automation/README.md`](automation/README.md)**: the `gx` tool, to automate the same work
   and the renewals once the manual path works. May require some work to adapt to your setup. Its `import-zip` command can already be used alone, to place the Wizard's
   credentials.

---

## Before the first run

- **Use a permanent domain.** The DID and every credential URL derive from it, and the URLs are
  signed into the credentials. The project is the same in the lab and in production; only the
  files in `static/` change.
- **Two certificates, two jobs.** The web server certificate (Caddy's or your proxy's) only
  secures HTTPS. The *identity* certificate is served as `cert.pem`, and its key signs every
  credential.
- **Production needs an EV SSL identity certificate.** The lab accepts any publicly trusted
  certificate, Let's Encrypt included. See [`gaia-x-onboarding.md`](gaia-x-onboarding.md), Step 1.
- **Never commit a private key.** `.gitignore` excludes key material and all per-deployment
  files; still check `git status` before pushing.

You need a public domain with HTTPS on port 443 and Docker with Docker Compose.

---

## Serving the files

```bash
cp .env.example .env      # set GX_DOMAIN; COMPOSE_PROFILES decides what runs
docker compose up -d
```

nginx always runs, on `127.0.0.1:8080`, and serves whatever is in `static/` with the right
content types and CORS headers. New files are served immediately. The profiles in `.env` add
the rest:

| `COMPOSE_PROFILES` | Adds | Use when |
|---|---|---|
| `caddy` | Caddy: HTTPS with an automatic Let's Encrypt certificate (ports 80 and 443 open) | the host has no HTTPS of its own |
| `vault` | OpenBao, which holds the identity key for `gx` | you automate with `gx` |
| *(empty)* | nothing | your own proxy terminates HTTPS; point it at `127.0.0.1:8080` |

For the Wizard path, `caddy` (or nothing) is enough. `.env.example` enables `caddy,vault`, the
setup for `gx`.

---

## File layout

```
gaia-x-hosting/
├── README.md                    this page
├── gaia-x-dev-test.md           lab test run (start here)
├── gaia-x-onboarding.md         production onboarding and reference
├── docker-compose.yml           nginx; Caddy and OpenBao by profile; the gx tool on demand
├── compose.letsencrypt.yml      gx with Caddy's Let's Encrypt certificate (lab only)
├── .env.example                 -> .env: domain, environment, which services run
├── nginx/nginx.conf             serves the six files with the right types and CORS
├── caddy/Caddyfile              automatic HTTPS
├── automation/                  the gx tool and the OpenBao admin scripts
├── scripts/generate_did_json.py cert.pem -> did.json, with chain checks (manual workflow)
├── certs/, secrets/             git-ignored, gx only: public identity chain, OpenBao token
└── static/                      what nginx serves; the real files are git-ignored
    ├── cert.pem.example
    ├── .well-known/did.json.example
    └── gaia-x/{lrn,legal-person,tandc,compliance-vc}.jwt.example
```

The real files in `static/` are not part of the project and are ignored by git: each deployment
has its own, put in place at setup and at every renewal. Each committed `.example` file is a
placeholder that says which real file belongs there and where it comes from.
